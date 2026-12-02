//go:build linux

package executor

import (
	"bufio"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"local/panel/internal/appcatalog"
	"local/panel/internal/core"
)

const statisticsHistoryDays = 30
const statisticsHistoryRows = 250000
const statisticsHistoryStreams = 4096
const statisticsHistorySiteSources = 512
const statisticsHistoryBatchBytes int64 = 4 << 20
const statisticsHistoryBatchRows = 10000
const statisticsHistoryReceipts = 1000000

// This is deliberately separate from panel.db: root-private, no cookies,
// credentials, request query strings or raw user agents. FULL synchronous
// commits put accepted rows and their source cursor in the SAME transaction.
func (s *Service) openStatisticsHistory(ctx context.Context) (*sql.DB, error) {
	lock, err := s.statisticsLogReadLock()
	if err != nil {
		return nil, err
	}
	defer lock.Close()
	// Only an installed application can advance its history schema. Merely
	// updating panel binaries must not migrate an older application's data.
	schema := 1
	manifest, err := s.moduleInstalledRecord("website-statistics-v2")
	if err == nil {
		version, _ := manifest["version"].(string)
		if comparison, valid := appcatalog.CompareVersions(version, "2.5.0"); valid && comparison >= 0 {
			schema = 2
			if _, err := s.statisticsHistorySchemaReadOnly(ctx); err != nil {
				return nil, err
			}
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	return s.openStatisticsHistorySchema(ctx, schema)
}

func (s *Service) openStatisticsHistorySchema(ctx context.Context, schema int) (*sql.DB, error) {
	if schema != 1 && schema != 2 {
		return nil, errors.New("统计历史模式不支持，未修改原数据")
	}
	dir := s.moduleDir("website-statistics-v2")
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, err
	}
	for _, p := range []string{s.Config.SecurityDir, filepath.Join(s.Config.SecurityDir, "modules"), dir} {
		st, err := os.Lstat(p)
		if err != nil || !st.IsDir() || st.Mode()&os.ModeSymlink != 0 || st.Mode().Perm()&0022 != 0 || st.Sys().(*syscall.Stat_t).Uid != uint32(os.Geteuid()) {
			return nil, errors.New("统计历史目录身份或权限异常，未接管")
		}
	}
	path := filepath.Join(dir, "access.sqlite")
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_RDONLY|syscall.O_NOFOLLOW, 0600)
	if err == nil {
		err = f.Close()
	} else if errors.Is(err, os.ErrExist) {
		err = nil
	}
	if err != nil {
		return nil, err
	}
	for _, p := range []string{path, path + "-journal", path + "-wal", path + "-shm"} {
		st, e := os.Lstat(p)
		if errors.Is(e, os.ErrNotExist) && p != path {
			continue
		}
		if e != nil || !st.Mode().IsRegular() || st.Mode().Perm()&0077 != 0 || st.Sys().(*syscall.Stat_t).Uid != uint32(os.Geteuid()) || st.Sys().(*syscall.Stat_t).Nlink != 1 {
			return nil, errors.New("统计历史数据库路径、链接数或权限异常，未覆盖")
		}
	}
	u := url.URL{Scheme: "file", Path: path, RawQuery: "mode=rw"}
	db, err := sql.Open("sqlite", u.String())
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	var version, pageSize int
	if err = db.QueryRowContext(ctx, "PRAGMA page_size").Scan(&pageSize); err != nil || pageSize != 4096 {
		db.Close()
		return nil, errors.New("统计历史页大小不支持，未放宽 512 MiB 预算")
	}
	if err = db.QueryRowContext(ctx, "PRAGMA user_version").Scan(&version); err != nil || version < 0 || version > schema {
		db.Close()
		return nil, errors.New("统计历史损坏或版本不支持，保留原文件")
	}
	// Published history is verified, NEVER repaired by CREATE IF NOT EXISTS.
	// Rewriting the same user_version still requires an exclusive SQLite lock
	// and can make normal report/backup readers fail background collection.
	if version > 0 {
		if err = validateStatisticsSchemaObjects(ctx, db, version); err != nil {
			db.Close()
			return nil, err
		}
	} else {
		var objects int
		if err = db.QueryRowContext(ctx, "SELECT count(*) FROM sqlite_master").Scan(&objects); err != nil || objects != 0 {
			db.Close()
			return nil, errors.New("未定版统计历史包含原有结构，未初始化或覆盖")
		}
	}
	_, err = db.ExecContext(ctx, "PRAGMA busy_timeout=1500; PRAGMA journal_mode=DELETE; PRAGMA synchronous=FULL; PRAGMA secure_delete=ON; PRAGMA foreign_keys=ON; PRAGMA max_page_count=131072;")
	if err != nil {
		db.Close()
		return nil, errors.New("统计历史无法安全设置预算，保留原数据")
	}
	if version == schema {
		return db, nil
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		db.Close()
		return nil, err
	}
	for _, statement := range statisticsSchemaStatements(schema) {
		if _, err = tx.ExecContext(ctx, statement); err != nil {
			break
		}
	}
	if err == nil {
		_, err = tx.ExecContext(ctx, fmt.Sprintf("PRAGMA user_version=%d", schema))
	}
	if err == nil {
		err = validateStatisticsSchemaObjects(ctx, tx, schema)
	}
	if err == nil {
		err = tx.Commit()
	} else {
		_ = tx.Rollback()
	}
	if err != nil {
		db.Close()
		return nil, errors.New("统计历史无法安全打开，保留原数据")
	}
	return db, nil
}

func statisticsLogAnchor(f *os.File, offset int64) (string, error) {
	if offset < 0 {
		return "", errors.New("统计读取进度无效")
	}
	n := min(offset, int64(256))
	b := make([]byte, n)
	if n > 0 {
		if _, err := f.ReadAt(b, offset-n); err != nil {
			return "", err
		}
	}
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:]), nil
}

// Classification, not the original UA, is retained. Bot names deliberately
// collapse to a fixed label so attacker-controlled strings cannot persist
// arbitrary secrets in this second database.
func statisticsPrivateRow(raw []byte, now time.Time) (analyticsAccess, int64, bool) {
	var row analyticsAccess
	if json.Unmarshal(raw, &row) != nil || row.RequestID != "" && !statisticsRequestID(row.RequestID) || row.Status < 100 || row.Status > 599 || row.Bytes < 0 || row.Bytes > 1<<40 || math.IsNaN(row.Seconds) || math.IsInf(row.Seconds, 0) || row.Seconds < 0 || row.Seconds > 86400 || len(row.Path) > 8192 || len(row.Agent) > 16384 || len(row.Referer) > 16384 || len(row.Method) < 1 || len(row.Method) > 32 || row.Remote != "" && net.ParseIP(row.Remote) == nil {
		return row, 0, false
	}
	ts, err := time.Parse(time.RFC3339, row.Time)
	if err != nil || ts.After(now.Add(time.Minute)) {
		return row, 0, false
	}
	for _, c := range row.Method {
		if !(c >= 'A' && c <= 'Z' || c == '-') {
			return row, 0, false
		}
	}
	row.Time = ts.UTC().Format(time.RFC3339Nano)
	row.Path, _, _ = strings.Cut(row.Path, "?")
	row.Path, _, _ = strings.Cut(row.Path, "#")
	row.Referer = analyticsReferer(row.Referer)
	browser, device, bot := analyticsClient(row.Agent)
	agents := map[string]string{"Edge": "Edg/", "Chrome": "Chrome/", "Firefox": "Firefox/", "Safari": "Safari/", "curl": "curl/", "Other": "Other"}
	row.Agent = agents[browser]
	if bot {
		row.Agent = "Crawlerbot"
	} else if device == "Mobile" {
		row.Agent += " Mobile"
	} else if device == "Tablet" {
		row.Agent += " Tablet"
	}
	return row, ts.Unix(), true
}

type statisticsIngestion struct {
	Backlog              int64
	Invalid              int64
	Blocked              int
	Compressed           int
	Missing              int
	Sources              int
	ExpiredStreams       int
	Duplicates           int
	VerifiedArchives     int
	RequestIDsEnabled    bool
	UnsupportedRotations int
	DeferredArchives     int
	Updated              string
	ArchiveInventory     *statisticsArchiveInventory
}

// Only absent, fully consumed, non-conflicting cursors can retire. A request
// may be timestamped one minute after its ingestion, so the extra minute is
// required before every previously accepted row is outside retention. This
// never removes original logs, unread/conflicting evidence or another site.
func retireStatisticsStreams(ctx context.Context, tx *sql.Tx, id string, present map[string]bool, now time.Time) (int, error) {
	cutoff := now.AddDate(0, 0, -statisticsHistoryDays).Add(-time.Minute).Unix()
	rows, err := tx.QueryContext(ctx, "SELECT identity,offset,size,seen,blocked,invalid,anchor FROM access_streams WHERE site=? AND seen<? LIMIT ?", id, cutoff, statisticsHistoryStreams+1)
	if err != nil {
		return 0, err
	}
	retired := []string{}
	count := 0
	for rows.Next() {
		count++
		var identity, anchor string
		var offset, size, seen, invalid int64
		var blocked int
		if err = rows.Scan(&identity, &offset, &size, &seen, &blocked, &invalid, &anchor); err != nil {
			rows.Close()
			return 0, err
		}
		_, anchorErr := hex.DecodeString(anchor)
		if count > statisticsHistoryStreams || offset < 0 || size < 0 || seen <= 0 || invalid < 0 || blocked < 0 || blocked > 1 || len(anchor) != 64 || anchorErr != nil {
			rows.Close()
			return 0, errors.New("统计文件进度记录损坏，未清理")
		}
		if !present[identity] && blocked == 0 && offset == size {
			retired = append(retired, identity)
		}
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return 0, err
	}
	for _, identity := range retired {
		if _, err = tx.ExecContext(ctx, "DELETE FROM access_streams WHERE site=? AND identity=? AND blocked=0 AND offset=size AND seen<?", id, identity, cutoff); err != nil {
			return 0, err
		}
	}
	return len(retired), nil
}

// Access logs belong to the managed site ID. Legacy sites can serve directly
// from the site directory and do not need a public content subdirectory.
func (s *Service) verifyStatisticsSite(id string) error {
	if !core.ValidID(id) {
		return errors.New("统计网站标识无效")
	}
	base, err := os.OpenRoot(s.Config.SitesDir)
	if err != nil {
		return err
	}
	defer base.Close()
	site, err := openRootPathNoLinks(base, id, os.O_RDONLY|syscall.O_DIRECTORY, 0)
	if err != nil {
		return err
	}
	defer site.Close()
	siteInfo, err := site.Stat()
	if err != nil || !siteInfo.IsDir() || siteInfo.Mode().Perm()&0022 != 0 {
		return errors.New("统计网站目录权限异常")
	}
	if owner, ok := siteInfo.Sys().(*syscall.Stat_t); !ok || owner.Uid != uint32(os.Geteuid()) {
		return errors.New("统计网站目录归属异常")
	}
	markerFD, err := unix.Openat(int(site.Fd()), ".panel-site.json", unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NONBLOCK|unix.O_NOFOLLOW, 0)
	if err != nil {
		return err
	}
	marker := os.NewFile(uintptr(markerFD), ".panel-site.json")
	defer marker.Close()
	info, err := marker.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 {
		return errors.New("统计网站标识文件权限异常")
	}
	if owner, ok := info.Sys().(*syscall.Stat_t); !ok || owner.Uid != uint32(os.Geteuid()) || owner.Nlink != 1 {
		return errors.New("统计网站标识文件归属异常")
	}
	const markerLimit = 4096
	raw, err := io.ReadAll(io.LimitReader(marker, markerLimit+1))
	var identity struct {
		ID string `json:"id"`
	}
	current, statErr := base.Lstat(id)
	if err != nil || len(raw) > markerLimit || json.Unmarshal(raw, &identity) != nil ||
		identity.ID != id || statErr != nil || !current.IsDir() || !os.SameFile(current, siteInfo) {
		return errors.New("统计网站目录身份无法核实")
	}
	return nil
}

// Caller holds s.mu (the same lifecycle/rotation lock). Renamed files preserve
// dev/inode identity and progress. A changed checkpoint or shortened inode is
// NOT silently reset: doing so could duplicate a copied/truncated archive.
func (s *Service) ingestStatisticsHistory(ctx context.Context, db *sql.DB, id string, now time.Time) (statisticsIngestion, error) {
	result := statisticsIngestion{Updated: now.UTC().Format(time.RFC3339)}
	lock, err := s.statisticsLogReadLock()
	if err != nil {
		return result, err
	}
	defer lock.Close()
	if err := s.verifyStatisticsSite(id); err != nil {
		return result, err
	}
	base := s.systemPath("/var/log/nginx")
	if err = ownedRuntimePath(base, true); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			result.Missing = 1
			return result, nil
		}
		return result, errors.New("访问日志目录身份异常，未采集")
	}
	var schema int
	if err = db.QueryRowContext(ctx, "PRAGMA user_version").Scan(&schema); err != nil || schema != 1 && schema != 2 {
		return result, errors.New("统计历史模式无法核对，未采集")
	}
	result.RequestIDsEnabled = schema == 2
	root, err := os.OpenRoot(base)
	if err != nil {
		return result, err
	}
	defer root.Close()
	d, err := root.Open(".")
	if err != nil {
		return result, err
	}
	entries, err := d.ReadDir(siteLogDirectoryLimit + 1)
	d.Close()
	if err != nil && !errors.Is(err, io.EOF) {
		return result, err
	}
	if len(entries) > siteLogDirectoryLimit {
		return result, errors.New("访问日志目录超限，原进度保留")
	}
	current := "panel-" + id + ".access.log"
	names := []string{}
	archives := []string{}
	for _, entry := range entries {
		name := entry.Name()
		if name != current && !statisticsLogArchiveName(id, name) {
			if strings.HasPrefix(name, current+".") || strings.HasPrefix(name, current+"-") {
				result.UnsupportedRotations++
			}
			continue
		}
		if name != current && schema == 1 && !core.ValidSiteLogArchiveName(id, name) {
			result.UnsupportedRotations++
			continue
		}
		if strings.HasSuffix(name, ".gz") {
			if schema == 2 {
				archives = append(archives, name)
			} else {
				result.Compressed++
			}
			continue
		}
		names = append(names, name)
	}
	sort.Slice(names, func(i, j int) bool {
		if names[i] == current {
			return false
		}
		if names[j] == current {
			return true
		}
		return names[i] < names[j]
	})
	sort.Strings(archives)
	if len(names)+len(archives)+result.UnsupportedRotations > statisticsHistorySiteSources {
		return result, errors.New("单网站访问日志超过 512 份，未覆盖读取进度")
	}
	result.Sources = len(names) + len(archives)
	if result.Sources == 0 {
		result.Missing = 1
	}
	// Establish the complete bounded source identity set before retiring any
	// cursor. A live archive stays tracked even when all its rows have expired.
	discovered := map[string]os.FileInfo{}
	present := map[string]bool{}
	for _, name := range append(append([]string{}, names...), archives...) {
		info, e := root.Lstat(name)
		if e != nil || privateLogEntry(info) != nil {
			return result, errors.New("访问日志身份异常，未清理历史进度")
		}
		st := info.Sys().(*syscall.Stat_t)
		discovered[name] = info
		identity := fmt.Sprintf("%d:%d", st.Dev, st.Ino)
		if strings.HasSuffix(name, ".gz") {
			identity = "gzip:" + identity
		}
		present[identity] = true
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return result, err
	}
	defer tx.Rollback()
	// Retention is explicit and applies only to this application's derived
	// history, NEVER the original Nginx logs or another application's database.
	if _, err = tx.ExecContext(ctx, "DELETE FROM access_rows WHERE stamp<?", now.AddDate(0, 0, -statisticsHistoryDays).Unix()); err != nil {
		return result, err
	}
	var receiptCount, actualSchema int
	if err = tx.QueryRowContext(ctx, "PRAGMA user_version").Scan(&actualSchema); err != nil || actualSchema != schema {
		return result, errors.New("统计历史模式无法核对，未提交新进度")
	}
	if schema == 2 {
		if _, err = tx.ExecContext(ctx, "DELETE FROM access_receipts WHERE stamp<?", now.AddDate(0, 0, -statisticsHistoryDays).Add(-time.Minute).Unix()); err != nil {
			return result, err
		}
		if err = tx.QueryRowContext(ctx, "SELECT count(*) FROM access_receipts").Scan(&receiptCount); err != nil {
			return result, err
		}
		if receiptCount > statisticsHistoryReceipts {
			return result, errors.New("统计请求身份记录异常超限，未覆盖或重置")
		}
	}
	var streamCount int
	if err = tx.QueryRowContext(ctx, "SELECT count(*) FROM access_streams").Scan(&streamCount); err != nil {
		return result, err
	}
	if streamCount > statisticsHistoryStreams {
		return result, errors.New("统计文件身份记录异常超限，未清理或新增")
	}
	if schema == 2 {
		// Validate evidence before retirement: a corrupt cursor must not be
		// silently classified as a consumed, absent file and then deleted.
		if err = validateStatisticsArchiveEvidence(ctx, tx); err != nil {
			return result, err
		}
	}
	result.ExpiredStreams, err = retireStatisticsStreams(ctx, tx, id, present, now)
	if err != nil {
		return result, err
	}
	streamCount -= result.ExpiredStreams
	seen := map[string]bool{}
	budget := statisticsHistoryBatchBytes
	rowBudget := statisticsHistoryBatchRows
	for _, name := range names {
		if err = ctx.Err(); err != nil {
			return result, err
		}
		f, e := regularFile(root, name)
		if e != nil {
			return result, errors.New("访问日志不是普通无链接文件，原进度保留")
		}
		info, e := f.Stat()
		if e != nil || privateLogEntry(info) != nil || !os.SameFile(info, discovered[name]) {
			f.Close()
			return result, errors.New("访问日志归属、权限或链接数异常，未读取")
		}
		stat := info.Sys().(*syscall.Stat_t)
		identity := fmt.Sprintf("%d:%d", stat.Dev, stat.Ino)
		seen[identity] = true
		offset, oldSize, invalid := int64(0), int64(0), int64(0)
		anchor := ""
		blocked := 0
		e = tx.QueryRowContext(ctx, "SELECT offset,anchor,size,blocked,invalid FROM access_streams WHERE site=? AND identity=?", id, identity).Scan(&offset, &anchor, &oldSize, &blocked, &invalid)
		if errors.Is(e, sql.ErrNoRows) {
			if streamCount >= statisticsHistoryStreams {
				f.Close()
				return result, errors.New("统计文件身份记录已满，保留数据并停止新增采集")
			}
			streamCount++
			anchor, e = statisticsLogAnchor(f, 0)
		}
		if e != nil {
			f.Close()
			return result, e
		}
		if offset < 0 || oldSize < 0 || invalid < 0 || invalid > offset || len(anchor) != 64 || blocked < 0 || blocked > 1 {
			f.Close()
			return result, errors.New("统计文件进度记录损坏，未重置")
		}
		actual, e := statisticsLogAnchor(f, offset)
		if e != nil || offset > info.Size() || actual != anchor {
			blocked = 1
		}
		if blocked != 0 {
			result.Blocked++
		} else if budget > 0 && rowBudget > 0 {
			previousOffset, previousAnchor := offset, anchor
			batchDigest := sha256.New()
			if _, e = f.Seek(offset, io.SeekStart); e != nil {
				f.Close()
				return result, e
			}
			reader := bufio.NewReaderSize(io.LimitReader(f, min(info.Size()-offset, budget)), 65536)
			for budget > 0 && rowBudget > 0 {
				line, re := reader.ReadSlice('\n')
				if errors.Is(re, bufio.ErrBufferFull) {
					blocked = 1
					result.Blocked++
					break
				}
				if re != nil && !errors.Is(re, io.EOF) {
					f.Close()
					return result, re
				}
				// A partial last line is left unread until the writer completes it.
				if len(line) == 0 || line[len(line)-1] != '\n' {
					break
				}
				if _, e = batchDigest.Write(line); e != nil {
					f.Close()
					return result, e
				}
				row, stamp, valid := statisticsPrivateRow(line, now)
				if valid && stamp >= now.AddDate(0, 0, -statisticsHistoryDays).Unix() {
					var duplicate bool
					if schema == 2 {
						duplicate, e = insertStatisticsRequest(ctx, tx, id, row, stamp, &receiptCount)
					} else {
						row.RequestID = ""
						duplicate, e = insertStatisticsRequest(ctx, tx, id, row, stamp, nil)
					}
					if e != nil {
						f.Close()
						return result, e
					}
					if duplicate {
						result.Duplicates++
					}
				} else if !valid {
					invalid++
				}
				offset += int64(len(line))
				budget -= int64(len(line))
				rowBudget--
				if errors.Is(re, io.EOF) {
					break
				}
			}
			anchor, e = statisticsLogAnchor(f, offset)
			if e != nil {
				f.Close()
				return result, e
			}
			// Verify the start and end of this batch. Concurrent in-place rewrites
			// invalidate the entire transaction, never advance a false checkpoint.
			check, e := f.Stat()
			beforeDigest, e2 := statisticsLogAnchor(f, previousOffset)
			verified := sha256.New()
			_, e3 := io.Copy(verified, io.NewSectionReader(f, previousOffset, offset-previousOffset))
			currentInfo, e4 := root.Lstat(name)
			if e != nil || e2 != nil || e3 != nil || e4 != nil || privateLogEntry(currentInfo) != nil || !os.SameFile(info, currentInfo) || check.Size() < offset || beforeDigest != previousAnchor || !strings.EqualFold(hex.EncodeToString(verified.Sum(nil)), hex.EncodeToString(batchDigest.Sum(nil))) {
				f.Close()
				return result, errors.New("采集期间访问日志身份或内容改变，原进度保留")
			}
		}
		f.Close()
		result.Backlog = statisticsAddBacklog(result.Backlog, max(int64(0), info.Size()-offset))
		result.Invalid += invalid
		_, err = tx.ExecContext(ctx, "INSERT INTO access_streams(site,identity,name,offset,anchor,size,seen,blocked,invalid) VALUES(?,?,?,?,?,?,?,?,?) ON CONFLICT(site,identity) DO UPDATE SET name=excluded.name,offset=excluded.offset,anchor=excluded.anchor,size=excluded.size,seen=excluded.seen,blocked=excluded.blocked,invalid=excluded.invalid", id, identity, name, offset, anchor, info.Size(), now.Unix(), blocked, invalid)
		if err != nil {
			return result, err
		}
	}
	if schema == 2 {
		result.ArchiveInventory = &statisticsArchiveInventory{
			SiteID: id, CheckedAt: result.Updated, Sources: make([]statisticsArchiveSource, 0, len(archives)),
		}
		if err = s.ingestStatisticsGzipArchives(ctx, tx, root, archives, discovered, id, now, &budget, &rowBudget, &receiptCount, &streamCount, seen, &result); err != nil {
			return result, err
		}
	}
	// Previously unread files removed by an external rotation cannot be
	// reconstructed. Keep their cursor and report the gap rather than zero.
	rows, err := tx.QueryContext(ctx, "SELECT identity,name,offset,size,blocked,invalid FROM access_streams WHERE site=? ORDER BY name,identity", id)
	if err != nil {
		return result, err
	}
	for rows.Next() {
		var identity, name string
		var offset, size, invalid int64
		var blocked int
		if err = rows.Scan(&identity, &name, &offset, &size, &blocked, &invalid); err != nil {
			rows.Close()
			return result, err
		}
		if !seen[identity] {
			result.Invalid += invalid
			if size > offset || blocked != 0 {
				result.Blocked++
				result.Backlog = statisticsAddBacklog(result.Backlog, max(int64(0), size-offset))
				if result.ArchiveInventory != nil && strings.HasPrefix(identity, "gzip:") {
					result.ArchiveInventory.add(statisticsArchiveSource{Name: name, State: "missing"})
				}
			}
		}
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return result, err
	}
	var count int
	if err = tx.QueryRowContext(ctx, "SELECT count(*) FROM access_rows").Scan(&count); err != nil {
		return result, err
	}
	if count > statisticsHistoryRows {
		// Account for per-site capacity evictions before deleting the oldest rows.
		_, err = tx.ExecContext(ctx, "INSERT INTO access_retention(site,evicted) SELECT site,count(*) FROM (SELECT site FROM access_rows ORDER BY seq LIMIT ?) GROUP BY site ON CONFLICT(site) DO UPDATE SET evicted=evicted+excluded.evicted", count-statisticsHistoryRows)
		if err == nil {
			_, err = tx.ExecContext(ctx, "DELETE FROM access_rows WHERE seq IN (SELECT seq FROM access_rows ORDER BY seq LIMIT ?)", count-statisticsHistoryRows)
		}
		if err != nil {
			return result, err
		}
	}
	if inventory := result.ArchiveInventory; inventory != nil {
		sort.SliceStable(inventory.Sources, func(i, j int) bool {
			return inventory.Sources[i].Name < inventory.Sources[j].Name
		})
	}
	for name, original := range discovered {
		current, e := root.Lstat(name)
		if e != nil || privateLogEntry(current) != nil || !os.SameFile(original, current) || strings.HasSuffix(name, ".gz") && statisticsGzipMetadata(original) != statisticsGzipMetadata(current) {
			return result, errors.New("采集期间访问日志身份改变，未提交清理或新进度")
		}
	}
	return result, tx.Commit()
}

func (s *Service) moduleStatisticsHistory(ctx context.Context, in core.AppModuleInput) (any, error) {
	if _, _, err := analyticsWindow(in); err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()
	lock, err := s.statisticsLogReadLock()
	if err != nil {
		return nil, err
	}
	defer lock.Close()
	db, err := s.openStatisticsHistory(ctx)
	if err != nil {
		return nil, err
	}
	defer db.Close()
	state, err := s.ingestStatisticsHistory(ctx, db, in.SiteID, time.Now())
	if err != nil {
		return nil, err
	}
	geo, releaseGeo, enabled, geoError := s.statisticsGeoSnapshotLease()
	defer releaseGeo()
	var out map[string]any
	if enabled {
		out, err = statisticsHistoryReport(ctx, db, in, state, time.Now(), geo)
	} else {
		out, err = statisticsHistoryReport(ctx, db, in, state, time.Now())
	}
	if err != nil {
		return nil, err
	}
	if enabled {
		out["geography_error"] = geoError
	}
	var worker struct {
		CheckedAt string `json:"checked_at"`
		Error     string `json:"error"`
	}
	workerErr := moduleRead(filepath.Join(s.moduleDir("website-statistics-v2"), "history-worker.json"), &worker)
	out["history_worker_checked_at"] = worker.CheckedAt
	out["history_worker_error"] = ""
	stamp, parseErr := time.Parse(time.RFC3339, worker.CheckedAt)
	out["history_worker_fresh"] = workerErr == nil && parseErr == nil && !stamp.After(time.Now().Add(time.Minute)) && time.Since(stamp) <= 45*time.Second && worker.Error == ""
	if workerErr != nil && !errors.Is(workerErr, os.ErrNotExist) || workerErr == nil && (len(worker.Error) > 256 || parseErr != nil) {
		out["history_worker_error"] = "后台采集状态无法核对；手动读取结果不代表后台正常"
	} else if worker.Error != "" {
		out["history_worker_error"] = worker.Error
	}
	return out, nil
}

func statisticsHistoryReport(ctx context.Context, db *sql.DB, in core.AppModuleInput, state statisticsIngestion, now time.Time, geo ...analyticsGeoLookup) (map[string]any, error) {
	var schema int
	if err := db.QueryRowContext(ctx, "PRAGMA user_version").Scan(&schema); err != nil || schema != 1 && schema != 2 {
		return nil, errors.New("统计历史模式无法核对，未生成报告")
	}
	from, to, err := analyticsWindow(in)
	if err != nil {
		return nil, err
	}
	if !core.ValidID(in.SiteID) {
		return nil, errors.New("统计网站标识无效")
	}
	cutoff := now.AddDate(0, 0, -statisticsHistoryDays)
	historyLimited := !from.IsZero() && from.Before(cutoff)
	evicted := int64(0)
	err = db.QueryRowContext(ctx, "SELECT evicted FROM access_retention WHERE site=?", in.SiteID).Scan(&evicted)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return nil, err
	}
	var first, last sql.NullInt64
	if err = db.QueryRowContext(ctx, "SELECT min(stamp),max(stamp) FROM access_rows WHERE site=?", in.SiteID).Scan(&first, &last); err != nil {
		return nil, err
	}
	// All filter values remain SQL parameters. Exclusive to-time and complete
	// timestamps are also checked by the shared accumulator (Unix indices are
	// only a coarse prefilter and do not lose fractional seconds).
	query := "SELECT payload,stamp,ip,path,status,seconds,bot FROM access_rows WHERE site=? AND stamp>=?"
	args := []any{in.SiteID, cutoff.Unix()}
	if !from.IsZero() {
		query += " AND stamp>=?"
		args = append(args, from.Unix())
	}
	if !to.IsZero() {
		query += " AND stamp<=?"
		args = append(args, to.Unix())
	}
	if in.StatusCode != 0 {
		query += " AND status=?"
		args = append(args, in.StatusCode)
	}
	if in.OnlyBots {
		query += " AND bot=1"
	}
	if in.Search != "" {
		query += " AND (instr(path,?)>0 OR instr(ip,?)>0)"
		args = append(args, in.Search, in.Search)
	}
	query += " ORDER BY stamp,seq"
	rows, err := db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	partial := historyLimited || evicted > 0 || state.Blocked > 0 || state.Compressed > 0 || state.Missing > 0 || state.Backlog > 0 || state.Invalid > 0 || state.UnsupportedRotations > 0
	out, err := buildAnalyticsRows(ctx, func() (analyticsAccess, error) {
		if !rows.Next() {
			if e := rows.Err(); e != nil {
				return analyticsAccess{}, e
			}
			return analyticsAccess{}, io.EOF
		}
		var raw string
		var row analyticsAccess
		var stamp int64
		var ip, path string
		var status, bot int
		var seconds float64
		if e := rows.Scan(&raw, &stamp, &ip, &path, &status, &seconds, &bot); e != nil {
			return row, e
		}
		if len(raw) > 32768 || json.Unmarshal([]byte(raw), &row) != nil {
			return row, errors.New("统计历史行损坏，未冒充空数据")
		}
		canonical, actualTime, valid := statisticsPrivateRow([]byte(raw), now)
		if !valid || canonical != row || actualTime != stamp || row.Remote != ip || row.Path != path || row.Status != status || row.Seconds != seconds || bot != 0 && bot != 1 || (bot == 1) != strings.Contains(row.Agent, "bot") {
			return row, errors.New("统计历史内容与索引身份不符，保留并拒绝生成误导报告")
		}
		return row, nil
	}, in.SiteID, in, partial, now, geo...)
	if err != nil {
		return nil, err
	}
	out["scope"] = "网站日志增量历史；最近 30 天、全站合计最多 250000 条及 512 MiB；时间 UTC，独立 IP 不等于 UV；错误/慢请求各显示最近 100 条。原日志不被修改。"
	out["history_persistent"] = true
	out["history_retention_days"] = statisticsHistoryDays
	out["history_row_limit"] = statisticsHistoryRows
	out["history_backlog_bytes"] = state.Backlog
	out["history_blocked_sources"] = state.Blocked
	out["history_compressed_sources"] = state.Compressed
	out["history_unsupported_rotation_sources"] = state.UnsupportedRotations
	out["history_missing_log"] = state.Missing > 0
	out["history_invalid_lines"] = state.Invalid
	if schema == 2 && state.ArchiveInventory != nil && state.ArchiveInventory.SiteID == in.SiteID {
		out["history_archive_inventory"] = state.ArchiveInventory
	}
	out["history_evicted_rows"] = evicted
	out["history_expired_streams"] = state.ExpiredStreams
	out["history_duplicate_requests"] = state.Duplicates
	out["history_request_receipt_limit"] = 0
	if schema == 2 {
		out["history_request_receipt_limit"] = statisticsHistoryReceipts
	}
	out["history_request_ids_enabled"] = schema == 2
	out["history_gzip_import_enabled"] = schema == 2
	out["history_gzip_scan_limit_per_pass"] = 1
	out["history_gzip_legacy_missing_id_policy"] = "无请求标识的旧压缩行不计入，保留原日志并报告不完整"
	out["history_verified_compressed_sources"] = state.VerifiedArchives
	out["history_deferred_compressed_sources"] = state.DeferredArchives
	out["history_gzip_read_timeout_seconds"] = 3
	out["history_gzip_scheduler_site_limit"] = statisticsHistoryStreams
	out["history_compressed_source_limit_bytes"] = statisticsGzipSourceBytes
	out["history_compressed_expansion_limit_bytes"] = statisticsGzipExpandedBytes
	out["history_before_retention"] = historyLimited
	out["history_checked_at"] = state.Updated
	out["history_raw_user_agents_stored"] = false
	out["history_query_strings_stored"] = false
	out["history_first_request"] = ""
	out["history_last_request"] = ""
	if first.Valid {
		out["history_first_request"] = time.Unix(first.Int64, 0).UTC().Format(time.RFC3339)
	}
	if last.Valid {
		out["history_last_request"] = time.Unix(last.Int64, 0).UTC().Format(time.RFC3339)
	}
	return out, nil
}

// A tick resumes after the last site it attempted, even when that site uses
// the whole budget. Resume by identity because directory enumeration order
// and the set of sites can change between ticks.
func runStatisticsHistoryBatch(ctx context.Context, ids []string, lastSite string, collect func(string) error) (string, error) {
	sort.Strings(ids)
	start := sort.Search(len(ids), func(i int) bool { return ids[i] > lastSite })
	failed := false
	for i := 0; i < min(len(ids), 4); i++ {
		if ctx.Err() != nil {
			failed = true
			break
		}
		lastSite = ids[(start+i)%len(ids)]
		if err := collect(lastSite); err != nil {
			failed = true
		}
	}
	if failed {
		return lastSite, errors.New("历史采集未完成；原数据及进度保留，请刷新网站报告核对")
	}
	return lastSite, nil
}

// Closed browsers do not stop collection. This bounded worker holds the same
// lock as application uninstall and log rotation; it never installs/enables
// the application. Errors persist as private, non-secret state and are not
// converted to healthy/zero traffic.
func (s *Service) runStatisticsHistoryWorker(ctx context.Context) {
	ticker := time.NewTicker(15 * time.Second)
	defer ticker.Stop()
	lastSite := ""
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
		s.mu.Lock()
		if ctx.Err() != nil {
			s.mu.Unlock()
			return
		}
		if !s.moduleInstalled("website-statistics-v2") {
			s.mu.Unlock()
			continue
		}
		bounded, cancel := context.WithTimeout(ctx, 8*time.Second)
		directory, err := os.OpenFile(s.Config.SitesDir, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
		var entries []os.DirEntry
		if err == nil {
			entries, err = directory.ReadDir(10001)
			directory.Close()
			if errors.Is(err, io.EOF) {
				err = nil
			}
		}
		ids := []string{}
		if err == nil && len(entries) <= 10000 {
			for _, e := range entries {
				if e.IsDir() && core.ValidID(e.Name()) {
					ids = append(ids, e.Name())
				}
			}
		} else if err == nil {
			err = errors.New("受管网站目录超过 10000 项")
		}
		if len(ids) > 0 && err == nil {
			lock, e := s.statisticsLogReadLockContext(bounded)
			err = e
			if err == nil {
				db, openErr := s.openStatisticsHistory(bounded)
				err = openErr
				if err == nil {
					lastSite, err = runStatisticsHistoryBatch(bounded, ids, lastSite, func(id string) error {
						_, err := s.ingestStatisticsHistory(bounded, db, id, time.Now())
						return err
					})
					db.Close()
				}
				lock.Close()
			}
		}
		detail := ""
		if err != nil {
			detail = err.Error()
		}
		_ = moduleWrite(filepath.Join(s.moduleDir("website-statistics-v2"), "history-worker.json"), map[string]any{"checked_at": core.Now(), "error": detail, "healthy": err == nil, "sites_discovered": len(ids)})
		cancel()
		s.mu.Unlock()
	}
}
