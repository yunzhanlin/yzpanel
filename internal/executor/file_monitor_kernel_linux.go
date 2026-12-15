//go:build linux

package executor

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"golang.org/x/sys/unix"
	"local/panel/internal/core"
	"net/http"
	"os"
	"path"
	"sort"
	"strings"
	"syscall"
	"time"
	"unicode/utf8"
)

const (
	monitorCreate = 1 << iota
	monitorDelete
	monitorWrite
	monitorMove
	monitorAttribute
	monitorAllEvents = monitorCreate | monitorDelete | monitorWrite | monitorMove | monitorAttribute
)

// Policies saved before event selection recorded all inotify event kinds.
func (p moduleIntegrityPolicy) eventMask() int {
	if p.MonitorEventMask == 0 {
		return monitorAllEvents
	}
	return p.MonitorEventMask
}

const fileMonitorKernelRecords = core.FileMonitorEventHistoryLimit
const fileMonitorKernelBudget = 32 << 20
const fileMonitorKernelBatchBytes = 256 << 10
const fileMonitorKernelBatchRows = 200

type fileMonitorKernelEvent struct {
	Path      string `json:"path"`
	Kind      string `json:"kind"`
	Directory bool   `json:"directory"`
	Cookie    uint32 `json:"cookie,omitempty"`
}
type fileMonitorKernelBatch struct {
	Format             int                      `json:"format"`
	ID                 string                   `json:"id"`
	SiteID             string                   `json:"site_id"`
	Revision           int64                    `json:"policy_revision"`
	ObservedAt         string                   `json:"observed_at"`
	Source             string                   `json:"source"`
	Total              int                      `json:"total"`
	Limited            bool                     `json:"limited"`
	Overflow           bool                     `json:"kernel_overflow"`
	DirectoryReconcile bool                     `json:"directory_reconcile"`
	Events             []fileMonitorKernelEvent `json:"events"`
}
type fileMonitorKernelPending struct {
	Batch fileMonitorKernelBatch
	Root  os.FileInfo
	Due   time.Time
	Bytes int
}

func validateFileMonitorKernelBatch(b fileMonitorKernelBatch) error {
	if b.Format != 1 || !core.ValidID(b.ID) || !core.ValidID(b.SiteID) || b.Revision < 1 || b.Source != "linux-inotify" || b.Total < 0 || b.Total > 1000000 || b.Events == nil || len(b.Events) > fileMonitorKernelBatchRows || len(b.Events) > b.Total || b.Limited != (b.Overflow || len(b.Events) != b.Total) {
		return errors.New("文件事件批次身份或容量无效")
	}
	if _, err := time.Parse(time.RFC3339, b.ObservedAt); err != nil {
		return errors.New("文件事件观察时间无效")
	}
	for _, e := range b.Events {
		if !core.ValidFilePath(e.Path, false) {
			return errors.New("文件事件路径元数据无效")
		}
		switch e.Kind {
		case "created", "deleted", "modified", "permission":
			if e.Cookie != 0 {
				return errors.New("文件事件移动标识无效")
			}
		case "moved-from", "moved-to":
			if e.Cookie == 0 {
				return errors.New("文件移动关联标识缺失")
			}
		default:
			return errors.New("文件事件类型未知")
		}
	}
	return nil
}
func fileMonitorKernelPlan(state *integrityWatchSite) (integrityWatchPlan, bool) {
	for _, p := range state.Plans {
		if p.ID == "file-monitor" && p.SyncID == "" && p.RemotePlanID == "" && p.Policy.Enabled && p.Policy.Realtime {
			return p, true
		}
	}
	return integrityWatchPlan{}, false
}
func (w *integrityWatcher) captureFileMonitorKernel(site string, state *integrityWatchSite, total int, rows []fileMonitorKernelEvent, overflow bool, now time.Time) {
	p, ok := fileMonitorKernelPlan(state)
	if !ok || !core.ValidID(site) {
		return
	}
	if w.KernelPending == nil {
		w.KernelPending = map[string]*fileMonitorKernelPending{}
	}
	pending := w.KernelPending[site]
	if pending == nil || pending.Batch.Revision != p.Policy.Revision || !os.SameFile(pending.Root, state.Root) {
		pending = &fileMonitorKernelPending{Batch: fileMonitorKernelBatch{Format: 1, ID: core.ID(), SiteID: site, Revision: p.Policy.Revision, ObservedAt: now.UTC().Format(time.RFC3339), Source: "linux-inotify", Events: []fileMonitorKernelEvent{}}, Root: state.Root, Due: now.Add(500 * time.Millisecond), Bytes: 4096}
		w.KernelPending[site] = pending
	}
	pending.Batch.Total = min(1000000, pending.Batch.Total+total)
	pending.Batch.Overflow = pending.Batch.Overflow || overflow
	for _, row := range rows {
		raw, _ := json.Marshal(row)
		if len(pending.Batch.Events) < fileMonitorKernelBatchRows && pending.Bytes+len(raw)+1 <= fileMonitorKernelBatchBytes {
			pending.Batch.Events = append(pending.Batch.Events, row)
			pending.Bytes += len(raw) + 1
		}
		if row.Directory && (row.Kind == "created" || row.Kind == "moved-to") {
			pending.Batch.DirectoryReconcile = true
		}
	}
	pending.Batch.Limited = pending.Batch.Overflow || len(pending.Batch.Events) != pending.Batch.Total
}
func (w *integrityWatcher) captureFileMonitorKernelEvent(site string, state *integrityWatchSite, wd int, mask, cookie uint32, name []byte, now time.Time) {
	plan, ok := fileMonitorKernelPlan(state)
	if !ok {
		return
	}
	kinds := []string{}
	for _, entry := range []struct {
		mask  uint32
		kind  string
		event int
	}{
		{unix.IN_CREATE, "created", monitorCreate}, {unix.IN_CLOSE_WRITE, "modified", monitorWrite},
		{unix.IN_ATTRIB, "permission", monitorAttribute}, {unix.IN_DELETE, "deleted", monitorDelete},
		{unix.IN_MOVED_FROM, "moved-from", monitorMove}, {unix.IN_MOVED_TO, "moved-to", monitorMove},
	} {
		if mask&entry.mask != 0 && plan.Policy.eventMask()&entry.event != 0 {
			kinds = append(kinds, entry.kind)
		}
	}
	if len(kinds) == 0 {
		return
	}
	rel, known := state.WatchPaths[wd]
	end := bytes.IndexByte(name, 0)
	valid := known && end > 0 && end <= 255 && utf8.Valid(name[:end]) && bytes.IndexAny(name[:end], "/\\") < 0
	if valid {
		for _, v := range name[end:] {
			if v != 0 {
				valid = false
				break
			}
		}
	}
	var value string
	if valid {
		value = path.Join(rel, string(name[:end]))
		valid = core.ValidFilePath(value, false)
	}
	if !valid {
		w.captureFileMonitorKernel(site, state, len(kinds), nil, false, now)
		return
	}
	if watchExcluded(value, []integrityWatchPlan{plan}) {
		return
	}
	rows := []fileMonitorKernelEvent{}
	for _, kind := range kinds {
		row := fileMonitorKernelEvent{Path: value, Kind: kind, Directory: mask&unix.IN_ISDIR != 0}
		if kind == "moved-from" || kind == "moved-to" {
			if cookie == 0 {
				w.captureFileMonitorKernel(site, state, 1, nil, false, now)
				continue
			}
			row.Cookie = cookie
		}
		rows = append(rows, row)
	}
	w.captureFileMonitorKernel(site, state, len(rows), rows, false, now)
}
func (s *Service) saveFileMonitorKernelBatch(batch fileMonitorKernelBatch) error {
	if err := validateFileMonitorKernelBatch(batch); err != nil {
		return err
	}
	raw, err := json.Marshal(batch)
	if err != nil || len(raw) > fileMonitorKernelBatchBytes {
		return errors.New("文件事件批次超过容量")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	db, err := s.openModuleLedger(ctx, "file-monitor")
	if err != nil {
		return err
	}
	defer db.Close()
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var tables, markers int
	if err = tx.QueryRowContext(ctx, `SELECT (SELECT count(*) FROM sqlite_master WHERE type='table' AND name='file_monitor_kernel_events'),(SELECT count(*) FROM metadata WHERE key='file-monitor-kernel-established')`).Scan(&tables, &markers); err != nil {
		return err
	}
	if (tables == 0) != (markers == 0) {
		return errors.New("实时事件表与原建立记录不一致，未创建或修复原库")
	}
	_, err = tx.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS file_monitor_kernel_events(seq INTEGER PRIMARY KEY AUTOINCREMENT,event_id TEXT NOT NULL UNIQUE,created_at INTEGER NOT NULL,site_id TEXT NOT NULL,payload TEXT NOT NULL);CREATE INDEX IF NOT EXISTS file_monitor_kernel_site ON file_monitor_kernel_events(site_id,seq DESC)`)
	if err != nil {
		return err
	}
	if _, err = tx.ExecContext(ctx, `INSERT INTO metadata(key,value) VALUES('file-monitor-kernel-established','1') ON CONFLICT(key) DO NOTHING`); err != nil {
		return err
	}
	at, _ := time.Parse(time.RFC3339, batch.ObservedAt)
	if _, err = tx.ExecContext(ctx, `INSERT INTO file_monitor_kernel_events(event_id,created_at,site_id,payload) VALUES(?,?,?,?)`, batch.ID, at.Unix(), batch.SiteID, string(raw)); err != nil {
		return err
	}
	if _, err = tx.ExecContext(ctx, `DELETE FROM file_monitor_kernel_events WHERE created_at<?`, time.Now().AddDate(0, 0, -365).Unix()); err != nil {
		return err
	}
	if _, err = tx.ExecContext(ctx, `DELETE FROM file_monitor_kernel_events WHERE seq IN(SELECT seq FROM(SELECT seq,SUM(length(CAST(payload AS BLOB))) OVER(ORDER BY seq DESC) AS used,ROW_NUMBER() OVER(ORDER BY seq DESC) AS n FROM file_monitor_kernel_events) WHERE used>? OR n>?)`, fileMonitorKernelBudget, fileMonitorKernelRecords); err != nil {
		return err
	}
	return tx.Commit()
}
func (w *integrityWatcher) flushFileMonitorKernel(parent context.Context, now time.Time) {
	sites := []string{}
	for site, p := range w.KernelPending {
		if !p.Due.After(now) {
			sites = append(sites, site)
		}
	}
	sort.Strings(sites)
	if len(sites) > 2 {
		sites = sites[:2]
	}
	for _, site := range sites {
		if parent.Err() != nil {
			return
		}
		pending := w.KernelPending[site]
		delete(w.KernelPending, site)
		state := w.Sites[site]
		if state == nil {
			continue
		}
		s := w.Service
		s.mu.Lock()
		if parent.Err() != nil {
			s.mu.Unlock()
			return
		}
		policy, err := s.readIntegrityPolicy("file-monitor", site)
		if s.moduleInstalled("file-monitor") && err == nil && policy.Enabled && policy.Realtime && policy.Revision == pending.Batch.Revision && !s.moduleAutoBlocked["file-monitor/"+site] {
			f, info, openErr := s.openIntegrityWatchFiles(site)
			if openErr == nil {
				f.Close()
				if !os.SameFile(info, pending.Root) {
					openErr = errors.New("文件事件对应目录身份已变化")
				}
			}
			if openErr == nil {
				err = s.moduleRetrospectivePreflight("file-monitor")
				if err == nil {
					err = s.saveFileMonitorKernelBatch(pending.Batch)
				}
			} else {
				err = openErr
			}
			if err != nil {
				s.blockModuleAutomation("file-monitor/" + site)
				policy.Enabled = false
				policy.LastState = "paused-error"
				policy.LastError = "实时文件事件保存失败；原记录保留，请核对存储后恢复监控"
				_ = moduleWrite(s.integrityControlPath("file-monitor", site), policy)
				state.State = "degraded"
				state.Error = policy.LastError
			}
		}
		s.mu.Unlock()
	}
}
func fileMonitorKernelResponse(rows []fileMonitorKernelBatch, total, offset, limit int, available bool) map[string]any {
	return map[string]any{"source": "linux-inotify", "read_only": true, "available": available, "batches": rows, "total": total, "offset": offset, "requested_limit": limit, "next_offset": offset + len(rows), "has_more": offset+len(rows) < total, "retained_byte_limit": fileMonitorKernelBudget, "retained_batch_limit": fileMonitorKernelRecords, "scope": "只保存内核事件元数据，不读取或修改事件路径指向的文件；时间为事件消费时间，不包含文件内容或内容摘要。事件溢出、采样限制和新目录补查明确标记；停用或程序退出期间的瞬时操作不能由基线补查还原。"}
}
func fileMonitorKernelSnapshotDigest(in core.AppModuleInput, fingerprint string, sequence int64, total, limit int) string {
	scope, _ := json.Marshal([]any{fingerprint, sequence, total, limit, in.SiteID, in.Search, in.FromTime, in.ToTime})
	return core.Hash(string(scope))
}

func (s *Service) readFileMonitorKernel(in core.AppModuleInput, snapshot core.FileMonitorEventSnapshot) (any, error) {
	if err := core.ValidateModuleHistoryInput(in); err != nil || in.ResourceID != "" {
		return nil, errors.New("文件事件筛选无效")
	}
	limit := in.Limit
	if limit == 0 {
		limit = 20
	}
	if _, err := s.moduleInstalledRecord("file-monitor"); err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, errors.New("应用安装记录无法核对")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	db, dir, pinned, before, err := s.openModuleLedgerReadOnly(ctx, "file-monitor")
	if errors.Is(err, os.ErrNotExist) {
		return scopedFileMonitorKernelResponse(in, snapshot, []fileMonitorKernelBatch{}, 0, limit, false, "absent", 0)
	}
	if err != nil {
		return nil, err
	}
	defer db.Close()
	defer dir.Close()
	defer pinned.Close()
	tx, err := db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	var exists int
	if err = tx.QueryRowContext(ctx, `SELECT count(*) FROM sqlite_master WHERE type='table' AND name='file_monitor_kernel_events'`).Scan(&exists); err != nil {
		return nil, err
	}
	batches := []fileMonitorKernelBatch{}
	total := 0
	anchor := snapshot.Sequence
	fingerprint := ""
	if snapshot.Requested {
		st, ok := before.Sys().(*syscall.Stat_t)
		if !ok {
			return nil, errors.New("文件事件快照缺少数据库身份")
		}
		fingerprint = fmt.Sprintf("%d:%d", st.Dev, st.Ino)
		if snapshot.Bound && snapshot.Digest != fileMonitorKernelSnapshotDigest(in, fingerprint, anchor, snapshot.Count, limit) {
			return nil, core.ErrFileMonitorEventSnapshotExpired
		}
	}
	if exists == 0 {
		var markers int
		if err = tx.QueryRowContext(ctx, `SELECT count(*) FROM metadata WHERE key='file-monitor-kernel-established'`).Scan(&markers); err != nil || markers != 0 {
			return nil, errors.New("文件事件表缺失，未将异常当作空记录")
		}
	}
	if exists == 1 {
		clauses := []string{"1=1"}
		args := []any{}
		if snapshot.Requested {
			if !snapshot.Bound {
				err = tx.QueryRowContext(ctx, "SELECT COALESCE(MAX(seq),0) FROM file_monitor_kernel_events").Scan(&anchor)
				if err != nil {
					return nil, err
				}
			}
			clauses = append(clauses, "seq<=?")
			args = append(args, anchor)
		}
		if in.SiteID != "" {
			clauses = append(clauses, "site_id=?")
			args = append(args, in.SiteID)
		}
		for _, v := range []struct{ value, op string }{{in.FromTime, ">="}, {in.ToTime, "<="}} {
			if v.value != "" {
				at, _ := time.Parse(time.RFC3339, v.value)
				clauses = append(clauses, "created_at"+v.op+"?")
				args = append(args, at.Unix())
			}
		}
		if in.Search != "" {
			clauses = append(clauses, `payload LIKE ? ESCAPE '\'`)
			args = append(args, "%"+strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(in.Search)+"%")
		}
		where := strings.Join(clauses, " AND ")
		if err = tx.QueryRowContext(ctx, `SELECT count(*) FROM file_monitor_kernel_events WHERE `+where, args...).Scan(&total); err != nil {
			return nil, err
		}
		if snapshot.Bound && total != snapshot.Count {
			return nil, core.ErrFileMonitorEventSnapshotExpired
		}
		rows, err := tx.QueryContext(ctx, `SELECT event_id,created_at,site_id,payload FROM file_monitor_kernel_events WHERE `+where+` ORDER BY seq DESC LIMIT ? OFFSET ?`, append(args, limit, in.Offset)...)
		if err != nil {
			return nil, err
		}
		// Leave room for the JSON envelope within the executor client's read limit.
		budget := (1 << 20) - 2048
		for rows.Next() {
			var id, site, raw string
			var at int64
			var batch fileMonitorKernelBatch
			if err = rows.Scan(&id, &at, &site, &raw); err != nil {
				rows.Close()
				return nil, err
			}
			if len(raw) > fileMonitorKernelBatchBytes {
				rows.Close()
				return nil, errors.New("文件事件明细超过容量")
			}
			if len(raw) > budget {
				break
			}
			decoder := json.NewDecoder(strings.NewReader(raw))
			decoder.DisallowUnknownFields()
			if err = decoder.Decode(&batch); err != nil {
				rows.Close()
				return nil, errors.New("文件事件记录损坏")
			}
			canonical, _ := json.Marshal(batch)
			stamp, _ := time.Parse(time.RFC3339, batch.ObservedAt)
			if !bytes.Equal(canonical, []byte(raw)) || validateFileMonitorKernelBatch(batch) != nil || batch.ID != id || batch.SiteID != site || stamp.Unix() != at {
				rows.Close()
				return nil, errors.New("文件事件记录身份或内容无法核对")
			}
			budget -= len(raw)
			batches = append(batches, batch)
		}
		err = rows.Err()
		rows.Close()
		if err != nil {
			return nil, err
		}
	}
	if err = tx.Commit(); err != nil {
		return nil, err
	}
	if !moduleLedgerReadUnchanged(dir, pinned, before) {
		return nil, errors.New("文件事件读取期间变化，未返回混合结果")
	}
	return scopedFileMonitorKernelResponse(in, snapshot, batches, total, limit, exists == 1, fingerprint, anchor)
}

func scopedFileMonitorKernelResponse(in core.AppModuleInput, snapshot core.FileMonitorEventSnapshot, rows []fileMonitorKernelBatch,
	total, limit int, available bool, fingerprint string, anchor int64) (map[string]any, error) {
	out := fileMonitorKernelResponse(rows, total, in.Offset, limit, available)
	if snapshot.Requested {
		digest := fileMonitorKernelSnapshotDigest(in, fingerprint, anchor, total, limit)
		if snapshot.Bound && (total != snapshot.Count || snapshot.Digest != digest) {
			return nil, core.ErrFileMonitorEventSnapshotExpired
		}
		if total > fileMonitorKernelRecords {
			return nil, errors.New("文件事件快照超出保留容量")
		}
		out["snapshot"] = fmt.Sprintf("%d.%d.%s", anchor, total, digest)
	}
	return out, nil
}

func (s *Service) fileMonitorKernelRoutes(m *http.ServeMux) {
	m.HandleFunc("GET /v1/app-modules/file-monitor/events", func(w http.ResponseWriter, r *http.Request) {
		in, snapshot, err := core.ParseFileMonitorEventQuery(r.URL.Query())
		if err != nil {
			respond(w, 400, map[string]string{"error": "事件筛选无效"})
			return
		}
		s.mu.Lock()
		defer s.mu.Unlock()
		out, err := s.readFileMonitorKernel(in, snapshot)
		if errors.Is(err, core.ErrFileMonitorEventSnapshotExpired) {
			respond(w, 409, map[string]string{"error": err.Error(), "code": core.FileMonitorEventSnapshotExpiredCode, "operation_id": ""})
			return
		}
		if err != nil {
			respond(w, 409, map[string]string{"error": fmt.Sprint(err)})
			return
		}
		respond(w, 200, out)
	})
}
