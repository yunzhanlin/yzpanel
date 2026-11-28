//go:build linux

package executor

import (
	"archive/tar"
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"time"

	"filippo.io/age"
	"golang.org/x/sys/unix"
	"local/panel/internal/core"
)

const wafNativeLogFormat = "panel-native-waf-log-history-v1"
const wafNativeLogManifestMax = 32 << 10
const wafNativeLogPlainMax = (wafBodyLogArchiveLimit + 1) * wafBodyLogLimit

// A chain is flattened: one current snapshot group plus at most 63 previously
// recovered groups, with a shared byte ceiling rather than a multiplied quota.
const wafNativeLogChainFormat = "panel-native-waf-log-history-v2"
const wafNativeLogChainManifestMax = 16 << 20
const wafNativeLogChainPlainMax int64 = 1 << 30
const wafNativeLogCipherMax = wafNativeLogChainPlainMax + wafNativeLogChainPlainMax/50 + wafNativeLogChainManifestMax + 2<<20

type wafNativeLogMember struct {
	Path    string             `json:"path"`
	Bytes   int64              `json:"bytes"`
	SHA256  string             `json:"sha256"`
	Archive *wafBodyLogArchive `json:"archive,omitempty"`
	Index   []byte             `json:"index,omitempty"`
}

type wafNativeLogManifest struct {
	Format        string                 `json:"format"`
	CreatedAt     string                 `json:"created_at"`
	ControlSHA256 string                 `json:"control_sha256"`
	PolicySHA256  string                 `json:"policy_sha256"`
	EngineJobID   string                 `json:"engine_job_id"`
	Revision      int64                  `json:"revision"`
	Members       []wafNativeLogMember   `json:"members"`
	Recovered     []wafNativeLogAncestor `json:"recovered,omitempty"`
}

type WAFNativeLogReport struct {
	Format                   string `json:"format"`
	RecoveredGroups          int    `json:"recovered_groups,omitempty"`
	RecoveredSnapshots       int    `json:"recovered_snapshots,omitempty"`
	RecoveredPlainBytes      int64  `json:"recovered_plain_bytes,omitempty"`
	ControlSHA256            string `json:"control_sha256"`
	EngineJobID              string `json:"engine_job_id"`
	Revision                 int64  `json:"revision"`
	Archives                 int    `json:"archives"`
	CurrentSnapshotBytes     int64  `json:"current_snapshot_bytes"`
	PlainBytes               int64  `json:"plain_bytes"`
	CipherBytes              int64  `json:"cipher_bytes"`
	CipherSHA256             string `json:"cipher_sha256"`
	ManifestSHA256           string `json:"manifest_sha256"`
	Published                bool   `json:"published"`
	HistoryRestored          bool   `json:"history_restored"`
	TargetCurrentLogReplaced bool   `json:"target_current_log_replaced"`
	WholeMachineRestored     bool   `json:"whole_machine_restored"`
}

func nativeLogSourcePolicy(v verifiedSystemBundle) (core.WAFConfig, error) {
	var manifest softwareManifest
	raw := v.files["etc/panel/security-apps/nginx-waf.json"]
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if len(raw) == 0 || len(raw) > 128<<10 || validateWAFRotationJSONShape(raw) != nil || d.Decode(&manifest) != nil || d.Decode(new(any)) != io.EOF || manifest.ID != "nginx-waf" || !wafNativeRecoveryVersion(manifest.Version) {
		return core.WAFConfig{}, errors.New("native log history requires a current authenticated WAF manifest")
	}
	cfg, err := core.DecodeWAFConfig(manifest.Settings)
	if err != nil || cfg.Body == nil || !core.ValidID(cfg.Body.EngineJobID) || core.ValidateWAFBodyLogRotationSource(cfg) != nil {
		return cfg, errors.New("native log history source policy is invalid")
	}
	return cfg, nil
}

func decodeWAFNativeLogManifest(raw []byte, v verifiedSystemBundle) (wafNativeLogManifest, WAFNativeLogReport, error) {
	var m wafNativeLogManifest
	var r WAFNativeLogReport
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if len(raw) > wafNativeLogManifestMax || validateWAFRotationJSONShape(raw) != nil || d.Decode(&m) != nil || d.Decode(new(any)) != io.EOF || m.Format != wafNativeLogFormat || len(m.Recovered) != 0 || m.ControlSHA256 != v.digest || len(m.Members) < 1 || len(m.Members) > wafBodyLogArchiveLimit+1 {
		return m, r, errors.New("native log history identity, format or members differ")
	}
	cfg, err := nativeLogSourcePolicy(v)
	if err != nil || m.PolicySHA256 != wafNativeBackupDigest(v.files["etc/panel/security-apps/nginx-waf.json"]) || m.EngineJobID != cfg.Body.EngineJobID || m.Revision != cfg.Policy.Revision {
		return m, r, errors.New("native log history does not belong to this authenticated policy")
	}
	if _, err = time.Parse(time.RFC3339, m.CreatedAt); err != nil {
		return m, r, err
	}
	previous := ""
	var total int64
	for i, entry := range m.Members {
		if entry.Bytes < 0 || entry.Bytes > wafBodyLogLimit || !wafLogDigestValid(entry.SHA256) {
			return m, r, errors.New("native log history member size or digest invalid")
		}
		total += entry.Bytes
		if total > wafNativeLogPlainMax {
			return m, r, errors.New("native log history exceeds bounded capacity")
		}
		if i == 0 {
			if entry.Path != "current.log" || entry.Archive != nil || len(entry.Index) != 0 {
				return m, r, errors.New("native log history current snapshot invalid")
			}
			continue
		}
		a := entry.Archive
		if a == nil || !core.ValidID(a.ID) || a.ID <= previous || a.State != "completed" || a.Bytes != entry.Bytes || a.Bytes == 0 || a.SHA256 != entry.SHA256 || entry.Path != "archives/"+a.ID+".log" || len(entry.Index) == 0 || len(entry.Index) > 1024 || !validWAFRotationTime(a.CapturedAt) {
			return m, r, errors.New("native log history archive identity or state invalid; incomplete source retained")
		}
		var index wafBodyLogArchive
		d := json.NewDecoder(bytes.NewReader(entry.Index))
		d.DisallowUnknownFields()
		if validateWAFRotationJSONShape(entry.Index) != nil || d.Decode(&index) != nil || d.Decode(new(any)) != io.EOF || index != *a {
			return m, r, errors.New("native log history original index differs")
		}
		previous = a.ID
	}
	r = WAFNativeLogReport{Format: m.Format, ControlSHA256: m.ControlSHA256, EngineJobID: m.EngineJobID, Revision: m.Revision, Archives: len(m.Members) - 1, CurrentSnapshotBytes: m.Members[0].Bytes, PlainBytes: total, ManifestSHA256: wafNativeBackupDigest(raw)}
	return m, r, nil
}

// Both passes use the same opened inode. Concurrent append/truncate/rename or
// ownership/mode changes fail export instead of claiming a stable log snapshot.
func nativeLogCopy(ctx context.Context, f *os.File, dst io.Writer, entry wafNativeLogMember) error {
	return nativeLogCopyAt(ctx, f, dst, entry, func(st *unix.Stat_t) error { return unix.Lstat(f.Name(), st) })
}

func nativeLogCopyAt(ctx context.Context, f *os.File, dst io.Writer, entry wafNativeLogMember, namedStat func(*unix.Stat_t) error) error {
	var before, after unix.Stat_t
	if err := unix.Fstat(int(f.Fd()), &before); err != nil {
		return err
	}
	if before.Size != entry.Bytes || before.Size < 0 || before.Size > wafBodyLogLimit || before.Mode&07777 != 0600 && before.Mode&07777 != 0640 || before.Nlink != 1 || before.Mode&unix.S_IFMT != unix.S_IFREG {
		return errors.New("native log source size changed")
	}
	var original unix.Stat_t
	if err := namedStat(&original); err != nil || !sameRecoveryStageSource(before, original) {
		return errors.New("native log source path no longer names the opened file")
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return err
	}
	h := sha256.New()
	buf := make([]byte, 256<<10)
	var copied int64
	for copied < entry.Bytes {
		if err := ctx.Err(); err != nil {
			return err
		}
		next := int64(len(buf))
		if entry.Bytes-copied < next {
			next = entry.Bytes - copied
		}
		n, err := io.ReadFull(f, buf[:next])
		if err != nil {
			return err
		}
		if _, err = io.MultiWriter(dst, h).Write(buf[:n]); err != nil {
			return err
		}
		copied += int64(n)
	}
	var extra [1]byte
	if n, err := f.Read(extra[:]); n != 0 || err != io.EOF {
		return errors.New("native log source grew")
	}
	if err := unix.Fstat(int(f.Fd()), &after); err != nil {
		return err
	}
	if !sameRecoveryStageSource(before, after) || hex.EncodeToString(h.Sum(nil)) != entry.SHA256 {
		return errors.New("native log source identity or digest changed")
	}
	if err := namedStat(&original); err != nil || !sameRecoveryStageSource(after, original) {
		return errors.New("native log source name changed during export")
	}
	return nil
}

func captureNativeLogMembers(ctx context.Context, s *Service) ([]wafNativeLogMember, []*os.File, error) {
	files := []*os.File{}
	members := []wafNativeLogMember{}
	fail := func(err error) ([]wafNativeLogMember, []*os.File, error) {
		for _, f := range files {
			_ = f.Close()
		}
		return nil, nil, err
	}
	current, err := s.openWAFBodyLog(false, false)
	if err != nil {
		return fail(err)
	}
	files = append(files, current)
	archives, err := s.wafBodyLogArchives()
	if err != nil {
		return fail(err)
	}
	sort.Slice(archives, func(i, j int) bool { return archives[i].ID < archives[j].ID })
	for i := 0; i <= len(archives); i++ {
		entry := wafNativeLogMember{Path: "current.log"}
		f := current
		if i > 0 {
			a := archives[i-1]
			if a.State != "completed" {
				return fail(errors.New("incomplete or retained source log needs explicit review; history not exported"))
			}
			f, err = s.openWAFBodyLogArchive(a.ID)
			if err != nil {
				return fail(err)
			}
			files = append(files, f)
			index, sha, e := s.readWAFBodyLogIndex(a.ID)
			if e != nil || index != a {
				return fail(errors.New("native log original index changed"))
			}
			entry.Path, entry.Archive = "archives/"+a.ID+".log", &a
			entry.Index, e = readPrivateSystemRestoreFile(filepath.Join(s.wafBodyLogArchiveDirectory(), a.ID+".json"), 1024)
			if e != nil || wafNativeBackupDigest(entry.Index) != sha {
				return fail(errors.New("native log original index identity changed"))
			}
		}
		var before, after unix.Stat_t
		if err = unix.Fstat(int(f.Fd()), &before); err != nil {
			return fail(err)
		}
		if before.Size < 0 || before.Size > wafBodyLogLimit {
			return fail(errors.New("native log source exceeds bounds"))
		}
		h := sha256.New()
		if _, err = f.Seek(0, io.SeekStart); err != nil {
			return fail(err)
		}
		n, e := io.Copy(h, io.LimitReader(f, before.Size+1))
		if err = unix.Fstat(int(f.Fd()), &after); err != nil || e != nil || n != before.Size || !sameRecoveryStageSource(before, after) {
			return fail(errors.New("native log source changed during inventory"))
		}
		entry.Bytes, entry.SHA256 = n, hex.EncodeToString(h.Sum(nil))
		if entry.Archive != nil && (entry.Bytes != entry.Archive.Bytes || entry.SHA256 != entry.Archive.SHA256) {
			return fail(errors.New("native log archive differs from original index"))
		}
		members = append(members, entry)
	}
	return members, files, nil
}

func processNativeLogStream(ctx context.Context, src io.Reader, password string, v verifiedSystemBundle, stage *recoverySetStage) (WAFNativeLogReport, error) {
	var r WAFNativeLogReport
	identity, err := age.NewScryptIdentity(password)
	if err != nil {
		return r, err
	}
	identity.SetMaxWorkFactor(18)
	plain, err := age.Decrypt(src, identity)
	if err != nil {
		return r, errors.New("native log history authentication failed")
	}
	compressed := bufio.NewReader(plain)
	gz, err := gzip.NewReader(compressed)
	if err != nil {
		return r, err
	}
	defer gz.Close()
	gz.Multistream(false)
	bounded := &io.LimitedReader{R: gz, N: wafNativeLogChainPlainMax + wafNativeLogChainManifestMax + 2<<20}
	tr := tar.NewReader(bounded)
	h, err := tr.Next()
	if err != nil || h.Name != "manifest.json" || h.Typeflag != tar.TypeReg || h.Mode != 0600 || h.Size < 1 || h.Size > wafNativeLogChainManifestMax {
		return r, errors.New("native log history manifest header invalid")
	}
	raw, err := io.ReadAll(io.LimitReader(tr, h.Size+1))
	if err != nil || int64(len(raw)) != h.Size {
		return r, errors.New("native log history manifest incomplete")
	}
	m, r, groups, err := decodeNativeLogEnvelope(raw, v)
	if err != nil {
		return r, err
	}
	if stage != nil {
		if err = stage.checkSpace(r.PlainBytes + int64(len(raw)) + 2<<20); err != nil {
			return r, err
		}
		if err = stage.writeBytes("manifest.json", raw); err != nil {
			return r, err
		}
	}
	for _, group := range groups {
		if stage != nil && m.Format == wafNativeLogChainFormat {
			if err = stage.writeBytes(group.prefix+"manifest.json", group.raw); err != nil {
				return r, err
			}
		}
		for _, entry := range group.manifest.Members {
			if err = ctx.Err(); err != nil {
				return r, err
			}
			h, err = tr.Next()
			name := group.prefix + entry.Path
			if err != nil || h.Name != name || h.Typeflag != tar.TypeReg || h.Mode != 0600 || h.Size != entry.Bytes {
				return r, errors.New("native log history member path/type/mode/size differs")
			}
			if err = consumeRecoverySetMember(ctx, tr, entry.Bytes, entry.SHA256, name, stage); err != nil {
				return r, err
			}
			if stage != nil && entry.Archive != nil {
				if err = stage.writeBytes(group.prefix+"archives/"+entry.Archive.ID+".json", entry.Index); err != nil {
					return r, err
				}
			}
		}
	}
	if _, err = tr.Next(); err != io.EOF {
		return r, errors.New("native log history contains extra members")
	}
	tail, err := io.ReadAll(io.LimitReader(bounded, 1025))
	if err != nil || len(tail) > 1024 || len(bytes.Trim(tail, "\x00")) != 0 || bounded.N == 0 {
		return r, errors.New("native log history trailer invalid")
	}
	if _, err = compressed.ReadByte(); err != io.EOF {
		return r, errors.New("native log history extra encrypted data or authentication failure")
	}
	return r, nil
}

func ExportWAFNativeLogHistory(ctx context.Context, control, passFile, output string) (WAFNativeLogReport, error) {
	var r WAFNativeLogReport
	if os.Geteuid() != 0 || !filepath.IsAbs(output) || filepath.Clean(output) != output || !strings.HasSuffix(output, ".pwaflogs.age") {
		return r, errors.New("native log export requires root and a new private absolute .pwaflogs.age file")
	}
	v, _, password, err := loadRecoverySetSource(control, passFile)
	if err != nil {
		return r, err
	}
	return exportWAFNativeLogsVerified(ctx, v, password, output)
}

func exportWAFNativeLogsVerified(ctx context.Context, v verifiedSystemBundle, password, output string) (WAFNativeLogReport, error) {
	var r WAFNativeLogReport
	if os.Geteuid() != 0 || !filepath.IsAbs(output) || filepath.Clean(output) != output || !strings.HasSuffix(output, ".pwaflogs.age") || validateBackupPassphrase(password) != nil {
		return r, errors.New("invalid native history export destination or passphrase")
	}
	cfg, err := nativeLogSourcePolicy(v)
	if err != nil {
		return r, err
	}
	s := nativeWAFService()
	lock, err := s.lockWAFConfiguration()
	if err != nil {
		return r, err
	}
	defer lock.Close()
	manifestPath := s.softwareManifestPath("nginx-waf")
	current, err := readPrivateSystemRestoreFile(manifestPath, 128<<10)
	if err != nil || !bytes.Equal(current, v.files["etc/panel/security-apps/nginx-waf.json"]) {
		return r, errors.New("current WAF policy differs from control snapshot")
	}
	if err = s.wafBodyLogHealthUnderLock(ctx, lock); err != nil {
		return r, err
	}
	members, files, err := captureNativeLogMembers(ctx, s)
	if err != nil {
		return r, err
	}
	defer func() {
		for _, f := range files {
			_ = f.Close()
		}
	}()
	m := wafNativeLogManifest{Format: wafNativeLogFormat, CreatedAt: core.Now(), ControlSHA256: v.digest, PolicySHA256: wafNativeBackupDigest(current), EngineJobID: cfg.Body.EngineJobID, Revision: cfg.Policy.Revision, Members: members}
	ancestors, err := s.captureRecoveredNativeLogs(ctx)
	if err != nil {
		return r, err
	}
	m.Recovered = ancestors
	if len(ancestors) != 0 {
		m.Format = wafNativeLogChainFormat
	}
	raw, err := json.Marshal(m)
	if err != nil {
		return r, err
	}
	_, r, groups, err := decodeNativeLogEnvelope(raw, v)
	if err != nil {
		return r, err
	}
	dir, err := openPrivateBackupRoot(filepath.Dir(output))
	if err != nil {
		return r, err
	}
	defer dir.Close()
	var st unix.Stat_t
	if err = unix.Fstatat(int(dir.Fd()), filepath.Base(output), &st, unix.AT_SYMLINK_NOFOLLOW); err == nil {
		return r, errors.New("native log history destination exists; preserve it")
	} else if !errors.Is(err, unix.ENOENT) {
		return r, err
	}
	var fs unix.Statfs_t
	if err = unix.Fstatfs(int(dir.Fd()), &fs); err != nil {
		return r, err
	}
	if fs.Bsize <= 0 || fs.Bavail > uint64((1<<63-1)/fs.Bsize) || int64(fs.Bavail)*fs.Bsize < r.PlainBytes+r.PlainBytes/50+int64(len(raw))+2<<20 {
		return r, errors.New("native log export insufficient space")
	}
	fd, err := unix.Openat(int(dir.Fd()), ".", unix.O_TMPFILE|unix.O_RDWR|unix.O_CLOEXEC, 0600)
	if err != nil {
		return r, err
	}
	f := os.NewFile(uintptr(fd), "native log history private encrypted output")
	defer f.Close()
	hash := sha256.New()
	counter := &countingWriter{Writer: io.MultiWriter(f, hash)}
	recipient, err := age.NewScryptRecipient(password)
	if err != nil {
		return r, err
	}
	encrypted, err := age.Encrypt(counter, recipient)
	if err != nil {
		return r, err
	}
	gz := gzip.NewWriter(encrypted)
	tw := tar.NewWriter(gz)
	if err = writeRecoveryTarBytes(tw, "manifest.json", raw); err != nil {
		return r, err
	}
	for _, group := range groups {
		var history *os.Root
		if group.prefix != "" && group.prefix != "primary/" {
			var j wafNativeLogRecoveryJournal
			history, j, _, err = s.readRecoveredNativeLogGroup(ctx, group.report.CipherSHA256, true)
			if err != nil {
				return r, err
			}
			if !bytes.Equal(j.SourceManifest, group.raw) || !bytes.Equal(j.SourcePolicy, group.v.files["etc/panel/security-apps/nginx-waf.json"]) || nativeLogUnrestored(j.Report) != group.report {
				history.Close()
				return r, errors.New("recovered history changed during export")
			}
		}
		copyErr := func() error {
			if history != nil {
				defer history.Close()
			}
			for i, entry := range group.manifest.Members {
				if err := tw.WriteHeader(&tar.Header{Name: group.prefix + entry.Path, Typeflag: tar.TypeReg, Mode: 0600, Size: entry.Bytes, ModTime: time.Unix(0, 0)}); err != nil {
					return err
				}
				if history == nil {
					if err := nativeLogCopy(ctx, files[i], tw, entry); err != nil {
						return err
					}
				} else if err := copyRecoveredNativeLog(ctx, history, entry, tw); err != nil {
					return err
				}
			}
			return nil
		}()
		if copyErr != nil {
			return r, copyErr
		}
	}
	// Detect additions/removals, metadata and inode drift during the entire read.
	afterAncestors, err := s.captureRecoveredNativeLogs(ctx)
	if err != nil || !reflect.DeepEqual(ancestors, afterAncestors) {
		return r, errors.New("recovered history inventory changed during export")
	}
	if err = errors.Join(tw.Close(), gz.Close(), encrypted.Close()); err != nil {
		return r, err
	}
	if counter.N > wafNativeLogCipherMax {
		return r, errors.New("native log ciphertext exceeds bounds")
	}
	if err = f.Sync(); err != nil {
		return r, err
	}
	if _, err = f.Seek(0, io.SeekStart); err != nil {
		return r, err
	}
	r, err = processNativeLogStream(ctx, f, password, v, nil)
	if err != nil {
		return r, err
	}
	r.CipherBytes, r.CipherSHA256 = counter.N, hex.EncodeToString(hash.Sum(nil))
	if err = ctx.Err(); err != nil {
		return r, err
	}
	if err = unix.Linkat(fd, "", int(dir.Fd()), filepath.Base(output), unix.AT_EMPTY_PATH); err != nil {
		return r, err
	}
	r.Published = true
	return r, dir.Sync()
}

func InspectWAFNativeLogHistory(ctx context.Context, component, control, passFile string) (WAFNativeLogReport, error) {
	return withRecoveryPassphrase(passFile, func(password string) (WAFNativeLogReport, error) {
		return inspectWAFNativeLogHistoryPassword(ctx, component, control, password)
	})
}

func inspectWAFNativeLogHistoryPassword(ctx context.Context, component, control, password string) (WAFNativeLogReport, error) {
	var r WAFNativeLogReport
	if os.Geteuid() != 0 {
		return r, errors.New("native log inspection requires root")
	}
	v, _, _, err := loadRecoverySetSourcePassword(control, password)
	if err != nil {
		return r, err
	}
	root, err := os.OpenRoot("/")
	if err != nil {
		return r, err
	}
	defer root.Close()
	if !filepath.IsAbs(component) || filepath.Clean(component) != component {
		return r, errors.New("native log source path invalid")
	}
	f, err := openRootPathNoLinks(root, strings.TrimPrefix(component, "/"), os.O_RDONLY|unix.O_NONBLOCK, 0)
	if err != nil {
		return r, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || privateBackupEntry(info, false) != nil || info.Mode().Perm() != 0600 || info.Size() < 1 || info.Size() > wafNativeLogCipherMax {
		return r, errors.New("native log component is not a private bounded single-link file")
	}
	var before, after unix.Stat_t
	if err = unix.Fstat(int(f.Fd()), &before); err != nil {
		return r, err
	}
	h := sha256.New()
	reader := &countingReader{reader: io.TeeReader(io.LimitReader(f, info.Size()+1), h)}
	r, err = processNativeLogStream(ctx, reader, password, v, nil)
	if err != nil {
		return r, err
	}
	if err = unix.Fstat(int(f.Fd()), &after); err != nil {
		return r, err
	}
	if reader.n != info.Size() || !sameRecoveryStageSource(before, after) {
		return r, errors.New("native log component changed during authentication")
	}
	r.CipherBytes, r.CipherSHA256 = reader.n, hex.EncodeToString(h.Sum(nil))
	return r, nil
}
