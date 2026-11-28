//go:build linux

package executor

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"golang.org/x/sys/unix"
	"io"
	"local/panel/internal/core"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

type archiveFileIdentity struct {
	Device uint64 `json:"device"`
	Inode  uint64 `json:"inode"`
}
type siteArchiveRecord struct {
	Apache            *archiveApacheSnapshot `json:"apache,omitempty"`
	ApacheCleanup     string                 `json:"apache_stage_cleanup,omitempty"`
	Request           core.ApplyRequest      `json:"request"`
	Config            []byte                 `json:"config"`
	Marker            []byte                 `json:"marker"`
	ConfigIdentity    archiveFileIdentity    `json:"config_identity"`
	DirectoryIdentity archiveFileIdentity    `json:"directory_identity"`
	Binding           workerFileSnapshot     `json:"binding"`
	PoolActive        bool                   `json:"pool_active"`
	PoolEnabled       bool                   `json:"pool_enabled"`
	SHA               string                 `json:"snapshot_sha256"`
	Phase             string                 `json:"phase"`
	Result            core.ApplyResult       `json:"result"`
	UpdatedAt         string                 `json:"updated_at"`
}
type siteArchiveTransition struct {
	s      *Service
	record siteArchiveRecord
}

func (s *Service) siteArchiveTransactionDir() string {
	return filepath.Join(s.Config.StateDir, "site-archive-transactions")
}
func archiveSnapshotHash(v siteArchiveRecord) string {
	// Cleanup progress is a journal lifecycle field, never part of retained
	// website evidence. Omission keeps all historical Nginx hashes unchanged.
	v.ApacheCleanup = ""
	v.SHA = ""
	v.Phase = ""
	v.Result = core.ApplyResult{}
	v.UpdatedAt = ""
	b, _ := json.Marshal(v)
	return core.Hash(string(b))
}
func archiveIdentity(path string, dir bool) (archiveFileIdentity, error) {
	if e := ordinary(path, dir); e != nil {
		return archiveFileIdentity{}, e
	}
	st, e := os.Lstat(path)
	if e != nil {
		return archiveFileIdentity{}, e
	}
	v, ok := st.Sys().(*syscall.Stat_t)
	if !ok {
		return archiveFileIdentity{}, errors.New("归档路径身份不可核验")
	}
	return archiveFileIdentity{uint64(v.Dev), v.Ino}, nil
}
func archiveSyncDir(path string) error {
	f, e := os.Open(path)
	if e != nil {
		return e
	}
	defer f.Close()
	return f.Sync()
}
func archiveRename(from, to string) error {
	// Kernel-level exclusivity also covers a target created after validation.
	if e := unix.Renameat2(unix.AT_FDCWD, from, unix.AT_FDCWD, to, unix.RENAME_NOREPLACE); e != nil {
		return e
	}
	return errors.Join(archiveSyncDir(filepath.Dir(from)), archiveSyncDir(filepath.Dir(to)))
}

func archivePrivateDirectory(path string) error {
	if e := ordinary(path, true); e != nil {
		return e
	}
	st, e := os.Lstat(path)
	if e != nil {
		return e
	}
	owner, ok := st.Sys().(*syscall.Stat_t)
	if !ok || owner.Uid != uint32(os.Geteuid()) || st.Mode().Perm() != 0700 {
		return errors.New("归档或事务目录必须由执行器拥有且仅其可访问")
	}
	return nil
}
func (t *siteArchiveTransition) config() string {
	return filepath.Join(t.s.Config.ConfDir, t.record.Request.Site.ID+".conf")
}
func (t *siteArchiveTransition) archivedConfig() string {
	return filepath.Join(filepath.Dir(t.s.Config.ConfDir), "sites-archive", t.record.Request.Site.ID+".conf")
}
func (t *siteArchiveTransition) directory() string {
	return filepath.Join(t.s.Config.SitesDir, t.record.Request.Site.ID)
}
func (t *siteArchiveTransition) archivedDirectory() string {
	return filepath.Join(t.s.Config.SitesDir, ".archives", t.record.Request.Site.ID)
}
func (t *siteArchiveTransition) binding() string {
	return filepath.Join(t.s.Config.SystemRoot, phpConfigRoot, "bindings", t.record.Request.Site.ID+".json")
}
func (t *siteArchiveTransition) previousStatus() string {
	if t.record.Request.Enabled {
		return "running"
	}
	return "stopped"
}
func (t *siteArchiveTransition) phase(phase string) error {
	t.record.Phase = phase
	t.record.UpdatedAt = time.Now().UTC().Format(time.RFC3339Nano)
	dir := t.s.siteArchiveTransactionDir()
	if e := os.MkdirAll(dir, 0700); e != nil {
		return e
	}
	if e := archivePrivateDirectory(dir); e != nil {
		return e
	}
	if t.record.SHA != archiveSnapshotHash(t.record) {
		return errors.New("归档快照摘要不匹配")
	}
	b, e := json.Marshal(t.record)
	if e != nil {
		return e
	}
	if len(b) > 4*1024*1024 {
		return errors.New("归档快照超限")
	}
	return atomicWrite(filepath.Join(dir, t.record.Request.AttemptID+".json"), b, 0600)
}
func readSiteArchiveTransactions(dir string) ([]siteArchiveRecord, error) {
	return readSiteArchiveRecords(dir, false)
}
func readSiteArchiveManifests(dir string) ([]siteArchiveRecord, error) {
	return readSiteArchiveRecords(dir, true)
}
func readSiteArchiveRecords(dir string, retained bool) ([]siteArchiveRecord, error) {
	entries, e := os.ReadDir(dir)
	if errors.Is(e, os.ErrNotExist) {
		return nil, nil
	}
	if e != nil {
		return nil, e
	}
	if e = archivePrivateDirectory(dir); e != nil {
		return nil, e
	}
	if len(entries) > 1024 {
		return nil, errors.New("归档事务数量超限")
	}
	var out []siteArchiveRecord
	for _, entry := range entries {
		p := filepath.Join(dir, entry.Name())
		if e = ordinary(p, false); e != nil {
			return nil, e
		}
		if strings.HasPrefix(entry.Name(), ".panel-write-") {
			continue
		}
		st, e := os.Lstat(p)
		if e != nil {
			return nil, e
		}
		owner, ok := st.Sys().(*syscall.Stat_t)
		if !ok || owner.Uid != uint32(os.Geteuid()) || st.Mode().Perm() != 0600 {
			return nil, errors.New("归档事务权限或所有者异常")
		}
		id := strings.TrimSuffix(entry.Name(), ".json")
		if !core.ValidID(id) || entry.Name() != id+".json" {
			return nil, errors.New("未知归档事务文件")
		}
		f, e := os.Open(p)
		if e != nil {
			return nil, e
		}
		b, e := io.ReadAll(io.LimitReader(f, 4*1024*1024+1))
		ce := f.Close()
		if e = errors.Join(e, ce); e != nil {
			return nil, e
		}
		if len(b) > 4*1024*1024 {
			return nil, errors.New("归档快照超限")
		}
		var v siteArchiveRecord
		if e = json.Unmarshal(b, &v); e != nil {
			return nil, e
		}
		fileID := v.Request.AttemptID
		if retained {
			fileID = v.Request.Site.ID
		}
		if fileID != id || !core.ValidID(v.Request.AttemptID) || !core.ValidID(v.Request.JobID) || !core.ValidID(v.Request.Site.ID) || !core.ValidDomain(v.Request.Site.Domain) || v.Request.Operation != "archive" || !archiveApacheSnapshotShape(v) || v.SHA != archiveSnapshotHash(v) || v.ConfigIdentity.Inode == 0 || v.DirectoryIdentity.Inode == 0 || len(v.Config) == 0 || len(v.Marker) == 0 {
			return nil, errors.New("归档事务身份或快照损坏")
		}
		if _, e = time.Parse(time.RFC3339Nano, v.UpdatedAt); e != nil {
			return nil, e
		}
		if v.Request.Site.PHPVersionID != "" && (!validPoolSite(v.Request.Site) || !v.Binding.Exists) {
			return nil, errors.New("归档 PHP 池快照无效")
		}
		switch v.Phase {
		case "prepared", "publishing", "retaining", "committed", "compensating", "restored":
		default:
			return nil, errors.New("归档事务阶段无效")
		}
		if (v.Phase == "committed" || v.Phase == "retaining") && (v.Result.Status != "archived" || v.Result.Restored) {
			return nil, errors.New("归档完成回执无效")
		}
		if retained && (v.Phase != "committed" || v.Result.Status != "archived") {
			return nil, errors.New("长期归档清单未完成提交")
		}
		if retained && v.ApacheCleanup != "" {
			return nil, errors.New("长期归档清单不能包含交换文件清理进度")
		}
		out = append(out, v)
	}
	return out, nil
}
func (s *Service) siteArchiveTransaction(in core.ApplyRequest) (*siteArchiveTransition, error) {
	items, e := readSiteArchiveTransactions(s.siteArchiveTransactionDir())
	if e != nil {
		return nil, e
	}
	for _, v := range items {
		if v.Request.AttemptID == in.AttemptID {
			if siteApplyHash(v.Request) != siteApplyHash(in) {
				return nil, errors.New("归档恢复请求与原快照不匹配")
			}
			return &siteArchiveTransition{s, v}, nil
		}
	}
	return nil, nil
}
func (s *Service) prepareSiteArchive(ctx context.Context, in core.ApplyRequest) (_ *siteArchiveTransition, retErr error) {
	t := &siteArchiveTransition{s: s, record: siteArchiveRecord{Request: in}}
	defer func() {
		if retErr == nil || t.record.Apache == nil {
			return
		}
		// A failed fsync can follow a successful journal rename. Preserve any
		// journal or uncertain path instead of deleting its recovery material.
		_, err := os.Lstat(filepath.Join(s.siteArchiveTransactionDir(), in.AttemptID+".json"))
		if errors.Is(err, os.ErrNotExist) {
			retErr = errors.Join(retErr, t.discardPreparedApacheStage())
		}
	}()
	for _, root := range []string{filepath.Dir(t.archivedConfig()), filepath.Dir(t.archivedDirectory())} {
		if e := os.MkdirAll(root, 0700); e != nil {
			return nil, e
		}
		if e := archivePrivateDirectory(root); e != nil {
			return nil, e
		}
	}
	if exists(t.archivedConfig()) || exists(t.archivedDirectory()) {
		return nil, errors.New("归档目标已存在但没有本次恢复快照，拒绝覆盖")
	}
	var e error
	if t.record.ConfigIdentity, e = archiveIdentity(t.config(), false); e != nil {
		return nil, e
	}
	if t.record.DirectoryIdentity, e = archiveIdentity(t.directory(), true); e != nil {
		return nil, e
	}
	config, e := workerSnapshotBytes(t.config(), false)
	if e != nil {
		return nil, e
	}
	t.record.Config = config.Data
	marker, e := workerSnapshotBytes(filepath.Join(t.directory(), ".panel-site.json"), false)
	if e != nil {
		return nil, e
	}
	t.record.Marker = marker.Data
	var owner map[string]string
	if json.Unmarshal(marker.Data, &owner) != nil || owner["id"] != in.Site.ID || owner["domain"] != in.Site.Domain {
		return nil, errors.New("网站目录归属标记不匹配")
	}
	if e = ordinary(filepath.Dir(t.binding()), true); e != nil && !errors.Is(e, os.ErrNotExist) {
		return nil, e
	}
	if t.record.Binding, e = workerSnapshotBytes(t.binding(), true); e != nil {
		return nil, e
	}
	if t.record.Binding.Exists {
		var bound core.Site
		if json.Unmarshal(t.record.Binding.Data, &bound) != nil || bound.ID != in.Site.ID || bound.Domain != in.Site.Domain || bound.PHPVersionID != in.Site.PHPVersionID {
			return nil, errors.New("原 PHP 绑定与待归档网站不匹配")
		}
	}
	if in.Site.PHPVersionID != "" {
		if !t.record.Binding.Exists {
			return nil, errors.New("原 PHP 绑定缺失")
		}
		intent, e := s.poolIntent(ctx, in.Site)
		if e != nil {
			return nil, e
		}
		t.record.PoolActive = intent.active
		t.record.PoolEnabled = intent.enabled
	}
	if in.Site.Settings.WebServer == "apache" {
		r, e := apacheRelease()
		if e != nil {
			return nil, e
		}
		if e = t.prepareApacheSnapshot(ctx, r); e != nil {
			return nil, e
		}
	}
	if e = t.verifyFiles(false); e != nil {
		return nil, e
	}
	if e = t.checkBinding(false); e != nil {
		return nil, e
	}
	t.record.SHA = archiveSnapshotHash(t.record)
	if e = t.phase("prepared"); e != nil {
		return nil, e
	}
	return t, nil
}

// Rename keeps inode identity. Recovery never overwrites a changed marker,
// foreign replacement, symlink or two simultaneously present locations.
func archiveLocation(from, to string, dir bool, id archiveFileIdentity, data []byte) (string, error) {
	var found string
	for _, p := range []string{from, to} {
		actual, e := archiveIdentity(p, dir)
		if errors.Is(e, os.ErrNotExist) {
			continue
		}
		if e != nil {
			return "", e
		}
		if found != "" || actual != id {
			return "", errors.New("归档路径已被外部替换或两处同时存在")
		}
		if !dir {
			b, e := workerSnapshotBytes(p, false)
			if e != nil {
				return "", e
			}
			if !bytes.Equal(b.Data, data) {
				return "", errors.New("网站配置已被外部修改")
			}
		}
		found = p
	}
	if found == "" {
		return "", errors.New("原网站配置或目录缺失")
	}
	return found, nil
}
func (t *siteArchiveTransition) checkFiles() error {
	for _, root := range []string{t.s.Config.ConfDir, t.s.Config.SitesDir, filepath.Dir(t.archivedConfig()), filepath.Dir(t.archivedDirectory())} {
		if e := ordinary(root, true); e != nil {
			return e
		}
	}
	if _, e := archiveLocation(t.config(), t.archivedConfig(), false, t.record.ConfigIdentity, t.record.Config); e != nil {
		return e
	}
	dir, e := archiveLocation(t.directory(), t.archivedDirectory(), true, t.record.DirectoryIdentity, nil)
	if e != nil {
		return e
	}
	b, e := workerSnapshotBytes(filepath.Join(dir, ".panel-site.json"), false)
	if e != nil {
		return e
	}
	if !bytes.Equal(b.Data, t.record.Marker) {
		return errors.New("网站归属标记已变化")
	}
	return nil
}
func (t *siteArchiveTransition) verifyFiles(archived bool) error {
	if e := t.checkFiles(); e != nil {
		return e
	}
	if exists(t.config()) == archived || exists(t.directory()) == archived {
		return errors.New("网站配置与目录归档状态不一致")
	}
	return nil
}
func (t *siteArchiveTransition) checkBinding(optionalRemoved bool) error {
	if e := ordinary(filepath.Dir(t.binding()), true); e != nil && !errors.Is(e, os.ErrNotExist) {
		return e
	}
	b, e := workerSnapshotBytes(t.binding(), true)
	if e != nil {
		return e
	}
	if !b.Exists && optionalRemoved {
		return nil
	}
	if b.Exists != t.record.Binding.Exists || !bytes.Equal(b.Data, t.record.Binding.Data) {
		return errors.New("PHP 绑定已被外部修改，拒绝覆盖")
	}
	return nil
}
func (t *siteArchiveTransition) reload(ctx context.Context) error {
	bin, e := t.s.nginxBinary()
	if e != nil {
		return e
	}
	if _, e = t.s.Config.Run(ctx, bin, "-t"); e != nil {
		return e
	}
	_, e = t.s.Config.Run(ctx, "/usr/bin/systemctl", "reload", "nginx")
	return e
}
func (t *siteArchiveTransition) verifyTarget(ctx context.Context) error {
	if e := t.verifyFiles(true); e != nil {
		return e
	}
	if e := t.checkBinding(true); e != nil {
		return e
	}
	if exists(t.binding()) {
		return errors.New("归档后仍存在生效 PHP 绑定")
	}
	if e := t.verifyApacheTarget(ctx); e != nil {
		return e
	}
	if t.record.Request.Site.PHPVersionID != "" {
		intent, e := t.s.poolIntent(ctx, t.record.Request.Site)
		if e != nil {
			return e
		}
		if intent.active || intent.enabled {
			return errors.New("已归档 PHP 池仍运行或开机启用")
		}
		if e = t.s.poolStopped(ctx, t.record.Request.Site); e != nil {
			return e
		}
	}
	return t.reload(ctx)
}
func (t *siteArchiveTransition) restore(ctx context.Context) error {
	// Validate every source before the first compensation write.
	if e := t.checkFiles(); e != nil {
		return e
	}
	if e := t.checkBinding(true); e != nil {
		return e
	}
	if e := t.checkApacheSnapshot(); e != nil {
		return e
	}
	if e := t.phase("compensating"); e != nil {
		return e
	}
	if exists(t.archivedDirectory()) {
		if e := archiveRename(t.archivedDirectory(), t.directory()); e != nil {
			return e
		}
	}
	if exists(t.archivedConfig()) {
		if e := archiveRename(t.archivedConfig(), t.config()); e != nil {
			return e
		}
	}
	if t.record.Binding.Exists && !exists(t.binding()) {
		if e := atomicWrite(t.binding(), t.record.Binding.Data, 0600); e != nil {
			return e
		}
	}
	if t.record.Request.Site.PHPVersionID != "" {
		if e := t.s.restorePHPPool(ctx, t.record.Request.Site, phpPoolIntent{t.record.PoolActive, t.record.PoolEnabled}); e != nil {
			return e
		}
	}
	if e := t.restoreApacheSnapshot(ctx); e != nil {
		return e
	}
	if e := t.reload(ctx); e != nil {
		return e
	}
	if e := t.verifyFiles(false); e != nil {
		return e
	}
	if e := t.checkBinding(false); e != nil {
		return e
	}
	if t.s.Config.SitesDir == "/srv/panel/sites" {
		// Nginx reload only submits SIGHUP. Old workers can briefly serve the
		// archived generation, even though every original file and service has
		// already been restored. Prove the exact original ingress on fresh
		// connections before deciding whether compensation is complete.
		checking := t.record.Request.Site
		checking.Status = t.previousStatus()
		if e := waitArchiveRestoreIngress(ctx, func(probeCtx context.Context) error {
			return verifySiteIngress(probeCtx, checking, false)
		}); e != nil {
			return e
		}
		// The health location is independent of the backend. Keep explicitly
		// inactive Apache/PHP intent instead of starting it for a homepage probe.
		if t.record.Apache != nil && !t.record.Apache.Active || t.record.Request.Site.PHPVersionID != "" && !t.record.PoolActive {
			return t.phase("restored")
		}
		if e := t.s.verifyWorkerSite(ctx, t.record.Request.Site, t.record.Request.Enabled, t.record.Request.AttemptID+"-archive-restore"); e != nil {
			return e
		}
	}
	return t.phase("restored")
}
func (t *siteArchiveTransition) recover(ctx context.Context) (core.ApplyResult, error) {
	if t.record.Phase == "committed" || t.record.Phase == "retaining" {
		// Once an archive may have a retained manifest, only reconcile forward.
		// Reopening it would bypass Core's released-domain conflict checks.
		result := core.ApplyResult{Status: "needs_attention", Steps: []core.Step{}}
		if e := t.verifyTarget(ctx); e != nil {
			return result, e
		}
		if e := t.retainManifest(); e != nil {
			return result, e
		}
		t.manifestRetainedResult()
		if t.record.Phase == "retaining" {
			if e := t.phase("committed"); e != nil {
				return result, e
			}
		}
		return t.record.Result, nil
	}
	result := core.ApplyResult{Status: "needs_attention", Steps: []core.Step{}}
	if e := t.restore(ctx); e != nil {
		return result, e
	}
	result.Restored = true
	result.Status = t.previousStatus()
	result.Steps = append(result.Steps, core.Step{Time: core.Now(), Message: "归档执行中断后已核对恢复原网站、PHP 绑定和运行状态；可明确重试"})
	return result, errors.New("原归档操作未完成，网站已恢复")
}
func (s *Service) siteArchiveGlobalGuard(own string) error {
	items, e := readSiteArchiveTransactions(s.siteArchiveTransactionDir())
	if e != nil {
		return e
	}
	for _, v := range items {
		if v.Request.AttemptID != own && v.Phase != "committed" && v.Phase != "restored" {
			return fmt.Errorf("网站归档事务 %s 尚未恢复", v.Request.JobID)
		}
	}
	return nil
}
func (s *Service) siteOperationRecoveryPending(in core.ApplyRequest) (bool, error) {
	if in.Operation == "restore_archive" {
		if !validRootArchiveRestoreRequest(in) {
			return false, errors.New("归档恢复持久请求无效")
		}
		_, err := s.siteArchiveRestoreTransaction(in)
		// Missing journal means only that recovery may inspect the original
		// archive. The worker must prove and compensate it before any ACK.
		return err == nil, err
	}
	if in.Operation == "archive" {
		t, e := s.siteArchiveTransaction(in)
		return t != nil, e
	}
	return s.siteWorkerRecoveryPending(in)
}
func (s *Service) recoverSiteOperation(in core.ApplyRequest) (core.ApplyResult, error, bool) {
	if in.Operation == "restore_archive" {
		result, err := s.runArchivedSiteRestore(context.Background(), in, true)
		return result, err, true
	}
	if in.Operation != "archive" {
		return s.recoverSiteWorkerOperation(in)
	}
	t, e := s.siteArchiveTransaction(in)
	if e != nil {
		return core.ApplyResult{}, e, true
	}
	if t == nil {
		return core.ApplyResult{}, nil, false
	}
	lock, e := nginxLockContext(context.Background(), s.Config.StateDir)
	if e != nil {
		return core.ApplyResult{}, e, true
	}
	defer lock.Close()
	s.mu.Lock()
	defer s.mu.Unlock()
	use, e := s.lockRuntimeUse()
	if e != nil {
		return core.ApplyResult{}, e, true
	}
	defer use()
	files := s.lockSiteWorkerFiles(in.Site.ID)
	defer files()
	result, e := t.recover(context.Background())
	return result, e, true
}
func (s *Service) removeSiteArchiveTransaction(id string) error {
	items, e := readSiteArchiveTransactions(s.siteArchiveTransactionDir())
	if e != nil {
		return e
	}
	for _, v := range items {
		if v.Request.AttemptID == id {
			if v.Phase != "committed" && v.Phase != "restored" {
				return errors.New("不能清理未决归档恢复快照")
			}
			if v.Phase == "committed" {
				// Upgrade old committed snapshots before removing their last copy.
				if e = (&siteArchiveTransition{s, v}).retainManifest(); e != nil {
					return e
				}
			}
			if e = (&siteArchiveTransition{s, v}).pruneApacheStage(); e != nil {
				return e
			}
			return errors.Join(os.Remove(filepath.Join(s.siteArchiveTransactionDir(), id+".json")), archiveSyncDir(s.siteArchiveTransactionDir()))
		}
	}
	return nil
}
