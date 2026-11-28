//go:build linux

package executor

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"local/panel/internal/core"
	"local/panel/internal/runtimecatalog"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"syscall"
	"time"
)

// Ordinary restoration has its own journal. Never mutate the old archive
// transaction as though an intentionally archived site were a failed archive.
type archiveRestoreSourceFile struct {
	Kind     string              `json:"kind"`
	Identity archiveFileIdentity `json:"identity"`
	Data     []byte              `json:"data"`
}
type siteArchiveRestoreRecord struct {
	Apache          *archiveApacheSnapshot     `json:"current_apache,omitempty"`
	ApacheCleanup   string                     `json:"apache_stage_cleanup,omitempty"`
	SourceCleanup   string                     `json:"source_apache_stage_cleanup,omitempty"`
	Request         core.ApplyRequest          `json:"request"`
	Source          siteArchiveRecord          `json:"source"`
	Files           []archiveRestoreSourceFile `json:"source_files"`
	BindingIdentity archiveFileIdentity        `json:"binding_identity"`
	SHA             string                     `json:"snapshot_sha256"`
	Phase           string                     `json:"phase"`
	Result          core.ApplyResult           `json:"result"`
	Error           string                     `json:"error,omitempty"`
	Updated         string                     `json:"updated_at"`
}
type siteArchiveRestoreTransition struct {
	s      *Service
	record siteArchiveRestoreRecord
}

func (s *Service) siteArchiveRestoreDir() string {
	return filepath.Join(s.Config.StateDir, "site-archive-restores")
}
func (s *Service) siteArchiveRestoreHistoryDir() string {
	return filepath.Join(s.Config.StateDir, "site-archive-restore-history")
}
func archiveRestoreHash(v siteArchiveRestoreRecord) string {
	v.ApacheCleanup, v.SourceCleanup = "", ""
	v.SHA, v.Phase, v.Updated = "", "", ""
	v.Result = core.ApplyResult{}
	v.Error = ""
	b, _ := json.Marshal(v)
	return core.Hash(string(b))
}
func validArchiveRestoreSource(in core.ApplyRequest, source siteArchiveRecord) bool {
	intent := in.ArchiveRestore
	if source.Apache != nil && (intent == nil || intent.ApacheReleaseID != source.Apache.ReleaseID) {
		return false
	}
	return core.ValidSiteArchiveRestoreRequest(in) && source.Request.Operation == "archive" && source.Request.ArchiveRestore == nil && (in.Site.Settings.WebServer == "apache" || len(source.Request.Sites) == 0) && archiveApacheSnapshotShape(source) && source.Phase == "committed" && source.Result.Status == "archived" && !source.Result.Restored && source.SHA == archiveSnapshotHash(source) && source.SHA == intent.SnapshotSHA && source.Request.AttemptID == intent.SourceAttempt && source.Request.JobID == intent.SourceJobID && source.Request.Enabled == in.Enabled && reflect.DeepEqual(source.Request.Site, in.Site) && source.PoolActive == intent.PoolActive && source.PoolEnabled == intent.PoolEnabled && len(source.Config) > 0 && len(source.Marker) > 0 && source.ConfigIdentity.Inode != 0 && source.DirectoryIdentity.Inode != 0 && (in.Site.PHPVersionID == "" || source.Binding.Exists)
}
func archiveRestoreSourcePath(state string, in core.ApplyRequest, kind string) (string, error) {
	if !core.ValidSiteArchiveRestoreRequest(in) {
		return "", errors.New("归档恢复身份无效")
	}
	switch kind {
	case "manifest":
		return filepath.Join(state, "site-archive-manifests", in.Site.ID+".json"), nil
	case "legacy_transaction":
		return filepath.Join(state, "site-archive-transactions", in.ArchiveRestore.SourceAttempt+".json"), nil
	}
	return "", errors.New("未知恢复资料来源")
}

func readArchiveRestorePrivateFile(path string) ([]byte, archiveFileIdentity, error) {
	if err := archivePrivateDirectory(filepath.Dir(path)); err != nil {
		return nil, archiveFileIdentity{}, err
	}
	id, err := archiveIdentity(path, false)
	if err != nil {
		return nil, id, err
	}
	st, err := os.Lstat(path)
	if err != nil {
		return nil, id, err
	}
	owner, ok := st.Sys().(*syscall.Stat_t)
	if !ok || owner.Uid != uint32(os.Geteuid()) || st.Mode().Perm() != 0600 {
		return nil, id, errors.New("恢复资料必须仅执行器可读写")
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, id, err
	}
	b, err := io.ReadAll(io.LimitReader(f, 4*1024*1024+1))
	err = errors.Join(err, f.Close())
	if err == nil && len(b) > 4*1024*1024 {
		err = errors.New("恢复资料超限")
	}
	if err == nil {
		actual, e := archiveIdentity(path, false)
		if e != nil || actual != id {
			err = errors.Join(e, errors.New("读取期间恢复资料身份变化"))
		}
	}
	return b, id, err
}
func validateArchiveRestoreRecord(v siteArchiveRestoreRecord) error {
	if !validArchiveRestoreSource(v.Request, v.Source) || v.SHA != archiveRestoreHash(v) || len(v.Files) < 1 || len(v.Files) > 2 {
		return errors.New("恢复事务原身份、来源或摘要损坏")
	}
	if !archiveRestoreApacheShape(v) {
		return errors.New("恢复事务当前 Apache 配置快照损坏")
	}
	for _, cleanup := range []string{v.ApacheCleanup, v.SourceCleanup} {
		if cleanup != "" && (v.Apache == nil || cleanup != "removing" && cleanup != "removed" || v.Phase != "awaiting_core" && v.Phase != "compensated" && v.Phase != "finalized") {
			return errors.New("恢复事务交换资料清理状态损坏")
		}
	}
	if v.SourceCleanup != "" && v.Phase == "compensated" || v.Apache != nil && v.Phase == "finalized" && (v.ApacheCleanup != "removed" || v.Error == "" && v.SourceCleanup != "removed") {
		return errors.New("Apache 恢复终态清理记录不完整或消费了失败恢复的原归档")
	}
	if v.Source.Binding.Exists != (v.BindingIdentity.Inode != 0) {
		return errors.New("恢复 PHP 绑定身份损坏")
	}
	seen := map[string]bool{}
	for _, f := range v.Files {
		var source siteArchiveRecord
		if f.Kind != "manifest" && f.Kind != "legacy_transaction" || seen[f.Kind] || f.Identity.Inode == 0 || json.Unmarshal(f.Data, &source) != nil || !validArchiveRestoreSource(v.Request, source) {
			return errors.New("恢复事务来源文件损坏或重复")
		}
		seen[f.Kind] = true
	}
	if !seen[v.Request.ArchiveRestore.Source] || v.Request.ArchiveRestore.Source == "legacy_transaction" && seen["manifest"] {
		return errors.New("恢复事务来源类别不匹配")
	}
	if _, err := time.Parse(time.RFC3339Nano, v.Updated); err != nil {
		return err
	}
	switch v.Phase {
	case "prepared", "restoring", "compensating":
	case "compensated":
		if !v.Result.Restored || v.Result.Status != "archived" || v.Error == "" {
			return errors.New("恢复失败回归档结果无效")
		}
	case "committing", "consuming", "awaiting_core":
		if v.Result.Restored || v.Result.Status != v.Request.Site.Status || v.Error != "" {
			return errors.New("恢复提交结果无效")
		}
	case "finalized":
		if !(v.Result.Status == v.Request.Site.Status && !v.Result.Restored && v.Error == "" || v.Result.Restored && v.Result.Status == "archived" && v.Error != "") {
			return errors.New("已确认恢复结果无效")
		}
	default:
		return errors.New("未知恢复事务阶段")
	}
	return nil
}
func readSiteArchiveRestores(dir string) ([]siteArchiveRestoreRecord, error) {
	entries, err := os.ReadDir(dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if err = archivePrivateDirectory(dir); err != nil {
		return nil, err
	}
	if len(entries) > 1024 {
		return nil, errors.New("恢复事务数量超限")
	}
	out := []siteArchiveRestoreRecord{}
	totalBytes := 0
	for _, item := range entries {
		path := filepath.Join(dir, item.Name())
		b, _, err := readArchiveRestorePrivateFile(path)
		if err != nil {
			return nil, err
		}
		totalBytes += len(b)
		if totalBytes > 32*1024*1024 {
			return nil, errors.New("活动恢复记录总量超限，保留保护")
		}
		if strings.HasPrefix(item.Name(), ".panel-write-") {
			continue
		}
		var v siteArchiveRestoreRecord
		dec := json.NewDecoder(bytes.NewReader(b))
		dec.DisallowUnknownFields()
		if err = dec.Decode(&v); err != nil {
			return nil, err
		}
		if dec.Decode(&struct{}{}) != io.EOF || item.Name() != v.Request.AttemptID+".json" {
			return nil, errors.New("恢复事务文件身份无效")
		}
		if err = validateArchiveRestoreRecord(v); err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, nil
}
func (t *siteArchiveRestoreTransition) phase(phase string) error {
	allowed := map[string][]string{
		"": {"prepared"}, "prepared": {"restoring", "compensating"},
		"restoring": {"compensating", "committing"}, "compensating": {"compensating", "compensated"},
		"committing": {"consuming"}, "consuming": {"consuming", "awaiting_core"},
		"awaiting_core": {"awaiting_core", "finalized"}, "compensated": {"finalized"},
	}
	ok := false
	for _, next := range allowed[t.record.Phase] {
		ok = ok || next == phase
	}
	if t.record.Phase == "compensated" && phase == "compensated" && t.record.Apache != nil && t.record.ApacheCleanup != "" {
		ok = true
	}
	if !ok {
		return errors.New("恢复事务阶段不可跳过、重放或回退")
	}
	v := t.record
	v.Phase, v.Updated = phase, time.Now().UTC().Format(time.RFC3339Nano)
	if err := validateArchiveRestoreRecord(v); err != nil {
		return err
	}
	dir := t.s.siteArchiveRestoreDir()
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	if err := archivePrivateDirectory(dir); err != nil {
		return err
	}
	path := filepath.Join(dir, v.Request.AttemptID+".json")
	if _, err := os.Lstat(path); err == nil {
		b, _, err := readArchiveRestorePrivateFile(path)
		if err != nil {
			return err
		}
		var old siteArchiveRestoreRecord
		if json.Unmarshal(b, &old) != nil || validateArchiveRestoreRecord(old) != nil || old.SHA != v.SHA || old.Phase != t.record.Phase {
			return errors.New("已有恢复事务被替换，拒绝覆盖")
		}
		advance := func(from, to string) bool {
			return from == to || from == "" && to == "removing" || from == "removing" && to == "removed"
		}
		if !advance(old.ApacheCleanup, v.ApacheCleanup) || !advance(old.SourceCleanup, v.SourceCleanup) || old.Phase == "compensated" && phase == "compensated" && old.ApacheCleanup == v.ApacheCleanup {
			return errors.New("Apache 恢复清理进度不可跳过、回退或空重放")
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	} else if phase != "prepared" || t.record.Phase != "" {
		return errors.New("恢复事务持久记录缺失，不能重新创建后续阶段")
	}
	b, err := json.Marshal(v)
	if err != nil || len(b) > 4*1024*1024 {
		return errors.Join(err, errors.New("恢复事务序列化或大小异常"))
	}
	if err = atomicWrite(path, b, 0600); err != nil {
		return err
	}
	t.record = v
	return nil
}
func (s *Service) siteArchiveRestoreTransaction(in core.ApplyRequest) (*siteArchiveRestoreTransition, error) {
	items, err := readSiteArchiveRestores(s.siteArchiveRestoreDir())
	if err != nil {
		return nil, err
	}
	for _, v := range items {
		if v.Request.AttemptID == in.AttemptID {
			if siteApplyHash(v.Request) != siteApplyHash(in) {
				return nil, errors.New("同一次恢复不能更换原请求")
			}
			return &siteArchiveRestoreTransition{s, v}, nil
		}
	}
	if !core.ValidSiteArchiveRestoreRequest(in) {
		return nil, errors.New("恢复请求身份无效")
	}
	b, _, err := readArchiveRestorePrivateFile(filepath.Join(s.siteArchiveRestoreHistoryDir(), in.AttemptID+".json"))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var v siteArchiveRestoreRecord
	decoder := json.NewDecoder(bytes.NewReader(b))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&v) != nil || decoder.Decode(&struct{}{}) != io.EOF || validateArchiveRestoreRecord(v) != nil || v.Phase != "finalized" || v.Request.AttemptID != in.AttemptID || siteApplyHash(v.Request) != siteApplyHash(in) {
		return nil, errors.New("历史恢复记录身份或结果损坏")
	}
	return &siteArchiveRestoreTransition{s, v}, nil
}

// Caller holds admission, shared Nginx, runtime-use and per-site locks. This
// creates only private intent; no website path is moved before it is durable.
func (s *Service) prepareSiteArchiveRestore(ctx context.Context, in core.ApplyRequest) (*siteArchiveRestoreTransition, error) {
	return s.prepareSiteArchiveRestoreIntent(ctx, in, true)
}
func (s *Service) prepareSiteArchiveRestoreIntent(ctx context.Context, in core.ApplyRequest, checkExecution bool) (_ *siteArchiveRestoreTransition, retErr error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if !core.ValidSiteArchiveRestoreRequest(in) {
		return nil, errors.New("恢复请求无效")
	}
	if old, err := s.siteArchiveRestoreTransaction(in); err != nil || old != nil {
		return old, err
	}
	if err := s.siteArchiveRestoreGlobalGuard(in.AttemptID); err != nil {
		return nil, err
	}
	sources, err := s.trustedSiteArchiveSources()
	if err != nil {
		return nil, err
	}
	source, ok := sources[in.Site.ID]
	if !ok || source.kind != in.ArchiveRestore.Source || !validArchiveRestoreSource(in, source.record) {
		return nil, errors.New("原归档来源或完整网站身份已变化")
	}
	tr := &siteArchiveTransition{s, source.record}
	if err = tr.verifyArchivedReadOnly(ctx); err != nil {
		return nil, err
	}
	if err = s.archiveRestoreManagedDomains(in.Site); err != nil {
		return nil, err
	}
	if err = s.archiveRestoreRuntimeFiles(in.Site); err != nil {
		return nil, err
	}
	if err = s.archiveRestoreApacheRuntimeFiles(in.Site, in.ArchiveRestore.ApacheReleaseID); err != nil {
		return nil, err
	}
	if s.Config.SitesDir == "/srv/panel/sites" {
		if err = s.archiveRestoreLoadedDomains(ctx, in.Site, false); err != nil {
			return nil, err
		}
		if checkExecution {
			if err = s.archiveRestorePHPExecution(ctx, in.Site); err != nil {
				return nil, err
			}
		}
	}
	if in.Site.Settings.TLS != nil {
		cert, err := (certificateFS{root: filepath.Join(s.Config.SystemRoot, certificateRoot)}).load(in.Site.Settings.TLS.CertificateID)
		if err != nil {
			return nil, err
		}
		if cert.ChainSHA != in.ArchiveRestore.CertificateSHA {
			return nil, errors.New("原恢复证书链摘要已变化")
		}
		if err = cert.ValidateDomains(in.Site.Domain, in.Site.Settings.Domains, time.Now()); err != nil {
			return nil, err
		}
	}
	t := &siteArchiveRestoreTransition{s: s, record: siteArchiveRestoreRecord{Request: in, Source: source.record}}
	defer func() {
		if retErr != nil && t.record.Apache != nil {
			_, err := os.Lstat(filepath.Join(s.siteArchiveRestoreDir(), in.AttemptID+".json"))
			if errors.Is(err, os.ErrNotExist) {
				retErr = errors.Join(retErr, t.apache().discardPreparedApacheStage())
			}
		}
	}()
	if in.Site.Settings.WebServer == "apache" {
		if !tr.validApacheSnapshot() {
			return nil, errors.New("原归档 Apache 设置或历史配置证据损坏")
		}
		r, _ := runtimecatalog.Find(source.record.Apache.ReleaseID)
		current := t.apache()
		if err = current.prepareApacheSnapshotIntent(ctx, r, source.record.Apache.Active, source.record.Apache.Enabled); err != nil {
			return nil, err
		}
		t.record.Apache = current.record.Apache
	}
	for _, kind := range []string{"manifest", "legacy_transaction"} {
		path, err := archiveRestoreSourcePath(s.Config.StateDir, in, kind)
		if err != nil {
			return nil, err
		}
		if _, err = os.Lstat(path); errors.Is(err, os.ErrNotExist) {
			continue
		} else if err != nil {
			return nil, err
		}
		b, id, err := readArchiveRestorePrivateFile(path)
		if err != nil {
			return nil, err
		}
		t.record.Files = append(t.record.Files, archiveRestoreSourceFile{kind, id, b})
	}
	t.record.SHA = archiveRestoreHash(t.record)
	if err = ctx.Err(); err != nil {
		return nil, err
	}
	if source.record.Binding.Exists {
		if err = t.prepareBinding(); err != nil {
			return nil, err
		}
		t.record.SHA = archiveRestoreHash(t.record)
	}
	if err = ctx.Err(); err != nil {
		return nil, err
	}
	if err = t.phase("prepared"); err != nil {
		return nil, err
	}
	return t, nil
}

func (t *siteArchiveRestoreTransition) privateBinding() string {
	return filepath.Join(t.s.Config.SystemRoot, phpConfigRoot, "restore-bindings", t.record.Request.AttemptID+".json")
}
func archiveRestoreWriteExclusive(path string, data []byte) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".panel-write-")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer os.Remove(tmp)
	if err = f.Chmod(0600); err == nil {
		_, err = f.Write(data)
	}
	if err == nil {
		err = f.Sync()
	}
	if err = errors.Join(err, f.Close()); err != nil {
		return err
	}
	return archiveRename(tmp, path)
}
func (t *siteArchiveRestoreTransition) prepareBinding() error {
	dir := filepath.Dir(t.privateBinding())
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	if err := archivePrivateDirectory(dir); err != nil {
		return err
	}
	if _, err := os.Lstat(t.privateBinding()); errors.Is(err, os.ErrNotExist) {
		if err = archiveRestoreWriteExclusive(t.privateBinding(), t.record.Source.Binding.Data); err != nil {
			return err
		}
	} else if err != nil {
		return err
	}
	b, id, err := readArchiveRestorePrivateFile(t.privateBinding())
	if err != nil || !bytes.Equal(b, t.record.Source.Binding.Data) {
		return errors.Join(err, errors.New("恢复私有绑定与原资料不一致"))
	}
	t.record.BindingIdentity = id
	return nil
}
func (t *siteArchiveRestoreTransition) bindingLocation() (string, error) {
	if !t.record.Source.Binding.Exists {
		if exists(t.archive().binding()) {
			return "", errors.New("恢复期间出现未知 PHP 绑定")
		}
		return "", nil
	}
	if err := archivePrivateDirectory(filepath.Dir(t.privateBinding())); err != nil {
		return "", err
	}
	return archiveLocation(t.privateBinding(), t.archive().binding(), false, t.record.BindingIdentity, t.record.Source.Binding.Data)
}
func (s *Service) siteArchiveRestoreGlobalGuard(own string) error {
	queue, err := readSiteApplyRecords(s.siteApplyDir())
	if err != nil {
		return err
	}
	for _, v := range queue {
		if v.Request.Operation == "restore_archive" && v.ID != own && !v.Acknowledged {
			return errors.New("归档恢复执行尚未核对并确认，保留全局保护")
		}
	}
	items, err := readSiteArchiveRestores(s.siteArchiveRestoreDir())
	if err != nil {
		return err
	}
	for _, v := range items {
		if v.Request.AttemptID != own && v.Phase != "finalized" {
			return fmt.Errorf("网站恢复事务 %s 未确认，保留共享配置与运行环境保护", v.Request.JobID)
		}
	}
	return nil
}

func (t *siteArchiveRestoreTransition) sourceHistoryDir() string {
	return filepath.Join(t.s.Config.StateDir, "site-archive-source-history", t.record.Request.AttemptID)
}
func (t *siteArchiveRestoreTransition) sourceLocations() ([][2]string, error) {
	var out [][2]string
	for _, dir := range []string{filepath.Dir(t.sourceHistoryDir()), t.sourceHistoryDir()} {
		if _, err := os.Lstat(dir); err == nil {
			if err = archivePrivateDirectory(dir); err != nil {
				return nil, err
			}
		} else if !errors.Is(err, os.ErrNotExist) {
			return nil, err
		}
	}
	seen := map[string]bool{}
	for _, source := range t.record.Files {
		seen[source.Kind] = true
		from, err := archiveRestoreSourcePath(t.s.Config.StateDir, t.record.Request, source.Kind)
		if err != nil {
			return nil, err
		}
		to := filepath.Join(t.sourceHistoryDir(), source.Kind+".json")
		if _, err = archiveLocation(from, to, false, source.Identity, source.Data); err != nil {
			return nil, err
		}
		out = append(out, [2]string{from, to})
	}
	for _, kind := range []string{"manifest", "legacy_transaction"} {
		if seen[kind] {
			continue
		}
		path, err := archiveRestoreSourcePath(t.s.Config.StateDir, t.record.Request, kind)
		if err != nil {
			return nil, err
		}
		if _, err = os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
			return nil, errors.Join(err, errors.New("恢复期间出现未预留的归档资料"))
		}
	}
	return out, nil
}

// Called only after validating the Core ACK against the current queue receipt.
// No mutation lock is acquired here: the durable guard already excludes other
// writers, and taking a Web lock while holding the queue mutex would deadlock.
func (t *siteArchiveRestoreTransition) acknowledge(v siteApplyRecord, expected core.SiteApplyAcknowledgement) error {
	if v.RequestSHA != siteApplyHash(t.record.Request) || siteApplyHash(v.Request) != v.RequestSHA || v.ID != t.record.Request.AttemptID || v.JobID != t.record.Request.JobID || v.SiteID != t.record.Request.Site.ID || !reflect.DeepEqual(v.Result, t.record.Result) || v.Error != t.record.Error || core.ValidateSiteApplyAcknowledgement(expected, siteApplyReceipt(v)) != nil {
		return errors.New("恢复确认与当前持久请求或结果不一致")
	}
	if t.record.Error == "" && v.State != "succeeded" || t.record.Error != "" && v.State != "failed" {
		return errors.New("恢复确认终态不符")
	}
	if t.record.Phase == "finalized" {
		return t.retainFinalized()
	}
	locations, err := t.sourceLocations()
	if err != nil {
		return err
	}
	switch t.record.Phase {
	case "awaiting_core":
		if err = t.verifyLiveReadOnly(context.Background()); err != nil {
			return err
		}
		for _, pair := range locations {
			if exists(pair[0]) || !exists(pair[1]) {
				return errors.New("原归档来源尚未全部安全保留到历史")
			}
		}
	case "compensated":
		if err = t.verifyApacheCurrent(context.Background(), false); err != nil {
			return err
		}
		if err = t.archive().verifyArchivedReadOnly(context.Background()); err != nil {
			return err
		}
		for _, pair := range locations {
			if !exists(pair[0]) || exists(pair[1]) {
				return errors.New("回归档后的原资料未保持")
			}
		}
	default:
		return errors.New("恢复尚未达到可确认终态")
	}
	if err = t.cleanupApacheStages(); err != nil {
		return err
	}
	if err = t.phase("finalized"); err != nil {
		return err
	}
	return t.retainFinalized()
}

// Finalized journals are immutable history, read by attempt rather than scanned
// on every mutation. Their original inode and bytes survive the move.
func (t *siteArchiveRestoreTransition) retainFinalized() error {
	if t.record.Phase != "finalized" || validateArchiveRestoreRecord(t.record) != nil {
		return errors.New("恢复未确认，不能转入历史")
	}
	dir := t.s.siteArchiveRestoreHistoryDir()
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	if err := archivePrivateDirectory(dir); err != nil {
		return err
	}
	from := filepath.Join(t.s.siteArchiveRestoreDir(), t.record.Request.AttemptID+".json")
	to := filepath.Join(dir, t.record.Request.AttemptID+".json")
	data, _ := json.Marshal(t.record)
	if exists(from) {
		b, _, err := readArchiveRestorePrivateFile(from)
		if err != nil || !bytes.Equal(b, data) {
			return errors.Join(err, errors.New("已确认恢复记录在归置前变化"))
		}
		return archiveRename(from, to)
	}
	b, _, err := readArchiveRestorePrivateFile(to)
	if err != nil || !bytes.Equal(b, data) {
		return errors.Join(err, errors.New("已确认恢复记录历史不一致"))
	}
	return errors.Join(archiveSyncDir(t.s.siteArchiveRestoreDir()), archiveSyncDir(dir))
}

// A durable commit point precedes consuming both permanent and legacy sources.
// The original files retain their inode and exact bytes in private history.
// A crash after either move reconciles forward using the pinned transaction.
func (t *siteArchiveRestoreTransition) consumeSources() error {
	if t.record.Phase != "committing" && t.record.Phase != "consuming" && t.record.Phase != "awaiting_core" {
		return errors.New("恢复尚未提交，不能消费原归档资料")
	}
	if err := t.verifyLiveReadOnly(context.Background()); err != nil {
		return err
	}
	for _, dir := range []string{filepath.Dir(t.sourceHistoryDir()), t.sourceHistoryDir()} {
		if err := os.MkdirAll(dir, 0700); err != nil {
			return err
		}
		if err := archivePrivateDirectory(dir); err != nil {
			return err
		}
	}
	locations, err := t.sourceLocations()
	if err != nil {
		return err
	}
	if t.record.Phase != "awaiting_core" {
		if err = t.phase("consuming"); err != nil {
			return err
		}
	}
	for _, pair := range locations {
		if exists(pair[0]) {
			if err = archiveRename(pair[0], pair[1]); err != nil {
				return err
			}
		}
	}
	if _, err = t.sourceLocations(); err != nil {
		return err
	}
	return t.phase("awaiting_core")
}

func siteArchiveRestoreRuntimeReferences(stateDir, release string) ([]core.RuntimeReference, error) {
	items, err := readSiteArchiveRestores(filepath.Join(stateDir, "site-archive-restores"))
	if err != nil {
		return nil, err
	}
	out := []core.RuntimeReference{}
	for _, v := range items {
		if v.Request.Site.PHPVersionID == release && v.Phase != "finalized" {
			out = append(out, core.RuntimeReference{Kind: "site_archive_restore", ID: v.Request.AttemptID, Name: v.Request.Site.Name + " · 恢复保护", State: v.Phase})
		}
		if v.Apache != nil && v.Apache.ReleaseID == release && v.Phase != "finalized" {
			out = append(out, core.RuntimeReference{Kind: "site_archive_restore", ID: v.Request.AttemptID, Name: v.Request.Site.Name + " · Apache 恢复保护", State: v.Phase})
		}
	}
	return out, nil
}
