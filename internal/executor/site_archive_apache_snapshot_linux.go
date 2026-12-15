//go:build linux

package executor

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"golang.org/x/sys/unix"
	"local/panel/internal/core"
	"local/panel/internal/runtimecatalog"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
)

// Both configurations have reserved inode identities before publication. An
// atomic exchange leaves the original inode in the private staging directory,
// including when the executor exits between the exchange and its next write.
const (
	apacheArchiveHistoricalFormat = 1
	apacheArchivePublishedFormat  = 2
)

type archiveApacheSnapshot struct {
	Format            int                 `json:"format"`
	RemoteIP          bool                `json:"remote_ip,omitempty"`
	ReleaseID         string              `json:"release_id"`
	Original          []byte              `json:"original"`
	Candidate         []byte              `json:"candidate"`
	OriginalIdentity  archiveFileIdentity `json:"original_identity"`
	CandidateIdentity archiveFileIdentity `json:"candidate_identity"`
	StageIdentity     archiveFileIdentity `json:"stage_directory_identity"`
	Mode              uint32              `json:"mode"`
	OriginalCount     int                 `json:"original_count"`
	CandidateCount    int                 `json:"candidate_count"`
	Active            bool                `json:"active"`
	Enabled           bool                `json:"enabled"`
	RestoreActive     bool                `json:"restore_active,omitempty"`
	RestoreEnabled    bool                `json:"restore_enabled,omitempty"`
}

func (t *siteArchiveTransition) apacheStageDir() string {
	kind := ".archive-transactions"
	if t.record.Request.Operation == "restore_archive" {
		kind = ".restore-transactions"
	}
	return filepath.Join(filepath.Dir(t.s.Config.ApacheSiteConfig), kind, t.record.Request.AttemptID)
}
func (t *siteArchiveTransition) apacheStageFile() string {
	return filepath.Join(t.apacheStageDir(), "exchange.conf")
}

// Ordinary apply can order vhosts differently after editing one site. Compare
// the complete header and exact site blocks without treating their order as
// content. The first vhost sets fallback routing, so preserve it.
func canonicalArchiveApacheConfig(content string) string {
	parts := strings.Split(content, "<VirtualHost 127.0.0.1:19080>\n")
	if len(parts) < 2 {
		return content
	}
	sort.Strings(parts[2:])
	return strings.Join(parts, "<VirtualHost 127.0.0.1:19080>\n")
}

func archiveApacheConfigurations(in core.ApplyRequest, r runtimecatalog.Release, sitesDir string, format int, remoteIP bool, original []byte) (string, int, string, int, error) {
	restore := in.Operation == "restore_archive"
	if in.Operation != "archive" && !restore || !core.ValidID(in.AttemptID) || !core.ValidID(in.JobID) || !core.ValidID(in.Site.ID) || in.Site.Settings.WebServer != "apache" || !restore && len(in.Sites) == 0 || len(in.Sites) > 1024 {
		return "", 0, "", 0, errors.New("Apache 归档必须冻结完整同伴网站和原操作身份")
	}
	ids, domains := map[string]bool{}, map[string]bool{}
	targetFound := false
	oldSites, peers := []core.Site{}, []core.Site{}
	for _, site := range in.Sites {
		if !core.ValidID(site.ID) || ids[site.ID] || core.ValidateSite(site.Name, site.Slug) != nil || !core.ValidDomain(site.Domain) || site.Status != "running" && site.Status != "stopped" {
			return "", 0, "", 0, errors.New("Apache 同伴网站身份、状态或重复项无效")
		}
		ids[site.ID] = true
		site.Settings = core.DefaultSiteSettings(site.Settings)
		if e := core.ValidateSiteSettings(site.Settings, site.Domain, site.PHPVersionID); e != nil {
			return "", 0, "", 0, e
		}
		for _, domain := range append([]string{site.Domain}, site.Settings.Domains...) {
			key := strings.ToLower(domain)
			if domains[key] {
				return "", 0, "", 0, errors.New("Apache 同伴网站存在冲突域名")
			}
			domains[key] = true
		}
		if site.ID == in.Site.ID {
			if restore {
				return "", 0, "", 0, errors.New("Apache 恢复当前同伴集合不得包含尚未恢复的原网站")
			}
			want := in.Site
			want.Settings = core.DefaultSiteSettings(want.Settings)
			want.Status = "stopped"
			if in.Enabled {
				want.Status = "running"
			}
			if !reflect.DeepEqual(site, want) {
				return "", 0, "", 0, errors.New("Apache 归档目标与冻结集合不匹配")
			}
			targetFound = true
		} else {
			peers = append(peers, site)
		}
		oldSites = append(oldSites, site)
	}
	if !restore && !targetFound {
		return "", 0, "", 0, errors.New("Apache 冻结集合缺少原网站")
	}
	// Settings are validated above. Only their original logical path belongs
	// in the config; physical ownership is checked before every exchange.
	logicalRoot := func(site core.Site, public string) (string, error) {
		return filepath.Join(public, core.DefaultSiteSettings(site.Settings).DocumentRoot), nil
	}
	if restore {
		target := in.Site
		target.Settings = core.DefaultSiteSettings(target.Settings)
		if core.ValidateSite(target.Name, target.Slug) != nil || !core.ValidDomain(target.Domain) || core.ValidateSiteSettings(target.Settings, target.Domain, target.PHPVersionID) != nil || target.Status != "running" && target.Status != "stopped" || in.Enabled != (target.Status == "running") {
			return "", 0, "", 0, errors.New("Apache 恢复原网站设置或运行意图无效")
		}
		for _, domain := range append([]string{target.Domain}, target.Settings.Domains...) {
			if domains[strings.ToLower(domain)] {
				return "", 0, "", 0, errors.New("Apache 恢复原域名已被当前同伴占用")
			}
		}
		oldSites = peers
		peers = append(append([]core.Site{}, peers...), target)
	}
	render := renderApacheSitesWithRoot
	if format == apacheArchivePublishedFormat {
		// Preserve the running order of surviving vhosts, including the
		// first (fallback) vhost. The full rendered blocks still need to
		// match the frozen site's identities and settings below.
		order := map[string]int{}
		for _, line := range strings.Split(string(original), "\n") {
			if id, ok := strings.CutPrefix(line, `  SetEnvIfExpr "true" PANEL_AW_SITE=`); ok && core.ValidID(id) && order[id] == 0 {
				order[id] = len(order) + 1
			}
		}
		position := func(site core.Site) int {
			if pos := order[site.ID]; pos != 0 {
				return pos
			}
			return len(order) + 1
		}
		sort.SliceStable(oldSites, func(i, j int) bool { return position(oldSites[i]) < position(oldSites[j]) })
		sort.SliceStable(peers, func(i, j int) bool { return position(peers[i]) < position(peers[j]) })
		render = func(r runtimecatalog.Release, sites []core.Site, dir string, root func(core.Site, string) (string, error)) (string, int, error) {
			text, n, err := renderApachePublishedSites(r, sites, dir, remoteIP, root)
			if err != nil {
				return "", 0, err
			}
			return preserveApacheTuning(string(original), text, n)
		}
	}
	old, oldCount, e := render(r, oldSites, sitesDir, logicalRoot)
	if e != nil {
		return "", 0, "", 0, e
	}
	next, count, e := render(r, peers, sitesDir, logicalRoot)
	logDirectory := apacheConfigurationLogDirectory(string(original))
	old = renderApacheSiteLogPaths(old, logDirectory)
	next = renderApacheSiteLogPaths(next, logDirectory)
	return old, oldCount, next, count, e
}

func (t *siteArchiveTransition) prepareApacheSnapshot(ctx context.Context, r runtimecatalog.Release) (retErr error) {
	return t.prepareApacheSnapshotIntent(ctx, r, false, false)
}

func (t *siteArchiveTransition) prepareApacheSnapshotIntent(ctx context.Context, r runtimecatalog.Release, originalActive, originalEnabled bool) (retErr error) {
	canonical, found := runtimecatalog.Find(r.ID)
	if !found || canonical != r || r.Family != "apache" {
		return errors.New("Apache 归档运行时不在精确审核目录中")
	}
	if e := t.checkApacheDirectories(); e != nil {
		return e
	}
	path := t.s.Config.ApacheSiteConfig
	if e := archiveOwnedDirectoryAncestors(filepath.Dir(path)); e != nil {
		return e
	}
	if e := ownedRuntimePath(path, false); e != nil {
		return e
	}
	id, e := archiveIdentity(path, false)
	if e != nil {
		return e
	}
	old, e := workerSnapshotBytes(path, false)
	if e != nil {
		return e
	}
	remoteIP := apachePublishedRemoteIP(r)
	oldExpected, oldCount, candidate, count, e := archiveApacheConfigurations(t.record.Request, r, t.s.Config.SitesDir, apacheArchivePublishedFormat, remoteIP, old.Data)
	if e != nil {
		return e
	}
	active, e := t.s.systemdUnitState(ctx, "is-active", "panel-apache")
	if e != nil {
		return e
	}
	enabled, e := t.s.systemdUnitState(ctx, "is-enabled", "panel-apache")
	if e != nil {
		return e
	}
	if !t.apacheSnapshotOriginalMatches(r, apacheArchivePublishedFormat, old.Data, oldExpected, oldCount, active) {
		return errors.New("当前 Apache 配置或活动状态与完整冻结网站不匹配")
	}
	st, e := os.Lstat(path)
	if e != nil {
		return e
	}
	mode := st.Mode().Perm()
	if mode&0222 != 0200 || mode&0111 != 0 || len(candidate) > 1024*1024 {
		return errors.New("Apache 配置权限或候选大小无效")
	}
	parent := filepath.Dir(t.apacheStageDir())
	if e = os.MkdirAll(parent, 0700); e != nil {
		return e
	}
	if e = archivePrivateDirectory(parent); e != nil {
		return e
	}
	if e = os.Mkdir(t.apacheStageDir(), 0700); e != nil {
		return fmt.Errorf("Apache 归档准备目录已存在或无法创建，保留资料: %w", e)
	}
	stageID, e := archiveIdentity(t.apacheStageDir(), true)
	if e != nil {
		return e
	}
	defer func() {
		if retErr != nil {
			// A failed lookup (including ENOTDIR) is not proof of absence.
			// Retain the exclusive stage if a journal exists or is uncertain;
			// never discard material an original durable intent may reference.
			journal := filepath.Join(t.s.siteArchiveTransactionDir(), t.record.Request.AttemptID+".json")
			if _, err := os.Lstat(journal); !errors.Is(err, os.ErrNotExist) {
				retErr = errors.Join(retErr, errors.New("原 Apache 归档事务未证明缺失；保留准备副本供核对"))
				return
			}
			var cleanupErr error
			if t.record.Apache != nil {
				cleanupErr = t.discardPreparedApacheStage()
			} else {
				cleanupErr = t.removeApacheStageFiles(stageID, archiveFileIdentity{}, nil, 0, true)
			}
			retErr = errors.Join(retErr, cleanupErr)
			if cleanupErr == nil {
				t.record.Apache = nil
			}
		}
	}()
	if e = errors.Join(archiveSyncDir(parent), archiveSyncDir(filepath.Dir(parent))); e != nil {
		return e
	}
	if e = atomicWrite(t.apacheStageFile(), []byte(candidate), mode); e != nil {
		return e
	}
	candidateID, e := archiveIdentity(t.apacheStageFile(), false)
	if e != nil {
		return e
	}
	t.record.Apache = &archiveApacheSnapshot{Format: apacheArchivePublishedFormat, RemoteIP: remoteIP, ReleaseID: r.ID, Original: old.Data, Candidate: []byte(candidate), OriginalIdentity: id, CandidateIdentity: candidateID, StageIdentity: stageID, Mode: uint32(mode), OriginalCount: oldCount, CandidateCount: count, Active: active, Enabled: enabled}
	if t.record.Request.Operation == "restore_archive" && count > 0 {
		t.record.Apache.RestoreActive, t.record.Apache.RestoreEnabled = active, enabled
		if oldCount == 0 {
			t.record.Apache.RestoreActive, t.record.Apache.RestoreEnabled = originalActive, originalEnabled
		}
	}
	return t.checkApacheSnapshot()
}

func (t *siteArchiveTransition) validApacheSnapshot() bool {
	v := t.record.Apache
	if t.record.Request.Site.Settings.WebServer != "apache" {
		return v == nil
	}
	if v == nil || !v.knownFormat() || v.StageIdentity.Inode == 0 || v.StageIdentity.Device != v.OriginalIdentity.Device || v.OriginalIdentity.Inode == 0 || v.CandidateIdentity.Inode == 0 || v.OriginalIdentity == v.CandidateIdentity || v.OriginalIdentity.Device != v.CandidateIdentity.Device || len(v.Original) == 0 || len(v.Original) > 1024*1024 || len(v.Candidate) == 0 || len(v.Candidate) > 1024*1024 || v.Mode&0222 != 0200 || v.Mode&0111 != 0 || v.Mode&^uint32(0777) != 0 {
		return false
	}
	if t.record.Request.Operation != "restore_archive" && (v.RestoreActive || v.RestoreEnabled) || t.record.Request.Operation == "restore_archive" && (v.CandidateCount == 0 && (v.RestoreActive || v.RestoreEnabled) || v.OriginalCount > 0 && (v.RestoreActive != v.Active || v.RestoreEnabled != v.Enabled)) {
		return false
	}
	r, found := runtimecatalog.Find(v.ReleaseID)
	if !found || r.Family != "apache" {
		return false
	}
	old, oldCount, next, count, e := archiveApacheConfigurations(t.record.Request, r, t.s.Config.SitesDir, v.Format, v.RemoteIP, v.Original)
	return e == nil && oldCount == v.OriginalCount && count == v.CandidateCount &&
		bytes.Equal([]byte(next), v.Candidate) && t.apacheSnapshotOriginalMatches(r, v.Format, v.Original, old, oldCount, v.Active)
}

func (v archiveApacheSnapshot) knownFormat() bool {
	return v.Format == apacheArchivePublishedFormat || v.Format == apacheArchiveHistoricalFormat && !v.RemoteIP
}

func (t *siteArchiveTransition) apacheSnapshotOriginalMatches(r runtimecatalog.Release, format int, original []byte, expected string, count int, active bool) bool {
	// The ordinary site lifecycle retains the previous bytes after stopping the last vhost.
	if count == 0 {
		return !active
	}
	current := canonicalArchiveApacheConfig(string(original))
	if current == canonicalArchiveApacheConfig(expected) {
		return true
	}
	if format != apacheArchivePublishedFormat {
		return false
	}
	// A format-1 archive or restore may have left this exact historical
	// rendering live. Keep those bytes as the rollback image.
	historical, oldCount, _, _, err := archiveApacheConfigurations(t.record.Request, r, t.s.Config.SitesDir, apacheArchiveHistoricalFormat, false, nil)
	return err == nil && oldCount == count && current == canonicalArchiveApacheConfig(historical)
}

func archiveApacheSnapshotShape(v siteArchiveRecord) bool {
	if v.Request.Site.Settings.WebServer == "nginx" {
		return v.Apache == nil && v.ApacheCleanup == ""
	}
	a := v.Apache
	if v.Request.Site.Settings.WebServer != "apache" || a == nil || !a.knownFormat() || a.RestoreActive || a.RestoreEnabled || a.StageIdentity.Inode == 0 || a.StageIdentity.Device != a.OriginalIdentity.Device || len(v.Request.Sites) == 0 || len(v.Request.Sites) > 1024 || a.OriginalIdentity.Inode == 0 || a.CandidateIdentity.Inode == 0 || a.OriginalIdentity == a.CandidateIdentity || a.OriginalIdentity.Device != a.CandidateIdentity.Device || len(a.Original) == 0 || len(a.Original) > 1024*1024 || len(a.Candidate) == 0 || len(a.Candidate) > 1024*1024 || a.Mode&0222 != 0200 || a.Mode&0111 != 0 || a.Mode&^uint32(0777) != 0 || a.OriginalCount < 0 || a.CandidateCount < 0 || a.OriginalCount-a.CandidateCount < 0 || a.OriginalCount-a.CandidateCount > 1 {
		return false
	}
	if v.ApacheCleanup != "" && (v.ApacheCleanup != "removing" && v.ApacheCleanup != "removed" || v.Phase != "committed" && v.Phase != "restored") {
		return false
	}
	r, found := runtimecatalog.Find(a.ReleaseID)
	return found && r.Family == "apache"
}

func (t *siteArchiveTransition) checkApacheSnapshot() error {
	if t.record.Apache == nil && t.record.Request.Site.Settings.WebServer != "apache" {
		return nil
	}
	if !t.validApacheSnapshot() {
		return errors.New("Apache 归档配置快照损坏")
	}
	if t.record.ApacheCleanup != "" {
		return errors.New("已确认归档正在清理历史交换文件，不再执行原归档补偿")
	}
	if e := archiveOwnedDirectoryAncestors(filepath.Dir(t.s.Config.ApacheSiteConfig)); e != nil {
		return e
	}
	if e := t.checkApacheDirectories(); e != nil {
		return e
	}
	if e := archivePrivateDirectory(filepath.Dir(t.apacheStageDir())); e != nil {
		return e
	}
	if e := archivePrivateDirectory(t.apacheStageDir()); e != nil {
		return e
	}
	stageID, e := archiveIdentity(t.apacheStageDir(), true)
	if e != nil || stageID != t.record.Apache.StageIdentity {
		return errors.Join(e, errors.New("Apache 交换目录被外部替换"))
	}
	v := t.record.Apache
	seen := map[archiveFileIdentity]bool{}
	for _, path := range []string{t.s.Config.ApacheSiteConfig, t.apacheStageFile()} {
		if e := ownedRuntimePath(path, false); e != nil {
			return e
		}
		id, e := archiveIdentity(path, false)
		if e != nil {
			return e
		}
		data, e := workerSnapshotBytes(path, false)
		if e != nil {
			return e
		}
		st, e := os.Lstat(path)
		if e != nil {
			return e
		}
		want := v.Original
		if id == v.CandidateIdentity {
			want = v.Candidate
		} else if id != v.OriginalIdentity {
			return errors.New("共享 Apache 配置被外部替换，拒绝覆盖")
		}
		if seen[id] || !bytes.Equal(data.Data, want) || uint32(st.Mode().Perm()) != v.Mode {
			return errors.New("共享 Apache 配置内容、权限或两处位置异常")
		}
		seen[id] = true
	}
	return nil
}

func (t *siteArchiveTransition) checkApacheDirectories() error {
	if e := archiveOwnedDirectoryAncestors(t.s.Config.SitesDir); e != nil {
		return e
	}
	// The target may be in either known location, but never both. Checking
	// bytes and inode first prevents relocating a foreign directory on retry.
	dir, e := archiveLocation(t.directory(), t.archivedDirectory(), true, t.record.DirectoryIdentity, nil)
	if e != nil {
		return e
	}
	if e = archiveOwnedDirectoryAncestors(dir); e != nil {
		return e
	}
	marker, e := workerSnapshotBytes(filepath.Join(dir, ".panel-site.json"), false)
	if e != nil || !bytes.Equal(marker.Data, t.record.Marker) {
		return errors.Join(e, errors.New("Apache 归档目录归属标记已变化"))
	}
	if _, e = websiteRoot(t.record.Request.Site, filepath.Join(dir, "public")); e != nil {
		return e
	}
	for _, site := range t.record.Request.Sites {
		if site.ID == t.record.Request.Site.ID || site.Status == "stopped" || core.DefaultSiteSettings(site.Settings).WebServer != "apache" {
			continue
		}
		if e = archiveOwnedDirectoryAncestors(filepath.Join(t.s.Config.SitesDir, site.ID)); e != nil {
			return e
		}
		if _, e = websiteRoot(site, filepath.Join(t.s.Config.SitesDir, site.ID, "public")); e != nil {
			return e
		}
	}
	return nil
}

func (t *siteArchiveTransition) exchangeApacheSnapshot(candidate bool) error {
	if e := t.checkApacheSnapshot(); e != nil {
		return e
	}
	v := t.record.Apache
	id, e := archiveIdentity(t.s.Config.ApacheSiteConfig, false)
	if e != nil {
		return e
	}
	want := v.OriginalIdentity
	if candidate {
		want = v.CandidateIdentity
	}
	if id == want {
		return nil
	}
	if e = unix.Renameat2(unix.AT_FDCWD, t.s.Config.ApacheSiteConfig, unix.AT_FDCWD, t.apacheStageFile(), unix.RENAME_EXCHANGE); e != nil {
		return e
	}
	return errors.Join(archiveSyncDir(filepath.Dir(t.s.Config.ApacheSiteConfig)), archiveSyncDir(t.apacheStageDir()))
}

func (t *siteArchiveTransition) restoreApacheSnapshot(ctx context.Context) error {
	if t.record.Apache == nil {
		return nil
	}
	if e := t.exchangeApacheSnapshot(false); e != nil {
		return e
	}
	v := t.record.Apache
	if e := t.setApacheSnapshotService(ctx, v.Active, v.Enabled); e != nil {
		return e
	}
	return t.checkApacheSnapshot()
}

func (t *siteArchiveTransition) setApacheSnapshotService(ctx context.Context, wantActive, wantEnabled bool) error {
	boot, action := "disable", "stop"
	if wantEnabled {
		boot = "enable"
	}
	if wantActive {
		action = "restart"
	}
	if _, e := t.s.Config.Run(ctx, "/usr/bin/systemctl", boot, "panel-apache"); e != nil {
		return e
	}
	if _, e := t.s.Config.Run(ctx, "/usr/bin/systemctl", action, "panel-apache"); e != nil {
		return e
	}
	active, e := t.s.systemdUnitState(ctx, "is-active", "panel-apache")
	if e != nil || active != wantActive {
		return errors.Join(e, errors.New("Apache 活动状态与持久意图不匹配"))
	}
	enabled, e := t.s.systemdUnitState(ctx, "is-enabled", "panel-apache")
	if e != nil || enabled != wantEnabled {
		return errors.Join(e, errors.New("Apache 开机状态与持久意图不匹配"))
	}
	return nil
}

func (t *siteArchiveTransition) publishApacheSnapshot(ctx context.Context) error {
	if t.record.Apache == nil {
		return nil
	}
	if e := t.checkApacheSnapshot(); e != nil {
		return e
	}
	v := t.record.Apache
	r, _ := runtimecatalog.Find(v.ReleaseID)
	id, e := archiveIdentity(t.s.Config.ApacheSiteConfig, false)
	if e != nil {
		return e
	}
	candidatePath := t.apacheStageFile()
	if id == v.CandidateIdentity {
		candidatePath = t.s.Config.ApacheSiteConfig
	}
	if _, e := t.s.Config.Run(ctx, r.CLI(), "-t", "-f", candidatePath); e != nil {
		return fmt.Errorf("Apache 归档候选配置校验失败: %w", e)
	}
	if e := t.exchangeApacheSnapshot(true); e != nil {
		return e
	}
	active, enabled := t.apacheCandidateIntent()
	if e := t.setApacheSnapshotService(ctx, active, enabled); e != nil {
		return e
	}
	return t.verifyApacheTarget(ctx)
}

func (t *siteArchiveTransition) verifyApacheTarget(ctx context.Context) error {
	if t.record.Apache == nil {
		return nil
	}
	if e := t.checkApacheSnapshot(); e != nil {
		return e
	}
	v := t.record.Apache
	wantActive, wantEnabled := t.apacheCandidateIntent()
	id, e := archiveIdentity(t.s.Config.ApacheSiteConfig, false)
	if e != nil || id != v.CandidateIdentity {
		return errors.Join(e, errors.New("Apache 归档候选未生效"))
	}
	active, e := t.s.systemdUnitState(ctx, "is-active", "panel-apache")
	if e != nil || active != wantActive {
		return errors.Join(e, errors.New("Apache 归档后活动状态未核对"))
	}
	enabled, e := t.s.systemdUnitState(ctx, "is-enabled", "panel-apache")
	if e != nil || enabled != wantEnabled {
		return errors.Join(e, errors.New("Apache 归档后开机状态未核对"))
	}
	return nil
}

func (t *siteArchiveTransition) apacheCandidateIntent() (bool, bool) {
	v := t.record.Apache
	if t.record.Request.Operation == "restore_archive" {
		return v.RestoreActive, v.RestoreEnabled
	}
	return v.Active && v.CandidateCount > 0, v.Enabled && v.CandidateCount > 0
}
