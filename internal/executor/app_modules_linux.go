//go:build linux

package executor

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"local/panel/internal/appcatalog"
	"local/panel/internal/core"
	"local/panel/internal/diskjob"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"time"
)

const moduleMaxBytes int64 = 256 << 20

type moduleFile struct {
	SHA  string `json:"sha256"`
	Size int64  `json:"size"`
	Mode uint32 `json:"mode"`
}
type moduleBaseline struct {
	SiteID      string                `json:"site_id"`
	CreatedAt   string                `json:"created_at"`
	Files       map[string]moduleFile `json:"files"`
	Excludes    []string              `json:"excludes"`
	Signature   string                `json:"signature"`
	AutoRestore bool                  `json:"auto_restore"`
}
type moduleChange struct {
	Path    string              `json:"path"`
	Kind    string              `json:"kind"`
	Before  string              `json:"before,omitempty"`
	After   string              `json:"after,omitempty"`
	PHPScan *fileMonitorPHPScan `json:"php_scan,omitempty"`
}

func (s *Service) moduleDir(id string) string {
	return filepath.Join(s.Config.SecurityDir, "modules", id)
}
func moduleWrite(path string, value any) error {
	if e := os.MkdirAll(filepath.Dir(path), 0700); e != nil {
		return e
	}
	if e := ordinary(filepath.Dir(path), true); e != nil {
		return e
	}
	b, e := json.MarshalIndent(value, "", "  ")
	if e != nil {
		return e
	}
	if len(b)+1 > 4<<20 {
		return errors.New("模块记录超过 4 MiB，未覆盖旧记录")
	}
	return atomicWrite(path, append(b, '\n'), 0600)
}
func moduleRead(path string, value any) error {
	if e := ordinary(path, false); e != nil {
		return e
	}
	f, e := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if e != nil {
		return e
	}
	defer f.Close()
	b, e := io.ReadAll(io.LimitReader(f, (4<<20)+1))
	if e != nil {
		return e
	}
	if len(b) > 4<<20 {
		return errors.New("模块记录过大")
	}
	return json.Unmarshal(b, value)
}
func (s *Service) moduleInstalled(id string) bool {
	_, err := s.moduleInstalledRecord(id)
	return err == nil
}

func (s *Service) appModuleStatus(ctx context.Context, id string) core.SoftwareAppStatus {
	if id == "load-balance" {
		if status, native := s.loadBalanceStreamAppStatus(ctx); native {
			return status
		}
	}
	out := core.SoftwareAppStatus{ID: id, Detail: "未安装"}
	if id == "website-statistics-v2" {
		if _, err := os.Lstat(s.statisticsLogTransactionService().wafPendingPath()); !errors.Is(err, os.ErrNotExist) {
			out.StateUnknown = true
			out.Detail = "存在待恢复统计日志事务；未宣称应用或采集已正常生效"
			return out
		}
	}
	manifest, err := s.moduleInstalledRecord(id)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			out.StateUnknown = true
			out.Detail = "安装记录身份、权限或内容无法核对；未将异常当作未安装，请先核对原记录"
		}
		return out
	}
	out.Installed = true
	out.Enabled = true
	out.Version, _ = manifest["version"].(string)
	if id == "platform-ops" || id == "disk-analysis" {
		out.InstallationID, _ = manifest["installation_id"].(string)
	}
	if out.Version == "" {
		out.Version = "1.0"
	} // pre-versioned modules
	if id == "pm2-manager" && out.Version == core.PM2ConfigurationArchiveAppVersion {
		instance, ok := manifest["installation_id"].(string)
		if !ok || !core.ValidID(instance) {
			out.StateUnknown = true
			out.Detail = "PM2 配置封存安装实例无法核对；未补写授权编号"
			return out
		}
		out.InstallationID = instance
	}
	out.Settings, _ = manifest["settings"].(map[string]any)
	out.Healthy = true
	out.Detail = "模块已安装，可配置并执行"
	if id == "website-statistics-v2" {
		if comparison, valid := appcatalog.CompareVersions(out.Version, statisticsIdentityVersion); valid && comparison >= 0 {
			if err := s.statisticsInstalledReady(ctx); err != nil {
				out.Healthy = false
				out.Detail = err.Error()
			}
		}
	}
	if id == "load-balance" {
		if _, err := os.Lstat(s.loadBalancePendingPath()); !errors.Is(err, os.ErrNotExist) {
			out.Healthy = false
			out.Detail = "存在待恢复入口事务；未宣称配置已生效"
			return out
		}
		entries, err := s.loadBalanceEntries()
		if err != nil {
			out.Healthy = false
			out.Detail = err.Error()
			return out
		}
		health, err := s.loadBalanceHealthReports(entries, time.Now().UTC())
		if err != nil {
			out.Healthy = false
			out.Detail = err.Error()
			return out
		}
		out.Detail = loadBalanceStatusDetail(entries, health, s.loadBalanceHealthVersion())
	}
	switch id {
	case "pure-ftpd":
		v, e := s.Config.Run(ctx, "/usr/bin/systemctl", "is-active", "panel-pure-ftpd")
		out.Healthy = e == nil && strings.TrimSpace(v) == "active"
		if config, configErr := s.ftpConfig(); configErr != nil {
			out.Healthy = false
		} else if data, _, certificateErr := s.ftpCertificate(config); certificateErr != nil {
			out.Healthy = false
		} else if current, readErr := ftpPrivateRead(filepath.Join(s.moduleDir(id), "server.pem"), 49152); readErr != nil || core.Hash(string(current)) != core.Hash(string(data)) {
			out.Healthy = false
		}
		if _, runtimeErr := s.ftpBinary("pure-ftpd"); runtimeErr != nil {
			out.Healthy = false
		}
		if s.ftpRecoveryPending() {
			out.Healthy = false
			out.Detail = "FTP 有待恢复事务，请先恢复并刷新"
		}
		out.Enabled = out.Healthy
	case "pm2-manager":
		out.Healthy = s.appDependencyReady(id)
		if !out.Healthy {
			out.Detail = "PM2 共享运行库尚未通过独立 Root 副本核对；请更新应用，原项目和服务保留"
		}
		if records, err := s.pm2ConfigRecords(); err != nil {
			out.Healthy = false
			out.Detail = "PM2 配置事务不可核对，请检查原记录"
		} else {
			for _, record := range records {
				if record.Receipt == nil && record.Cancellation == nil {
					out.Healthy = false
					out.Detail = "PM2 配置更新中断，请查看原事务并显式恢复"
					break
				}
			}
		}
	case "nfs-manager":
		out.Healthy = s.appDependencyReady(id) && !s.nfsPending()
		if core.NFSPrivateClientVersionSupported(out.Version) {
			out.Healthy = out.Healthy && s.nfsPrivateClientReady()
		}
	case "php-code-security":
		rows, err := s.phpQuarantineRecords()
		if err != nil {
			out.Healthy = false
			out.Detail = "隔离记录身份或完整性异常，请核对隔离箱"
		} else {
			for _, row := range rows {
				if row.State == "prepared" || row.State == "conflict" || row.State == "restoring" {
					out.Healthy = false
					out.Detail = "存在待核对的隔离或恢复事务，请查看隔离箱"
					break
				}
			}
		}
	case "apache-waf":
		out.Healthy = exists(filepath.Join(s.moduleDir(id), "rules.conf"))
		if out.Healthy {
			state, err := s.Config.Run(ctx, "/usr/bin/systemctl", "is-active", "panel-apache")
			out.Healthy = err == nil && strings.TrimSpace(state) == "active"
		}
		if out.Healthy {
			if err := s.verifyApacheWAFHealth(ctx, out.Version, out.Settings); err != nil {
				out.Healthy = false
				out.Detail = err.Error()
			}
		}
		if cfg, err := core.DecodeApacheWAFVersionConfig(out.Settings, out.Version); err == nil {
			out.Enabled = cfg.Policy.Mode != "off"
		}
	}
	if !out.Healthy && out.Detail == "模块已安装，可配置并执行" {
		out.Detail = "模块已安装，但依赖或服务未就绪"
	}
	return out
}
func (s *Service) appModuleLifecycle(ctx context.Context, id, action string, settings map[string]any, add func(string)) error {
	return s.appModuleLifecycleVersion(ctx, id, action, settings, "", add)
}

func (s *Service) appModuleLifecycleVersion(ctx context.Context, id, action string, settings map[string]any, selectedVersion string, add func(string)) error {
	if softwareWritesSharedWeb(id) {
		if err := s.sharedWebMutationGuard(); err != nil {
			return err
		}
	}
	if _, ok := core.FindAppModule(id); !ok {
		return errors.New("未知模块")
	}
	if id == "load-balance" && loadBalanceStreamIndependentLifecycle(selectedVersion) {
		return errLoadBalanceStreamIndependentLifecycle
	}
	if selectedVersion != "" {
		if action != "install" {
			return errors.New("安装版本选择不适用于该应用或动作；配置保存不能代替版本更新")
		}
		if err := core.ValidateSoftwareInstallVersion(id, selectedVersion); err != nil {
			return err
		}
	} else {
		if id == "disk-analysis" && action == "install" && core.SoftwareImplementationVersion(id) == diskjob.HostAppVersion {
			return errors.New("全盘磁盘应用安装须明确选择签名版本；旧直接接口不能隐式启用主机权限")
		}
		if id == "platform-ops" && action == "install" {
			return errors.New("维护应用安装须使用签名应用的明确版本，未把旧接口升级为新授权")
		}
		selectedVersion = core.SoftwareImplementationVersion(id)
		if core.ValidIntegrityKernelApplication(id) && action == "install" {
			// The legacy unversioned endpoint never selected the new signed
			// kernel-write ABI. Keep its old, monitor-only installation.
			selectedVersion = "1.4.1"
		}
		if id == "mobile-pwa" && action == "install" {
			// The pre-native direct interface never opted into signed1.3.2
			// delivery. Preserve its legacy identity, including retained old jobs.
			selectedVersion = "1.3.0"
		}
		if id == "php-code-security" && action == "install" {
			selectedVersion = "1.3.0"
		}
		if id == "daily-report" && action == "install" {
			selectedVersion = "1.4.0"
		}
		if id == "network-threat-detection" && action == "install" {
			selectedVersion = "1.3.1"
		}
		if id == "pure-ftpd" && action == "install" {
			selectedVersion = "1.0.54-compat6"
		}
		if id == "site-diagnosis" && action == "install" {
			selectedVersion = "1.2.0"
		}
		if id == "website-analytics" && action == "install" {
			selectedVersion = core.AnalyticsQueryContextAppVersion
		}
		if id == "user-manager" && action == "install" {
			selectedVersion = "1.3.1"
		}
		if id == "task-manager" && action == "install" {
			selectedVersion = "1.2.1"
		}
	}
	if id == "website-statistics-v2" && action == "install" && (selectedVersion == statisticsIdentityVersion || selectedVersion == statisticsGeographyVersion) {
		return s.statisticsVersionLifecycle(ctx, selectedVersion, "install", settings, add)
	}
	originalModule, originalModuleErr := s.moduleInstalledRecord(id)
	if originalModuleErr != nil && !errors.Is(originalModuleErr, os.ErrNotExist) {
		return errors.New("原安装记录身份、权限或内容无法核对，未执行安装、配置或卸载")
	}
	if id == "files-sync" {
		if action == "install" && originalModuleErr == nil {
			return errors.New("文件同步已安装，请使用签名更新流程；不覆盖原安装、连接和备份")
		}
		if action == "install" {
			if err := s.remoteCopyVersionPreflight(selectedVersion, false); err != nil {
				return err
			}
		}
	}
	if core.ValidIntegrityKernelApplication(id) {
		if action == "install" && originalModuleErr == nil {
			return errors.New("应用已安装，请使用签名更新流程；安装不能覆盖原版本、基线或内核任务")
		}
		if action == "uninstall" || action == "install" {
			if err := s.integrityKernelReference(""); err != nil {
				return err
			}
		}
	}
	if id == "load-balance" {
		version, _ := originalModule["version"].(string)
		resolved, boundaryErr := resolveLoadBalanceStreamLegacyLifecycle(selectedVersion, version, action, originalModuleErr == nil)
		if boundaryErr != nil {
			return boundaryErr
		}
		selectedVersion = resolved
	}
	if id == "disk-analysis" && s.diskHostLifecycleNeeded(action, selectedVersion) {
		lease, err := s.diskHostLifecycleBarrier(ctx)
		if err != nil {
			return err
		}
		defer lease.Close()
	}
	if id == "website-statistics-v2" && action != "install" {
		record, err := s.moduleInstalledRecord(id)
		if err == nil && record["version"] == statisticsGeographyVersion {
			lease, err := statisticsGeoInstanceLease(true)
			if err != nil {
				return err
			}
			defer lease.Close()
		}
	}
	if id == "website-statistics-v2" {
		reader, err := s.statisticsLogReadLock()
		if err != nil {
			return err
		}
		defer reader.Close()
	}
	if (id == "website-statistics-v2" || id == "website-analytics" || id == "platform-ops" || id == "disk-analysis" || id == "mobile-pwa" || id == "php-code-security" || id == "site-diagnosis" || id == "user-manager" || id == "task-manager") && action == "install" && s.moduleInstalled(id) {
		return errors.New("应用已安装；请使用签名更新流程，安装不能覆盖版本、实例或原历史")
	}
	if id == "website-statistics-v2" && action == "install" {
		schema, err := s.statisticsHistorySchemaReadOnly(ctx)
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		if schema == 2 {
			return errors.New("保留的统计历史已使用2.5格式；拒绝安装旧版覆盖身份，原数据保留")
		}
	}
	if action == "uninstall" {
		if !s.moduleInstalled(id) {
			return errors.New("模块未安装")
		}
		if id == "files-sync" {
			guard, err := s.lockFilesSyncReceivers()
			if err != nil {
				return err
			}
			defer guard.Close()
			if err := s.filesSyncReceiversUninstallReady(ctx); err != nil {
				return err
			}
			if err := s.remoteSyncUninstallPreflight(); err != nil {
				return err
			}
		}
		if id == "pure-ftpd" {
			if _, e := s.Config.Run(ctx, "/usr/bin/systemctl", "disable", "--now", "panel-pure-ftpd"); e != nil {
				return e
			}
		}
		if id == "network-threat-detection" {
			ids := s.threatIDSTransactionService()
			lock, err := ids.lockWAFConfiguration()
			if err != nil {
				return err
			}
			defer lock.Close()
			if err := ids.threatIDSUninstallPreflight(ctx); err != nil {
				return err
			}
		}
		if id == "php-code-security" {
			if err := s.phpQuarantineReference(""); err != nil {
				return err
			}
		}
		if id == "nfs-manager" {
			v, err := s.nfsServerConfig()
			if err != nil {
				return err
			}
			if len(v.Exports) > 0 || s.nfsActive(ctx) || s.nfsPending() {
				return errors.New("NFS 仍有服务端导出、运行服务或待恢复事务；先停止并移除导出，文件不会删除")
			}
			rows, _ := filepath.Glob(filepath.Join(s.moduleDir(id), "mounts", "*.json"))
			if len(rows) > 0 {
				return errors.New("仍有 NFS 挂载，请先卸载挂载点")
			}
			if _, err = s.Config.Run(ctx, "/usr/bin/systemctl", "disable", "--now", nfsServerUnit); err != nil {
				return err
			}
		}
		if id == "load-balance" {
			lock, err := s.lockWAFConfiguration()
			if err != nil {
				return err
			}
			defer lock.Close()
			if _, err := os.Lstat(s.loadBalancePendingPath()); !errors.Is(err, os.ErrNotExist) {
				return errors.New("仍有负载均衡待恢复事务，拒绝卸载")
			}
			rows, err := s.loadBalanceEntries()
			if err != nil {
				return err
			}
			if len(rows) > 0 {
				return errors.New("仍有负载均衡入口，请先移除")
			}
		}
		if id == "pm2-manager" {
			if err := s.pm2NoPendingConfigurationArchives(); err != nil {
				return err
			}
			records, err := s.pm2ConfigRecords()
			if err != nil {
				return err
			}
			for _, record := range records {
				if record.Receipt == nil && record.Cancellation == nil {
					return errors.New("PM2 配置事务未恢复，拒绝卸载；原记录保留")
				}
			}
			rows, _ := filepath.Glob(filepath.Join(s.moduleDir(id), "apps", "*.json"))
			if len(rows) > 0 {
				return errors.New("仍有 PM2 项目，请先删除项目")
			}
		}
		if id == "apache-waf" {
			return s.removeApacheWAF(ctx, add)
		}
		if e := os.Remove(filepath.Join(s.moduleDir(id), "installed.json")); e != nil {
			return e
		}
		add("卸载模块，历史报告和备份保留")
		return nil
	}
	if action != "install" && action != "configure" {
		return errors.New("生命周期动作无效")
	}
	if action == "configure" && !s.moduleInstalled(id) {
		return errors.New("请先安装模块")
	}
	if e := os.MkdirAll(s.moduleDir(id), 0700); e != nil {
		return e
	}
	directory, err := s.moduleRecordDirectory(id)
	if err != nil {
		return err
	}
	directory.Close()
	switch id {
	case "website-analytics", "website-statistics-v2":
		if e := s.enableAnalyticsLogs(ctx); e != nil {
			return e
		}
	case "pure-ftpd":
		if e := s.installPureFTP(ctx); e != nil {
			return e
		}
	case "pm2-manager":
		if e := s.installPM2(ctx); e != nil {
			return e
		}
	case "nfs-manager":
		ready := s.appDependencyReady(id)
		if core.NFSPrivateClientVersionSupported(selectedVersion) {
			ready = s.nfsPrivateClientReady()
		}
		if !ready {
			if e := s.appDependencies(ctx, id); e != nil {
				return e
			}
		}
		if core.NFSPrivateClientVersionSupported(selectedVersion) && !s.nfsPrivateClientReady() {
			return errors.New("NFS 独立客户端运行时未完整核对，未写入新版本身份")
		}
		if e := os.MkdirAll(s.systemPath("/var/lib/panel-executor/nfs-server-recovery"), 0700); e != nil {
			return e
		}
		if action == "install" {
			if err := s.prepareNFSNativeAppUpdate(ctx, selectedVersion, true); err != nil {
				return err
			}
		}
	case "apache-waf":
		if action == "install" && core.ApacheWAFNativeVersion(selectedVersion) {
			return s.applyApacheNativeWAFVersion(ctx, settings, true, false, selectedVersion, add)
		}
		if action == "configure" {
			record, err := s.moduleInstalledRecord(id)
			if err != nil {
				return err
			}
			if version, ok := record["version"].(string); ok && core.ApacheWAFNativeVersion(version) {
				return s.applyApacheNativeWAFVersion(ctx, settings, false, false, version, add)
			}
		}
		return s.applyApacheWAF(ctx, settings, action == "install", false, add)
	}
	add("固定功能处理器与依赖检查通过")
	installedRecord := map[string]any{"id": id, "version": selectedVersion, "settings": settings, "installed_at": core.Now()}
	if id == "pm2-manager" && selectedVersion == core.PM2ConfigurationArchiveAppVersion {
		installedRecord["installation_id"] = core.ID()
	}
	if id == "platform-ops" && core.PlatformMaintenanceVersionSupported(selectedVersion) {
		installedRecord["installation_id"] = core.ID()
	}
	if id == "disk-analysis" && diskjob.HostAppVersionSupported(selectedVersion) {
		installedRecord["installation_id"] = core.ID()
	}
	if action == "configure" {
		previous, e := s.moduleInstalledRecord(id)
		if e != nil {
			return e
		}
		// Saving settings is not an application update. Keep the verified
		// original version, optional legacy fields and update/install times.
		// In particular, a newer panel must not opt old statistics into its
		// new history schema merely because the user saved a configuration.
		installedRecord = previous
		installedRecord["settings"] = settings
	}
	manifestPath := filepath.Join(s.moduleDir(id), "installed.json")
	previous, e := backupFile(manifestPath)
	if e != nil {
		return e
	}
	if e = moduleWrite(manifestPath, installedRecord); e != nil {
		return e
	}
	if id == "pure-ftpd" && action == "install" && !previous.existed {
		_, e = s.Config.Run(ctx, "/usr/bin/systemctl", "enable", "--now", "panel-pure-ftpd.service")
		if e == nil {
			config, configErr := s.ftpConfig()
			if configErr == nil {
				data, _, certErr := s.ftpCertificate(config)
				if certErr == nil {
					e = s.ftpReady(ctx, config, data)
				} else {
					e = certErr
				}
			} else {
				e = configErr
			}
		}
		if e != nil {
			_, _ = s.Config.Run(context.WithoutCancel(ctx), "/usr/bin/systemctl", "disable", "--now", "panel-pure-ftpd.service")
			if restoreErr := restoreFiles([]fileBackup{previous}); restoreErr != nil {
				return errors.New("FTP 首次启动失败，安装记录恢复失败")
			}
			return e
		}
	}
	return nil
}

func (s *Service) updateSoftware(ctx context.Context, id, version string, add func(string)) error {
	if id == "files-sync" {
		if err := s.remoteCopyVersionPreflight(version, true); err != nil {
			return err
		}
	}
	if core.ValidIntegrityKernelApplication(id) {
		if err := s.integrityKernelReference(""); err != nil {
			return err
		}
	}
	if id == "load-balance" && loadBalanceStreamIndependentLifecycle(version) {
		return errLoadBalanceStreamIndependentLifecycle
	}
	if err := core.ValidateSoftwareUpdate(id, version); err != nil {
		return err
	}
	if id == "intrusion-prevention" {
		return s.applyIntrusionOperation(context.WithValue(ctx, intrusionVersionContextKey{}, version), nil, "update", add)
	}
	if id == "system-hardening" {
		if version != core.HardeningAppVersion {
			return errors.New("加固更新仅支持固定完整1.1.0，未仅修改版本标签")
		}
		old, err := s.readSoftwareManifest(id)
		if err != nil {
			return err
		}
		return s.applyHardeningOperation(ctx, old.Settings, "update", add)
	}
	if id == "disk-analysis" && (diskjob.HostAppVersionSupported(version) || s.diskHostLifecycleNeeded("update", version)) {
		lease, err := s.diskHostLifecycleBarrier(ctx)
		if err != nil {
			return err
		}
		defer lease.Close()
	}
	if id == "website-statistics-v2" && (version == statisticsIdentityVersion || version == statisticsGeographyVersion) {
		return s.statisticsVersionLifecycle(ctx, version, "update", nil, add)
	}
	if id == "website-statistics-v2" {
		reader, err := s.statisticsLogReadLock()
		if err != nil {
			return err
		}
		defer reader.Close()
	}
	status := s.softwareStatus(ctx, id)
	if id == "pm2-manager" && (version == core.PM2RootVendorAppVersion || version == core.PM2ConfigurationArchiveAppVersion) {
		if err := s.preparePM2RootVendorUpdate(ctx, status, add); err != nil {
			return err
		}
		status = s.softwareStatus(ctx, id)
	}
	if id == "load-balance" && loadBalanceStreamIndependentLifecycle(status.Version) {
		return errLoadBalanceStreamIndependentLifecycle
	}
	stoppedFTP := false
	if id == "pure-ftpd" && status.Installed && !status.Healthy && !s.ftpRecoveryPending() {
		state, _ := s.Config.Run(ctx, "/usr/bin/systemctl", "is-active", "panel-pure-ftpd.service")
		if strings.TrimSpace(state) == "inactive" {
			config, e := s.ftpConfig()
			if e != nil {
				return e
			}
			pem, _, e := s.ftpCertificate(config)
			if e != nil {
				return e
			}
			current, e := ftpPrivateRead(filepath.Join(s.moduleDir(id), "server.pem"), 49152)
			if e != nil || core.Hash(string(current)) != core.Hash(string(pem)) {
				return errors.New("停止的 FTP 证书或配置不完整，未更新")
			}
			text, e := ftpPrivateRead(filepath.Join(s.moduleDir(id), "users.passwd"), 1<<20)
			if e != nil {
				return e
			}
			if _, e = ftpPublicUsers(text, s.Config.SitesDir); e != nil {
				return e
			}
			if _, e = ftpPrivateRead(filepath.Join(s.moduleDir(id), "users.pdb"), 4<<20); e != nil {
				return e
			}
			if _, e = s.ftpBinary("pure-ftpd"); e != nil {
				return e
			}
			stoppedFTP = true
		}
	}
	legacyApache := false
	if id == "apache-waf" && version == core.ApacheWAFVersion && status.Installed && (status.Version == "2.2.0" || status.Version == "2.1.0" || status.Version == "2.0.0" || status.Version == "1.0") && !status.Healthy {
		if err := s.verifyApacheWAFLegacyUpgrade(ctx, status); err != nil {
			return fmt.Errorf("旧版 Apache 防护完整性未通过，未开始签名迁移：%w", err)
		}
		legacyApache = true
	}
	if !status.Installed || (!status.Healthy && !stoppedFTP && !legacyApache) {
		return errors.New("应用未安装或健康检查未通过，未修改版本记录")
	}
	cmp, valid := appcatalog.CompareVersions(version, status.Version)
	if !valid || cmp < 0 {
		return errors.New("拒绝应用版本降级或未知版本更新")
	}
	if id == "nginx-waf" && cmp > 0 && version == core.WAFVersion {
		manifest, err := s.readSoftwareManifest(id)
		if err != nil {
			return err
		}
		if wafLegacyVersion(manifest.Version) {
			return s.upgradeWAFLegacy(ctx, add)
		}
		return s.applyWAF(ctx, manifest.Settings, false, add)
	}
	if _, ok := core.FindAppModule(id); ok {
		if id == "nfs-manager" && core.NFSPrivateClientVersionSupported(version) {
			if !s.nfsPrivateClientReady() {
				return errors.New("NFS 独立客户端未完整准备，保留原应用版本和服务")
			}
			if cmp > 0 && (version == core.NFSNativeStoreUpdateAppVersion || version == core.NFSKernelMountModeAppVersion) {
				// The kernel-readback update preserves the current native
				// server configuration when its grammar is already on 1.3.4.
				reapply := status.Version != core.NFSNativeStoreUpdateAppVersion
				if err := s.prepareNFSNativeAppUpdate(ctx, version, reapply); err != nil {
					return err
				}
			}
			add("独立挂载工具和完整许可证校验通过；保留共享、挂载、原运行时和系统 RPC 服务")
		}
		if id == "pure-ftpd" && cmp > 0 {
			if s.validateFTPRuntime() != nil {
				if err := s.appDependencies(ctx, id); err != nil {
					return err
				}
			}
			if err := s.activateFTPRuntime(ctx); err != nil {
				return err
			}
			add("FTP 固定源码、构建补丁、独立程序和许可证校验通过；切换失败将恢复原服务")
		}
		if id == "apache-waf" && cmp > 0 {
			if core.ApacheWAFNativeVersion(version) {
				return s.applyApacheNativeWAFVersion(ctx, status.Settings, false, true, version, add)
			}
			if version != core.ApacheWAFVersion {
				return errors.New("Apache WAF 更新目标与当前受限处理器版本不符，拒绝隐式版本切换")
			}
			return s.applyApacheWAF(ctx, status.Settings, false, true, add)
		}
		var manifest map[string]any
		path := filepath.Join(s.moduleDir(id), "installed.json")
		if err := moduleRead(path, &manifest); err != nil {
			return err
		}
		manifest["version"], manifest["updated_at"] = version, core.Now()
		if id == "pm2-manager" && version == core.PM2ConfigurationArchiveAppVersion {
			if status.Version != version {
				manifest["installation_id"] = core.ID()
			} else if instance, ok := manifest["installation_id"].(string); !ok || !core.ValidID(instance) {
				return errors.New("原 PM2 封存实例无法核对；未补写或恢复授权")
			}
		}
		if id == "disk-analysis" && diskjob.HostAppVersionSupported(version) {
			if status.Version != version {
				manifest["installation_id"] = core.ID()
			} else if instance, ok := manifest["installation_id"].(string); !ok || !core.ValidID(instance) {
				return errors.New("原全盘应用安装实例不能核对；未补写或恢复授权")
			}
		}
		if id == "platform-ops" && core.PlatformMaintenanceVersionSupported(version) {
			if !core.PlatformMaintenanceKeepsInstallation(status.Version, version) {
				manifest["installation_id"] = core.ID()
			} else if instance, ok := manifest["installation_id"].(string); !ok || !core.ValidID(instance) {
				return errors.New("原维护安装实例不可核对，未补写或恢复授权")
			}
		}
		if err := moduleWrite(path, manifest); err != nil {
			return err
		}
	} else {
		manifest, err := s.readSoftwareManifest(id)
		if err != nil {
			return err
		}
		manifest.Version = version
		if err = s.writeSoftwareManifest(manifest); err != nil {
			return err
		}
	}
	if stoppedFTP {
		add("FTP 受管运行时已核对；保持服务停止及原开机启动设置，未声明正在运行或已完成 TLS 连接验证")
	} else {
		add("当前签名面板已包含新版功能处理器；健康检查通过，保留配置、数据、基线与历史")
	}
	return nil
}
func (s *Service) appModuleRoutes(m *http.ServeMux) {
	s.filesSyncReceiverRoutes(m)
	s.ftpTransferHistoryRoutes(m)
	s.taskInventoryRoutes(m)
	s.remoteIndependentDownloadRoutes(m)
	s.pm2ConfigurationArchiveReadRoutes(m)
	s.pm2ConfigurationReadRoutes(m)
	s.pm2ProjectsReadRoutes(m)
	s.diskHostObservationRoutes(m)
	s.diskHostProducerRoutes(m)
	s.systemCleanupRoutes(m)
	s.diskHostCancelRoutes(m)
	s.diskHostRecoveryRoutes(m)
	s.networkIDSOperationRoutes(m)
	s.networkIDSRuleFeedJobRoutes(m)
	s.statisticsGeoJobRoutes(m)
	s.wafCountryRoutes(m)
	s.analyticsHTMLRoutes(m)
	s.analyticsGeographyRoutes(m)
	s.appDependencyRoutes(m)
	s.fileMonitorHistoryDetailRoutes(m)
	s.fileMonitorKernelRoutes(m)
	s.fileMonitorPolicyRoutes(m)
	s.fileMonitorRestoreRoutes(m)
	s.apacheWAFWorkspaceRoutes(m)
	s.moduleAlertRoutes(m)
	s.integrityKernelRoutes(m)
	m.HandleFunc("GET /v1/app-modules/{id}/history", func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		if _, ok := core.FindAppModule(id); !ok {
			respond(w, 404, map[string]string{"error": "未知模块"})
			return
		}
		s.mu.Lock()
		defer s.mu.Unlock()
		filter, err := core.ParseModuleHistoryQuery(r.URL.Query())
		if err != nil {
			respond(w, 400, map[string]string{"error": err.Error()})
			return
		}
		out, err := s.moduleHistory(id, filter)
		if err != nil {
			respond(w, 409, map[string]string{"error": err.Error()})
			return
		}
		respond(w, 200, out)
	})
	m.HandleFunc("GET /v1/app-modules/{id}", func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		d, ok := core.FindAppModule(id)
		if !ok {
			respond(w, 404, map[string]string{"error": "未知模块"})
			return
		}
		status := s.appModuleStatus(r.Context(), id)
		var report any
		reportUnknown := false
		if !status.StateUnknown {
			if err := s.moduleRetrospectiveRecord(id, "last-report.json", &report); err != nil {
				report = nil
				reportUnknown = !errors.Is(err, os.ErrNotExist)
			}
		}
		page := map[string]any{"definition": d, "guidance": core.ModuleGuidance(id), "status": status, "report": report, "report_state_unknown": reportUnknown || status.StateUnknown}
		if id == "pure-ftpd" {
			page["ftp_transfer_history_available"] = status.Installed && !status.StateUnknown && appcatalog.FTPTransferHistorySupported(status.Version)
		}
		respond(w, 200, page)
	})
	m.HandleFunc("POST /v1/app-modules/{id}/{action}", func(w http.ResponseWriter, r *http.Request) {
		id, action := r.PathValue("id"), r.PathValue("action")
		if !core.ValidAppModuleAction(id, action) {
			respond(w, 400, map[string]string{"error": "未知操作"})
			return
		}
		sharedWebWrite := moduleWritesSharedWeb(id, action)
		if sharedWebWrite {
			unlock, err := s.lockWebMutationContext(r.Context(), true)
			if err != nil {
				respond(w, 409, map[string]string{"error": err.Error()})
				return
			}
			defer unlock()
		}
		if id == "network-threat-detection" && core.NetworkIDSBackgroundAction(action) {
			respond(w, 409, map[string]string{"error": "IDS 原生控制须通过持久化后台任务；同步请求不会执行启停或配置"})
			return
		}
		if !s.moduleActionInstalled(r.Context(), id) {
			respond(w, 409, map[string]string{"error": "请先安装应用模块"})
			return
		}
		var in core.AppModuleInput
		if id == "files-sync" && core.RemoteIndependentBackupAction(action) {
			var raw json.RawMessage
			if !readJSON(w, r, &raw) {
				return
			}
			var inputErr error
			in, inputErr = core.DecodeRemoteIndependentInput(action, raw)
			if inputErr != nil {
				respond(w, 400, map[string]string{"error": inputErr.Error()})
				return
			}
		} else if id == "load-balance" && core.LoadBalanceHistoryAction(action) {
			var raw json.RawMessage
			if !readJSON(w, r, &raw) {
				return
			}
			var inputErr error
			in, inputErr = core.DecodeLoadBalanceHistoryInput(action, raw)
			if inputErr != nil {
				respond(w, 400, map[string]string{"error": inputErr.Error()})
				return
			}
		} else if id == "pm2-manager" && core.PM2ConfigurationArchiveAction(action) {
			var raw json.RawMessage
			if !readJSON(w, r, &raw) {
				return
			}
			var inputErr error
			in, inputErr = core.DecodePM2ConfigurationArchiveInput(action, raw)
			if inputErr != nil {
				respond(w, 400, map[string]string{"error": inputErr.Error()})
				return
			}
		} else if !readJSON(w, r, &in) {
			return
		}
		// Shared web admission already owns the executor mutex.
		if !sharedWebWrite {
			if err := lockWebMutex(r.Context(), &s.mu); err != nil {
				respond(w, 409, map[string]string{"error": err.Error()})
				return
			}
			defer s.mu.Unlock()
		}
		// A lifecycle job can uninstall this module while the request waits
		// for the executor mutex. Recheck inside the same critical section as
		// the operation so a queued request cannot recreate orphan resources.
		if !s.moduleActionInstalled(r.Context(), id) {
			respond(w, 409, map[string]string{"error": "应用安装状态无法核对，未执行排队操作"})
			return
		}
		if id == "pm2-manager" && core.PM2ConfigurationArchiveAction(action) {
			if err := s.pm2ConfigurationArchiveVersion(in.PM2InstallationID); err != nil {
				respond(w, 409, map[string]string{"error": err.Error()})
				return
			}
		}
		planPreview := id == "files-sync" && action == "preview-plan"
		if planPreview {
			record, err := s.moduleInstalledRecord(id)
			version, _ := record["version"].(string)
			if err != nil || !appcatalog.FilesSyncPlanPreviewSupported(version) {
				respond(w, 409, map[string]string{"error": "请先更新文件同步，再预览已保存的计划"})
				return
			}
		}
		phpExceptions := id == "php-code-security" && core.PHPScanExceptionAction(action)
		readPHPExceptions := phpExceptions && action == "scan-exceptions"
		if action != "history" && !planPreview && !readPHPExceptions && !(id == "pm2-manager" && (action == "stop" || action == "recover-configuration" || action == "cancel-configuration-request" || action == "recover-configuration-archive" || action == "restore-configuration-archive")) {
			if err := s.moduleRetrospectivePreflight(id); err != nil {
				respond(w, 409, map[string]any{"error": err.Error(), "report_state_unknown": true})
				return
			}
		}
		out, e := s.runAppModule(r.Context(), id, action, in)
		stopResult, verifiedStop := pm2VerifiedStopResult(id, action, out, e)
		if action != "history" && action != "policies" && action != "run-plan" && !planPreview && !readPHPExceptions {
			if historyErr := s.appendModuleEvent(id, action, "manual", in, out, e); historyErr != nil && e == nil {
				if verifiedStop {
					stopResult["history_persisted"] = false
					stopResult["last_report_persisted"] = false
					stopResult["persistence_warning"] = "已核对受管服务停止且开机启动关闭；执行历史无法持久保存。原记录保留，请只读核对服务与存储，不要重试配置或恢复。"
					respond(w, 200, stopResult)
					return
				}
				if id == "files-sync" {
					s.remotePlanControlRecordFailed(action, in)
				}
				e = fmt.Errorf("业务可能已执行，但历史保存失败，请核对结果：%w", historyErr)
			}
		}
		if e != nil {
			respond(w, 409, map[string]string{"error": e.Error()})
			return
		}
		if action == "history" || planPreview || phpExceptions {
			respond(w, 200, out)
			return
		}
		if verifiedStop {
			stopResult["history_persisted"] = true
		}
		if e = s.writeModuleRetrospectiveRecord(id, "last-report.json", map[string]any{"time": core.Now(), "action": action, "result": out}); e != nil {
			if verifiedStop {
				stopResult["last_report_persisted"] = false
				stopResult["persistence_warning"] = "已核对受管服务停止且开机启动关闭；当前报告保存失败。原记录保留，请只读核对服务与存储，不要重试配置或恢复。"
				respond(w, 200, stopResult)
				return
			}
			if id == "files-sync" {
				s.remotePlanControlRecordFailed(action, in)
			}
			respond(w, 500, map[string]string{"error": e.Error()})
			return
		}
		if verifiedStop {
			stopResult["last_report_persisted"] = true
		}
		respond(w, 200, out)
	})
}
func (s *Service) runAppModule(ctx context.Context, id, action string, in core.AppModuleInput) (any, error) {
	if action == "history" {
		return s.moduleHistory(id, in)
	}
	switch id {
	case "website-tamper-proof", "enterprise-tamper-proof", "file-monitor":
		if action == "policies" || action == "pause" || action == "resume" || action == "watch-mode" {
			return s.moduleIntegrityControl(id, action, in)
		}
		return s.moduleIntegrity(ctx, id, action, in)
	case "files-sync":
		if strings.Contains(action, "remote") {
			return s.moduleRemoteSync(ctx, action, in)
		}
		if action != "preview" && action != "sync" {
			return s.moduleSyncPlans(ctx, action, in)
		}
		return s.moduleSync(ctx, in, action == "preview" || in.DryRun)
	case "php-code-security":
		return s.modulePHPQuarantine(ctx, action, in)
	case "disk-analysis":
		return s.moduleDiskAt(ctx, in.SiteID, in.Path)
	case "site-diagnosis":
		record, err := s.moduleInstalledRecord(id)
		version, _ := record["version"].(string)
		if err != nil || !appcatalog.SiteDiagnosisApacheSupported(version) {
			in.DiagnosisApacheSites = nil
		}
		if err != nil || version != appcatalog.SiteDiagnosisHTTPSRedirectVersion {
			in.DiagnosisRedirects = nil
		}
		if action == "diagnosis-batch" {
			return s.moduleDiagnosisBatch(ctx, in)
		}
		return s.moduleDiagnosis(ctx, in)
	case "website-statistics-v2":
		return s.moduleStatisticsHistory(ctx, in)
	case "website-analytics":
		return s.moduleAnalyticsFiltered(ctx, in)
	case "network-threat-detection":
		if action == "ids-report" {
			return s.moduleThreatIDSReport(ctx, in)
		}
		if strings.HasPrefix(action, "ids-") {
			return s.moduleThreatIDSControl(ctx, action, in)
		}
		return s.moduleThreat(ctx, action)
	case "task-manager":
		return s.moduleTasks(ctx, action, in)
	case "load-balance":
		return s.moduleLoadBalance(ctx, action, in)
	case "nfs-manager":
		return s.moduleNFS(ctx, action, in)
	case "pure-ftpd":
		return s.moduleFTP(ctx, action, in)
	case "pm2-manager":
		if core.PM2ConfigurationArchiveAction(action) {
			if err := s.pm2ConfigurationArchiveVersion(in.PM2InstallationID); err != nil {
				return nil, err
			}
		}
		return s.modulePM2(ctx, action, in)
	case "apache-waf":
		return s.apacheWAFReport(ctx)
	case "mobile-pwa":
		record, err := s.moduleInstalledRecord(id)
		if err != nil {
			return nil, err
		}
		version, ok := record["version"].(string)
		if !ok && record["version"] != nil {
			return nil, errors.New("移动应用的原安装版本无法核对；未改变原记录")
		}
		if version == "" {
			version = "1.0" // original pre-versioned PWA installations
		}
		return core.NativeMobileDeliveryForVersion(version)
	case "user-manager", "platform-ops", "daily-report":
		return map[string]any{"handler": "panel-api", "ready": true}, nil
	}
	return nil, errors.New("模块没有处理器")
}
func (s *Service) moduleBaselineKey() ([]byte, error) {
	path := filepath.Join(s.Config.SecurityDir, "modules", "integrity-key")
	if b, e := s.existingBaselineKey(); e == nil {
		return b, nil
	} else if !errors.Is(e, os.ErrNotExist) {
		return nil, e
	}
	b := make([]byte, 32)
	if _, e := rand.Read(b); e != nil {
		return nil, e
	}
	if e := os.MkdirAll(filepath.Dir(path), 0700); e != nil {
		return nil, e
	}
	f, e := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0600)
	if e != nil {
		return nil, e
	}
	_, e = f.Write(b)
	if e == nil {
		e = f.Sync()
	}
	closeErr := f.Close()
	if e != nil {
		return nil, e
	}
	if closeErr != nil {
		return nil, closeErr
	}
	return b, nil
}
func (s *Service) existingBaselineKey() ([]byte, error) {
	path := filepath.Join(s.Config.SecurityDir, "modules", "integrity-key")
	if err := ordinary(path, false); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, 33))
	if err != nil {
		return nil, err
	}
	if len(b) != 32 {
		return nil, errors.New("基线密钥格式无效")
	}
	return b, nil
}
func baselineSignature(b moduleBaseline, key []byte) string {
	b.Signature = ""
	raw, _ := json.Marshal(b)
	h := hmac.New(sha256.New, key)
	h.Write(raw)
	return hex.EncodeToString(h.Sum(nil))
}
func (s *Service) moduleIntegrity(ctx context.Context, id, action string, in core.AppModuleInput) (any, error) {
	if !core.ValidIntegritySuffixExcludes(id, action, in.ExcludeSuffixes) {
		return nil, errors.New("扩展名例外无效")
	}
	if action == "restore" && !core.ValidFilePath(in.Path, false) {
		return nil, errors.New("请选择基线中的一个文件")
	}
	ids := in.SiteIDs
	if len(ids) == 0 {
		ids = []string{in.SiteID}
	}
	if len(ids) > 100 {
		return nil, errors.New("最多 100 个站点")
	}
	results := []any{}
	for _, site := range ids {
		if action == "baseline" && core.ValidIntegrityKernelApplication(id) {
			if e := s.integrityKernelReference(site); e != nil {
				return nil, e
			}
		}
		f, e := s.openFiles(site)
		if e != nil {
			return nil, e
		}
		defer f.Close()
		dir := filepath.Join(s.moduleDir(id), "baselines", site)
		path := filepath.Join(dir, "baseline.json")
		key, e := s.moduleBaselineKey()
		if e != nil {
			return nil, e
		}
		if action == "baseline" {
			if in.Interval != 0 && (in.Interval < 60 || in.Interval > 86400) {
				return nil, errors.New("监控间隔应为 60–86400 秒")
			}
			if id != "file-monitor" && !exists(path) {
				paths, _ := filepath.Glob(filepath.Join(s.moduleDir(id), "baselines", "*", "baseline.json"))
				if len(paths) >= 100 {
					return nil, errors.New("单个模块最多 100 个监控策略")
				}
			}
			excludes := in.Excludes
			var verifiedSuffixFiles []integrityKernelFileException
			if len(in.ExcludeSuffixes) != 0 {
				excludes, verifiedSuffixFiles, e = expandIntegritySuffixExcludes(ctx, f, in.Excludes, in.ExcludeSuffixes)
				if e != nil {
					return nil, e
				}
			}
			if e = os.MkdirAll(filepath.Join(dir, "blobs"), 0700); e != nil {
				return nil, e
			}
			files, partial, e := scanModuleFiles(ctx, f, excludes, func(hash string, b []byte) error { return atomicWrite(filepath.Join(dir, "blobs", hash), b, 0600) })
			if e != nil {
				return nil, e
			}
			if partial {
				return nil, errors.New("扫描超过文件或体积上限，未保存不完整基线")
			}
			if e := verifyIntegritySuffixExcludes(f, verifiedSuffixFiles); e != nil {
				return nil, e
			}
			base := moduleBaseline{SiteID: site, CreatedAt: core.Now(), Files: files, Excludes: excludes, AutoRestore: in.AutoRestore && id == "enterprise-tamper-proof"}
			base.Signature = baselineSignature(base, key)
			oldControl, e := backupFile(s.integrityControlPath(id, site))
			if e != nil {
				return nil, e
			}
			if e = s.resetIntegrityControl(id, site, in.Interval, in.Realtime); e != nil {
				return nil, e
			}
			if e = moduleWrite(path, base); e != nil {
				if rollbackErr := restoreFiles([]fileBackup{oldControl}); rollbackErr != nil {
					s.blockModuleAutomation(id + "/" + site)
				}
				return nil, e
			}
			delete(s.moduleAutoBlocked, id+"/"+site)
			s.wakeIntegrityWatcher()
			policy, _ := s.readIntegrityPolicy(id, site)
			result := map[string]any{"site_id": site, "files": len(files), "signature": base.Signature, "auto_restore": base.AutoRestore, "realtime": policy.Realtime, "revision": policy.Revision}
			if len(in.ExcludeSuffixes) != 0 {
				result["exclude_suffixes"] = in.ExcludeSuffixes
				result["suffix_matched_files"] = len(excludes) - len(in.Excludes)
				result["excludes"] = excludes
			}
			results = append(results, result)
			continue
		}
		var base moduleBaseline
		if e = moduleRead(path, &base); e != nil {
			return nil, errors.New("请先建立文件基线")
		}
		if base.SiteID != site || !hmac.Equal([]byte(base.Signature), []byte(baselineSignature(base, key))) {
			return nil, errors.New("基线签名校验失败")
		}
		current, partial, e := scanModuleFiles(ctx, f, base.Excludes, nil)
		if e != nil {
			return nil, e
		}
		if partial {
			return nil, errors.New("扫描超过上限，拒绝恢复")
		}
		changes := []moduleChange{}
		for p, old := range base.Files {
			v, ok := current[p]
			if !ok {
				changes = append(changes, moduleChange{Path: p, Kind: "deleted", Before: old.SHA})
			} else if v != old {
				kind := "modified"
				if v.SHA == old.SHA {
					kind = "permission"
				}
				changes = append(changes, moduleChange{Path: p, Kind: kind, Before: old.SHA, After: v.SHA})
			}
		}
		for p, v := range current {
			if _, ok := base.Files[p]; !ok {
				changes = append(changes, moduleChange{Path: p, Kind: "created", After: v.SHA})
			}
		}
		sort.Slice(changes, func(i, j int) bool { return changes[i].Path < changes[j].Path })
		restored := []string{}
		if action == "restore" || base.AutoRestore {
			for _, change := range changes {
				if action == "restore" && in.Path != change.Path {
					continue
				}
				old, ok := base.Files[change.Path]
				if !ok {
					continue
				}
				if in.ExpectedSHA != "" && change.After != in.ExpectedSHA {
					return nil, errors.New("文件已再次修改")
				}
				if decoded, err := hex.DecodeString(old.SHA); err != nil || len(decoded) != 32 || old.Size < 0 || old.Size > 8<<20 {
					return nil, errors.New("备份元数据无效")
				}
				blob, e := os.OpenFile(filepath.Join(dir, "blobs", old.SHA), os.O_RDONLY|syscall.O_NOFOLLOW, 0)
				if e != nil {
					return nil, e
				}
				data, e := io.ReadAll(io.LimitReader(blob, (8<<20)+1))
				blob.Close()
				if e != nil || int64(len(data)) != old.Size {
					return nil, errors.New("备份长度不匹配，拒绝恢复")
				}
				digest := sha256.Sum256(data)
				if hex.EncodeToString(digest[:]) != old.SHA {
					return nil, errors.New("备份摘要不匹配")
				}
				if v, ok := current[change.Path]; ok {
					previous, err := readModuleFile(f, change.Path)
					if err != nil {
						return nil, err
					}
					if core.Hash(string(previous)) != v.SHA {
						return nil, errors.New("恢复时文件再次改变")
					}
					if e = atomicWrite(filepath.Join(dir, "blobs", v.SHA), previous, 0600); e != nil {
						return nil, e
					}
				}
				var expected *moduleFile
				if value, exists := current[change.Path]; exists {
					expected = &value
				}
				if e = moduleWriteSiteFileGuarded(f, change.Path, data, os.FileMode(old.Mode), expected, true); e != nil {
					return nil, e
				}
				restored = append(restored, change.Path)
			}
		}
		if action == "restore" && !core.ValidFilePath(in.Path, false) {
			return nil, errors.New("请选择基线中的一个文件")
		}
		visible := []moduleChange{}
		budget := 256 << 10
		inspectPHP := false
		if id == "file-monitor" && action == "check" {
			policy, err := s.readIntegrityPolicy(id, site)
			inspectPHP = err == nil && policy.MonitorPHPChanges
		}
		remainingPHP := 32
		for _, change := range changes {
			if len(visible) >= 200 {
				break
			}
			if inspectPHP && fileMonitorPHPChangeEligible(change) {
				change.PHPScan = inspectFileMonitorPHPChange(ctx, f, change, current[change.Path].Size, &remainingPHP)
			}
			raw, _ := json.Marshal(change)
			if len(raw) > budget {
				break
			}
			budget -= len(raw)
			visible = append(visible, change)
		}
		restoredRows := boundedModulePaths(restored)
		result := map[string]any{"site_id": site, "changes": visible, "restored": restoredRows, "changes_count": len(changes), "restored_count": len(restored), "report_limited": len(visible) != len(changes) || len(restoredRows) != len(restored), "checked_at": core.Now(), "signature_verified": true}
		if e = moduleWrite(filepath.Join(dir, "last-check.json"), result); e != nil {
			return nil, e
		}
		results = append(results, result)
	}
	return map[string]any{"sites": results}, nil
}
func (s *Service) moduleSync(ctx context.Context, in core.AppModuleInput, preview bool) (any, error) {
	if in.TargetProjectID != "" {
		if in.TargetSiteID != "" {
			return nil, errors.New("目标网站与应用项目不能同时填写")
		}
		return s.moduleSyncLegacy(ctx, in, preview)
	}
	if in.SiteID == in.TargetSiteID {
		return nil, errors.New("来源和目标不能相同")
	}
	source, e := s.openFiles(in.SiteID)
	if e != nil {
		return nil, e
	}
	defer source.Close()
	target, e := s.openFiles(in.TargetSiteID)
	if e != nil {
		return nil, e
	}
	defer target.Close()
	a, partial, e := scanModuleFiles(ctx, source, in.Excludes, nil)
	if e != nil {
		return nil, fmt.Errorf("来源扫描失败：%w", e)
	}
	if partial {
		return nil, errors.New("来源扫描不完整")
	}
	b, partial, e := scanModuleFiles(ctx, target, in.Excludes, nil)
	if e != nil {
		return nil, fmt.Errorf("目标扫描失败：%w", e)
	}
	if partial {
		return nil, errors.New("目标扫描不完整")
	}
	checkpointPath := filepath.Join(s.moduleDir("files-sync"), in.SiteID+"-"+in.TargetSiteID+".json")
	old := map[string]moduleFile{}
	if err := moduleRead(checkpointPath, &old); err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, errors.New("同步检查点损坏，拒绝覆盖目标")
	}
	copyPaths := []string{}
	conflicts := []string{}
	for path, v := range a {
		cur, exists := b[path]
		if exists && cur == v {
			continue
		}
		prev, tracked := old[path]
		if exists && (!tracked || cur != prev) {
			conflicts = append(conflicts, path)
			continue
		}
		copyPaths = append(copyPaths, path)
	}
	sort.Strings(copyPaths)
	sort.Strings(conflicts)
	if !preview {
		for _, p := range copyPaths {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			data, err := readModuleFile(source, p)
			if err != nil {
				return nil, err
			}
			if core.Hash(string(data)) != a[p].SHA {
				return nil, errors.New("同步时来源文件改变")
			}
			var expected *moduleFile
			if value, exists := b[p]; exists {
				expected = &value
			}
			if e = moduleWriteSiteFileGuarded(target, p, data, os.FileMode(a[p].Mode), expected, true); e != nil {
				return nil, e
			}
			old[p] = a[p]
			if e = moduleWrite(checkpointPath, old); e != nil {
				return nil, e
			}
		}
	}
	return syncReport(preview, copyPaths, conflicts, filepath.Base(checkpointPath)), nil
}
func (s *Service) moduleDisk(ctx context.Context, id string) (any, error) {
	return s.moduleDiskAt(ctx, id, "")
}
func (s *Service) moduleDiskAt(ctx context.Context, id, selectedPath string) (any, error) {
	return s.diskUsageReport(ctx, id, selectedPath)
}

type phpModuleRule struct{ name, pattern, severity string }

var phpModuleRules = []phpModuleRule{
	{"dynamic-evaluation", `(?i)\b(?:eval|assert)\s*\(`, "high"}, {"encoded-code", `(?i)\b(?:base64_decode|gzinflate|str_rot13)\s*\(`, "warning"}, {"command-execution", `(?i)\b(?:shell_exec|system|passthru|exec|popen|proc_open)\s*\(`, "high"}, {"unsafe-deserialization", `(?i)\bunserialize\s*\(.*\$_(?:GET|POST|REQUEST|COOKIE)`, "high"}, {"untrusted-file-write", `(?i)\b(?:file_put_contents|fwrite|move_uploaded_file)\s*\(`, "warning"},
}

func (s *Service) modulePHPScan(ctx context.Context, id string) (any, error) {
	return s.modulePHPScanFiltered(ctx, core.AppModuleInput{SiteID: id})
}
func (s *Service) modulePHPScanFiltered(ctx context.Context, in core.AppModuleInput) (any, error) {
	id := in.SiteID
	if len(in.Search) > 128 || len(in.Excludes) > 64 || in.Severity != "" && in.Severity != "high" && in.Severity != "warning" {
		return nil, errors.New("扫描筛选无效：风险级别为 high / warning，关键词不超过 128 字节，排除路径最多 64 项")
	}
	f, e := s.openFiles(id)
	if e != nil {
		return nil, e
	}
	defer f.Close()
	exceptions, err := s.phpScanExceptionSnapshot(id)
	if err != nil {
		return nil, err
	}
	approved := make(map[phpScanFindingIdentity]bool, len(exceptions.Entries))
	for _, entry := range exceptions.Entries {
		approved[entry.phpScanFindingIdentity] = true
	}
	files, partial, e := scanModuleFilesMatching(ctx, f, in.Excludes, phpValidPath, nil)
	if e != nil {
		return nil, e
	}
	findings := []map[string]any{}
	scanned := 0
	paths := make([]string, 0, len(files))
	for path := range files {
		paths = append(paths, path)
	}
	sort.Strings(paths)
	severityCounts, ruleCounts := map[string]int{}, map[string]int{}
	reviewed := 0
	search := strings.ToLower(in.Search)
scan:
	for _, p := range paths {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		scanned++
		b, err := readModuleFile(f, p)
		if err != nil {
			return nil, err
		}
		sha := files[p].SHA
		if phpSHA(b) != sha {
			return nil, errors.New("扫描时 PHP 文件发生变化，请重新扫描")
		}
		for i, rule := range phpModuleRules {
			if in.Severity != "" && in.Severity != rule.severity {
				continue
			}
			if search != "" && !strings.Contains(strings.ToLower(p), search) && !strings.Contains(rule.name, search) {
				continue
			}
			matches := phpModulePatterns[i].FindAllIndex(b, 21)
			if len(matches) > 20 {
				partial = true
				matches = matches[:20]
			}
			if approved[phpScanFindingIdentity{Path: p, SHA256: sha, Rule: rule.name}] {
				reviewed += len(matches)
				continue
			}
			line, previous := 1, 0
			for _, index := range matches {
				line += bytes.Count(b[previous:index[0]], []byte{'\n'})
				previous = index[0]
				evidence := string(b[index[0]:min(index[1], index[0]+512)])
				findings = append(findings, map[string]any{"site_id": id, "path": p, "line": line, "rule": rule.name, "severity": rule.severity, "evidence": evidence, "sha256": sha})
				severityCounts[rule.severity]++
				ruleCounts[rule.name]++
				if len(findings) >= 500 {
					partial = true
					break scan
				}
			}
		}
	}
	return map[string]any{"site_id": id, "scanned_php": scanned, "findings": findings, "findings_count": len(findings), "reviewed_hits": reviewed, "severity_counts": severityCounts, "rule_counts": ruleCounts, "excludes": in.Excludes, "checked_at": core.Now(), "partial": partial, "interpretation": "只读静态扫描 PHP / PHTML / INC；注释和合法函数也可能命中，需要结合上下文人工判断；未修改或隔离文件"}, nil
}
func (s *Service) moduleAnalytics(ctx context.Context, id string) (any, error) {
	return s.moduleAnalyticsFiltered(ctx, core.AppModuleInput{SiteID: id})
}
func (s *Service) moduleAnalyticsFiltered(ctx context.Context, in core.AppModuleInput) (any, error) {
	id := in.SiteID
	if _, _, err := analyticsWindow(in); err != nil {
		return nil, err
	}
	if !core.ValidID(id) {
		return nil, errors.New("请选择网站")
	}
	site, e := s.openFiles(id)
	if e != nil {
		return nil, e
	}
	site.Close()
	path := s.systemPath("/var/log/nginx/panel-" + id + ".access.log")
	f, e := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if errors.Is(e, os.ErrNotExist) {
		return buildAnalyticsReport(ctx, strings.NewReader(""), id, in, false, time.Now())
	}
	if e != nil {
		return nil, e
	}
	defer f.Close()
	st, e := f.Stat()
	if e != nil || !st.Mode().IsRegular() {
		return nil, errors.New("访问日志无效")
	}
	offset := max(int64(0), st.Size()-16<<20)
	_, _ = f.Seek(offset, io.SeekStart)
	if offset > 0 {
		// Discard only the cut first line without reading ahead past its newline.
		one := make([]byte, 1)
		for {
			n, err := f.Read(one)
			if n == 0 || err != nil || one[0] == '\n' {
				break
			}
		}
	}
	return buildAnalyticsReport(ctx, f, id, in, offset > 0, time.Now())
}
func (s *Service) moduleThreat(ctx context.Context, action string) (any, error) {
	listeners, e := s.Config.Run(ctx, "/usr/bin/ss", "-H", "-lntup")
	if e != nil {
		return nil, e
	}
	connections, e := s.Config.Run(ctx, "/usr/bin/ss", "-H", "-nt")
	if e != nil {
		return nil, e
	}
	current, listenerLimit := networkLines(listeners)
	connectionRows, connectionLimit := networkLines(connections)
	path := filepath.Join(s.moduleDir("network-threat-detection"), "network-baseline.json")
	old := []string{}
	baselineErr := moduleRead(path, &old)
	if baselineErr != nil && !errors.Is(baselineErr, os.ErrNotExist) && action != "baseline" {
		return nil, errors.New("网络基线读取失败，未把损坏记录当作可信空基线")
	}
	if action == "baseline" {
		if listenerLimit {
			return nil, errors.New("监听快照超限，未保存不完整基线")
		}
		if e = moduleWrite(path, current); e != nil {
			return nil, e
		}
		old, baselineErr = current, nil
	}
	out := buildNetworkThreatReport(current, connectionRows, old, baselineErr == nil)
	fail2ban, fail2banErr := s.Config.Run(ctx, "/usr/bin/fail2ban-client", "status", "sshd")
	out["fail2ban"] = map[string]any{"available": fail2banErr == nil, "status": fail2ban}
	out["checked_at"], out["partial"] = core.Now(), listenerLimit || connectionLimit
	if stat, err := os.Stat(path); err == nil {
		out["baseline_at"] = stat.ModTime().UTC().Format(time.RFC3339)
	}
	return out, nil
}
func (s *Service) moduleTasks(ctx context.Context, action string, in core.AppModuleInput) (any, error) {
	if action == "terminate" {
		return terminateTaskProcess(ctx, in.PID, in.StartTime)
	}
	first, total, e := readProcessSample("/proc")
	if e != nil {
		return nil, e
	}
	started := time.Now()
	sockets := taskSocketSample(ctx)
	socketStart := time.Now()
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-time.After(250 * time.Millisecond):
	}
	latest := taskSocketSample(ctx)
	rates := taskNetworkRates(sockets, latest, time.Since(socketStart))
	counts := taskConnectionCounts(latest)
	second, totalSecond, e := readProcessSample("/proc")
	if e != nil {
		return nil, e
	}
	sampledAt := time.Now()
	sampleInterval := sampledAt.Sub(started)
	processes := computeProcesses(first, second, total, totalSecond, sampleInterval)
	if len(processes) > 500 {
		processes = processes[:500]
	}
	rows := []map[string]any{}
	for _, p := range processes {
		identity, identityErr := readTaskProcessIdentity("/proc", p.PID)
		managed := identityErr == nil && identity.StartTime == second[p.PID].StartTime
		canTerminate := managed && identity.SafeUser
		var cpu, read, write any
		if p.CPUAvailable {
			cpu = p.CPUPercent
		}
		if p.IOAvailable {
			read, write = p.ReadRate, p.WriteRate
		}
		sample := second[p.PID]
		var threads any
		if sample.Threads > 0 {
			threads = sample.Threads
		}
		row := map[string]any{"pid": p.PID, "threads": threads, "effective_uid": taskEffectiveUID("/proc", sample), "name": p.Name, "cpu_percent": cpu, "cpu_available": p.CPUAvailable, "io_available": p.IOAvailable, "memory": p.Memory, "read_rate": read, "write_rate": write, "state": p.State, "start_time": second[p.PID].StartTime, "managed": managed, "can_terminate": canTerminate}
		if sample.StartTime > 0 && first[p.PID].StartTime == sample.StartTime {
			if counts != nil {
				row["tcp_established"] = counts[p.PID]
			}
			if r, ok := rates[p.PID]; ok {
				row["tcp_sample_count"], row["tcp_upload"], row["tcp_download"] = r.count, r.sent, r.received
			}
		}
		rows = append(rows, row)
	}
	connections, connectionErr := s.Config.Run(ctx, "/usr/bin/ss", "-H", "-ntp")
	out := processSnapshotLimits(first, second, len(rows))
	out["sampled_at"], out["sample_interval_ms"] = sampledAt.UTC().Format(time.RFC3339), sampleInterval.Milliseconds()
	out["processes"], out["connections"], out["connections_available"] = rows, connections, connectionErr == nil
	return out, nil
}

// The worker resumes from private persisted policies after executor restarts.
func (s *Service) StartAppModuleWorker() {
	s.StartAppModuleWorkerContext(context.Background())
}

func (s *Service) StartAppModuleWorkerContext(ctx context.Context) {
	s.moduleWorkers.start(ctx, func() {
		s.mu.Lock()
		s.moduleWatchWake = make(chan struct{}, 1)
		s.integrityKernelWake = make(chan struct{}, 1)
		s.mu.Unlock()
	}, s.runIntegrityWatcher, s.runIntegrityKernelWorker, s.runLoadBalanceHealthWorker,s.collectBalance,
		s.runWAFBodyLogRotationWorker, s.runWAFBodyLogRetentionWorker, s.runApacheNumericLogRotationWorker,
		s.runThreatIDSRotationWorker, s.runStatisticsHistoryWorker,
		s.runStatisticsGeoCacheWorker, s.runRemoteSyncWorker, s.runScheduledModuleWorker)
}

func (s *Service) runScheduledModuleWorker(ctx context.Context) {
	s.mu.Lock()
	if ctx.Err() == nil {
		s.recoverSyncPlans()
	}
	s.mu.Unlock()
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-ticker.C:
			s.runDueSyncPlansContext(ctx, now.UTC())
			s.runDueIntegrityContext(ctx, now.UTC())
		}
	}
}
