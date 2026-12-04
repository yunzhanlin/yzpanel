package appcatalog

import (
	"errors"
	"fmt"
	"runtime"
	"strings"
)

// Requirements live in the checksum-bound manifest, NOT only the catalog's
// marketing capability strings. Old strict manifest decoders reject this
// field, so an old handler cannot merely publish a newer installed version.
// Both HTTP-side pulls and executor-side offline verification use this gate.
const StatisticsCursorRetirementFeature = "statistics-cursor-retirement-v1"
const StatisticsRequestIdentityFeature = "statistics-request-identity-v1"

// v2 requires the fixed resource-bounded cache reader and restart fallback;
// the unpublished v1 prototype must not authorize the final2.6 package.
const StatisticsGeographyFeature = "statistics-geodata-v2"

// Separate maintenance grants and original native journals; old health-only
// handlers and the unversioned prototype must not authorize the1.3 package.
const PlatformMaintenanceFeature = "platform-maintenance-v1"
const PlatformMaintenanceFleetFeature = "platform-maintenance-fleet-check-v1"
const PlatformResourceAlertsFeature = "platform-resource-alerts-v1"
const PlatformResourceAlertsVersion = "1.3.2"
const PlatformLoadAlertsFeature = "platform-load-alerts-v2"
const PlatformLoadAlertsVersion = "1.3.4"
const PlatformSwapAlertsFeature = "platform-swap-alerts-v1"
const PlatformSwapAlertsVersion = "1.3.5"
const PlatformHostAlertLifecycleFeature = "platform-host-alert-lifecycle-v1"
const PlatformHostAlertLifecycleVersion = "1.3.6"

func PlatformLoadAlertsSupported(version string) bool {
	return version == PlatformLoadAlertsVersion || PlatformSwapAlertsSupported(version)
}

func PlatformSwapAlertsSupported(version string) bool {
	return version == PlatformSwapAlertsVersion || version == PlatformHostAlertLifecycleVersion
}

// Includes bounded FD-relative nofollow traversal, inode-deduplicated block
// accounting and truthful unknown/partial reporting. Logical-only handlers do
// not authorize the 1.3 package merely by accepting a newer version string.
const DiskInodeUsageFeature = "disk-inode-usage-v1"

// Full-host jobs require original actor/installation-bound dispatch, isolated
// native workers, private receipts, cancellation and sealed recovery. The old
// website-only inode feature must not authorize this wider capability.
const DiskHostJobsFeature = "disk-host-jobs-v1"

// Confirmed pre-start cancellation closes the same original admission only
// after current-operator, lease and empty-scope verification.
const DiskHostCancelSealFeature = "disk-host-cancel-seal-v1"
const DiskHostFileAgeFeature = "disk-host-file-age-v1"

// The2.3.1 browser tracker maintains the original30-minute activity contract
// across long-lived tabs, storage denial and BFCache. A version-only package
// cannot claim this fix on an older compiled collector.
const AnalyticsSessionFeature = "analytics-session-lifecycle-v1"

// A newer label is not authority for reversible kernel transitions, durable
// original-job journals or explicit recovery. Both manifest verification paths
// require this exact compiled Linux handler before authorizing the1.1 package.
const HardeningJournalFeature = "hardening-reversible-journal-v1"

// anti-intrusion is the signed repository identity. intrusion-prevention is
// only its fixed executor target; neither name can borrow another handler.
// The unpublished v1 prototype did not bind kernel process start time.
// It cannot authorize the final1.1 preserving transaction merely by label.
const IntrusionJournalFeature = "intrusion-preserving-journal-v2"

// The published health fix is independent of the unfinished country handler.
// A future country manifest cannot borrow this complete, narrower ABI.
const WAFBoundHealthFeature = "waf-bound-health-v1"

const PHPProcessPolicyFeature = "php-fpm-process-policy-v1"
const PHPProcessPolicyVersion = "1.3.1"
const SiteDiagnosisFeature = "site-diagnosis-ingress-v1"
const SiteDiagnosisVersion = "1.3.0"
const SiteDiagnosisApacheFeature = "site-diagnosis-apache-v1"
const SiteDiagnosisApacheVersion = "1.3.1"
const SiteDiagnosisHistoryFeature = "site-diagnosis-history-v1"
const SiteDiagnosisHistoryVersion = "1.3.2"
const SiteDiagnosisHTTPSRedirectFeature = "site-diagnosis-https-redirect-v1"
const SiteDiagnosisHTTPSRedirectVersion = "1.3.3"

func SiteDiagnosisHistorySupported(version string) bool {
	return version == SiteDiagnosisHistoryVersion || version == SiteDiagnosisHTTPSRedirectVersion
}

func SiteDiagnosisApacheSupported(version string) bool {
	return version == SiteDiagnosisApacheVersion || SiteDiagnosisHistorySupported(version)
}

func SiteDiagnosisSignedVersion(version string) bool {
	return version == SiteDiagnosisVersion || SiteDiagnosisApacheSupported(version)
}

func validSiteDiagnosisRequirements(manifest Manifest) bool {
	features := manifest.RequiredPanelFeatures
	switch manifest.Version {
	case SiteDiagnosisVersion:
		return len(features) == 1 && features[0] == SiteDiagnosisFeature
	case SiteDiagnosisApacheVersion:
		return len(features) == 1 && features[0] == SiteDiagnosisApacheFeature
	case SiteDiagnosisHistoryVersion:
		return len(features) == 2 && features[0] == SiteDiagnosisApacheFeature && features[1] == SiteDiagnosisHistoryFeature
	case SiteDiagnosisHTTPSRedirectVersion:
		return len(features) == 3 && features[0] == SiteDiagnosisApacheFeature &&
			features[1] == SiteDiagnosisHistoryFeature && features[2] == SiteDiagnosisHTTPSRedirectFeature
	default:
		return false
	}
}

const UserAccessOverviewFeature = "user-access-overview-v1"
const UserAccessOverviewVersion = "1.3.2"
const TaskInventoryFeature = "task-host-inventory-v1"
const TaskInventoryVersion = "1.3.0"
const TaskSysVStartupFeature = "task-sysv-startup-v1"
const TaskSysVStartupVersion = "1.3.1"
const TaskOpenSSHInventoryFeature = "task-openssh-inventory-v1"
const TaskOpenSSHInventoryVersion = "1.3.2"

func panelFeatureAvailable(feature string) bool {
	if feature == NFSNativeConfigurationFeature || feature == NFSNativeStoreUpdateFeature || feature == NFSKernelMountModeFeature {
		return runtime.GOOS == "linux" && (runtime.GOARCH == "amd64" || runtime.GOARCH == "arm64")
	}
	if feature == FTPAccountWorkspaceFeature || feature == FTPTransferWorkspaceFeature || feature == FileMonitorPolicyWorkspaceFeature || feature == FileMonitorSnapshotFeature || feature == FileMonitorPolicyPageFeature || feature == FileMonitorRestoreFeature || feature == FileMonitorUndoFeature {
		return runtime.GOOS == "linux" && (runtime.GOARCH == "amd64" || runtime.GOARCH == "arm64")
	}
	if feature == RedisAOFReplayFeature {
		return redisAOFProgrammeFeature(feature)
	}
	if feature == NetworkIDSDurableStopFeature || feature == NetworkIDSIndependentArchiveFeature || feature == NFSSiteArchivePreflightFeature || feature == NFSFixedServiceFeature {
		return runtime.GOOS == "linux" && (runtime.GOARCH == "amd64" || runtime.GOARCH == "arm64")
	}
	if feature == IntrusionDebian12Feature || feature == IntrusionUbuntu26Feature || feature == DailyReportScheduleFeature || feature == DailyReportOutboundWorkspaceFeature || feature == DailyReportArchiveDateFeature || feature == DailyReportHeadingFeature || feature == FTPTransferHistoryFeature || feature == FTPConfinedBuildFeature || feature == DockerMetricsFeature || feature == DockerCurrentEngineFeature || feature == DockerVolumeReferencesFeature || feature == PHPProcessPolicyFeature || feature == SiteDiagnosisFeature || feature == SiteDiagnosisApacheFeature || feature == SiteDiagnosisHistoryFeature || feature == SiteDiagnosisHTTPSRedirectFeature || feature == UserAccessOverviewFeature ||
		feature == TaskInventoryFeature || feature == TaskSysVStartupFeature || feature == TaskOpenSSHInventoryFeature {
		return runtime.GOOS == "linux" && (runtime.GOARCH == "amd64" || runtime.GOARCH == "arm64")
	}
	if feature == PM2RootVendorFeature || feature == PM2ConfigurationArchiveFeature {
		return runtime.GOOS == "linux" && (runtime.GOARCH == "amd64" || runtime.GOARCH == "arm64")
	}
	if feature == PM2EvidencePreservingStopFeature {
		return runtime.GOOS == "linux" && (runtime.GOARCH == "amd64" || runtime.GOARCH == "arm64")
	}
	// Keep the published 1.3.2 ABI available independently of whichever native
	// delivery revision becomes current in a later programme upgrade.
	if feature == NativeMobile132Feature || feature == NativeMobile133Feature {
		return runtime.GOOS == "linux"
	}
	if feature == FilesSyncIndependentBackupFeature || feature == FilesSyncUnpublishedRetentionFeature || feature == FilesSyncPlanPreviewFeature {
		return runtime.GOOS == "linux" && (runtime.GOARCH == "amd64" || runtime.GOARCH == "arm64")
	}
	if feature == IntegrityKernelFeature || feature == EnterpriseKernelFeature {
		return runtime.GOOS == "linux" && (runtime.GOARCH == "amd64" || runtime.GOARCH == "arm64")
	}
	if feature == ApacheNativeCCSiteFeature || feature == ApacheCCLogArchiveFeature {
		return runtime.GOOS == "linux" && (runtime.GOARCH == "amd64" || runtime.GOARCH == "arm64")
	}
	if feature == AnalyticsClientAddressFeature || feature == AnalyticsRoutePerformanceFeature || feature == AnalyticsNavigationOrderFeature || feature == AnalyticsQueryContextFeature || feature == AnalyticsPeriodComparisonFeature || feature == AnalyticsLayoutHeatmapFeature || feature == AnalyticsGeographyFeature || feature == AnalyticsSessionActivityFeature || feature == AnalyticsCampaignAttributionFeature || feature == AnalyticsCollectionExclusionsFeature || feature == AnalyticsAdvertisingFeature || feature == AnalyticsSavedFunnelsFeature || feature == AnalyticsDashboardFeature {
		return runtime.GOOS == "linux"
	}
	if feature == CountryDataDebian12Feature || feature == CountryDataUbuntuLTSFeature || feature == CountryDataOperationsFeature {
		return runtime.GOOS == "linux" && (runtime.GOARCH == "amd64" || runtime.GOARCH == "arm64")
	}
	if feature == CountryDataFeature || feature == PlatformMaintenanceFleetFeature || feature == PlatformResourceAlertsFeature || feature == PlatformLoadAlertsFeature || feature == PlatformSwapAlertsFeature || feature == PlatformHostAlertLifecycleFeature {
		return runtime.GOOS == "linux"
	}
	if feature == LoadBalanceStreamFeature || feature == LegacyPHPFilesSyncFeature {
		return runtime.GOOS == "linux" && (runtime.GOARCH == "amd64" || runtime.GOARCH == "arm64")
	}
	return runtime.GOOS == "linux" && (feature == MemcachedUnixRetirementFeature || feature == MemcachedUnixFeature || feature == ApacheNativeBodySiteFeature || feature == PHPBoundedNativeBuildFeature || feature == PHPSecurity20261021Feature || feature == NativeMobileDeliveryFeature || feature == MobileWebFeature || feature == RuntimePackageVersionFeature || feature == WAFSharedRulesFeature || feature == WAFBoundHealthFeature || feature == StatisticsCursorRetirementFeature || feature == StatisticsRequestIdentityFeature || feature == StatisticsGeographyFeature || feature == PlatformMaintenanceFeature || feature == DiskInodeUsageFeature || feature == DiskHostJobsFeature || feature == DiskHostCancelSealFeature || feature == DiskHostFileAgeFeature || feature == MemcachedDigestFeature || feature == AnalyticsSessionFeature || feature == HardeningJournalFeature || feature == IntrusionJournalFeature || feature == IntrusionUbuntu22Feature)
}

// November builds share a manifest contract, but each runtime is enabled for
// store delivery after its own native acceptance. Exact package identity is
// still checked by validatePHPSecurityNovember.
func panelFeaturesForApplication(id string) func(string) bool {
	return func(feature string) bool {
		if feature == PHPSecurity20261119Feature {
			switch id {
			case "php-82", "php-83", "php-84", "php-85":
				return runtime.GOOS == "linux" && (runtime.GOARCH == "amd64" || runtime.GOARCH == "arm64")
			default:
				return false
			}
		}
		return panelFeatureAvailable(feature)
	}
}

func validatePanelRequirements(manifest Manifest, available func(string) bool) error {
	if handled, err := validateLegacyPHPFilesSyncRequirement(manifest, available); handled {
		return err
	}
	if handled, err := validateFileMonitorPolicyWorkspaceRequirement(manifest, available); handled {
		return err
	}
	if handled, err := validateRedisAOFRequirement(manifest, available); handled {
		return err
	}
	if handled, err := validateMainlineSharedWAFRequirement(manifest, available); handled {
		return err
	}
	if handled, err := validatePM2ConfigurationArchiveRequirement(manifest, available); handled {
		return err
	}
	if handled, err := validateNFSNativeStoreUpdateRequirement(manifest, available); handled {
		return err
	}
	if handled, err := validateNFSNativeConfigurationRequirement(manifest, available); handled {
		return err
	}
	if handled, err := validateNFSFixedServiceRequirement(manifest, available); handled {
		return err
	}
	if handled, err := validateNFSSiteArchivePreflightRequirement(manifest, available); handled {
		return err
	}
	if handled, err := validateNetworkIDSIndependentArchiveRequirement(manifest, available); handled {
		return err
	}
	if handled, err := validateNetworkIDSDurableStopRequirement(manifest, available); handled {
		return err
	}
	if handled, err := validatePM2RootVendorRequirement(manifest, available); handled {
		return err
	}
	if handled, err := validatePM2StopRequirement(manifest, available); handled {
		return err
	}
	if handled, err := validateFilesSyncUnpublishedRequirement(manifest, available); handled {
		return err
	}
	if handled, err := validateAnalyticsQueryRequirement(manifest, available); handled {
		return err
	}
	if handled, err := validateFilesSyncCopyRequirement(manifest, available); handled {
		return err
	}
	if handled, err := validateEnterpriseKernelRequirement(manifest, available); handled {
		return err
	}
	if handled, err := validateIntegrityKernelRequirement(manifest, available); handled {
		return err
	}
	if handled, err := validateAnalyticsNavigationRequirement(manifest, available); handled {
		return err
	}
	if handled, err := validateAnalyticsRouteRequirement(manifest, available); handled {
		return err
	}
	if handled, err := validateAnalyticsClientAddressRequirement(manifest, available); handled {
		return err
	}
	if handled, err := validateIntrusionUbuntu22Requirement(manifest, available); handled {
		return err
	}
	if handled, err := validateLoadBalanceStreamRequirement(manifest, available); handled {
		return err
	}
	// The independent Unix profile requires its exact compiled Core/Root
	// handlers. Availability is not a claim of runtime or commercial acceptance.
	if handled, err := validateMemcachedUnixRequirement(manifest, available); handled {
		return err
	}
	if handled, err := validateApacheCCArchiveRequirement(manifest, available); handled {
		return err
	}
	if handled, err := validateApacheNativeCCRequirement(manifest, available); handled {
		return err
	}
	if handled, err := validateApacheNativeBodyRequirement(manifest, available); handled {
		return err
	}
	if handled, err := validatePHPSecurityRequirement(manifest, available); handled {
		return err
	}
	if handled, err := validateDailyReportScheduleRequirement(manifest, available); handled {
		return err
	}
	if handled, err := validateFTPTransferHistoryRequirement(manifest, available); handled {
		return err
	}
	if handled, err := validateDockerMetricsRequirement(manifest, available); handled {
		return err
	}
	if handled, err := validateRuntimePackageRequirement(manifest, available); handled {
		return err
	}
	if handled, err := validateNativeMobileRequirement(manifest, available); handled {
		return err
	}
	if err := validateCountryDataRequirement(manifest); err != nil {
		return err
	}
	if manifest.ID == "task-manager" {
		comparison, valid := CompareVersions(manifest.Version, "1.2.1")
		if !valid || comparison > 0 && (len(manifest.RequiredPanelFeatures) != 1 ||
			!(manifest.Version == TaskInventoryVersion && manifest.RequiredPanelFeatures[0] == TaskInventoryFeature ||
				manifest.Version == TaskSysVStartupVersion && manifest.RequiredPanelFeatures[0] == TaskSysVStartupFeature ||
				manifest.Version == TaskOpenSSHInventoryVersion && manifest.RequiredPanelFeatures[0] == TaskOpenSSHInventoryFeature)) {
			return errors.New("任务管理器新版须声明对应版本的系统清单处理器")
		}
	}
	if manifest.ID == "user-manager" {
		base, _, _ := strings.Cut(manifest.Version, "-")
		comparison, valid := CompareVersions(base, UserAccessOverviewVersion)
		if !valid || comparison >= 0 && (manifest.Version != UserAccessOverviewVersion || len(manifest.RequiredPanelFeatures) != 1 || manifest.RequiredPanelFeatures[0] != UserAccessOverviewFeature) {
			return errors.New("用户管理 1.3.2 须声明固定版本的账户权限总览")
		}
	}
	if manifest.ID == "site-diagnosis" {
		base, _, _ := strings.Cut(manifest.Version, "-")
		comparison, valid := CompareVersions(base, SiteDiagnosisVersion)
		if !valid || comparison >= 0 && !validSiteDiagnosisRequirements(manifest) {
			return errors.New("网站诊断须声明固定版本的检查和历史处理器")
		}
	}
	if manifest.ID == "php-code-security" {
		base, _, _ := strings.Cut(manifest.Version, "-")
		comparison, valid := CompareVersions(base, PHPProcessPolicyVersion)
		if !valid {
			return errors.New("PHP 代码安全处理器版本无法核对")
		}
		if comparison >= 0 && (manifest.Version != PHPProcessPolicyVersion || len(manifest.RequiredPanelFeatures) != 1 || manifest.RequiredPanelFeatures[0] != PHPProcessPolicyFeature) {
			return errors.New("PHP 代码安全 1.3.1 须声明固定版本的站点 PHP-FPM 进程限制处理器")
		}
	}
	if manifest.ID == "nginx-waf" {
		base, _, _ := strings.Cut(manifest.Version, "-")
		comparison, valid := CompareVersions(base, "2.5.2")
		if !valid {
			return errors.New("Nginx WAF 处理器版本无法核对")
		}
		// Exact future2.6 is separately shape-checked above and still refused
		// by production availability below. Neither label grants a handler.
		if comparison >= 0 && countryDataFeature(manifest.Version) == "" && (manifest.Version != "2.5.2" || len(manifest.RequiredPanelFeatures) != 1 || manifest.RequiredPanelFeatures[0] != WAFBoundHealthFeature) {
			return errors.New("Nginx WAF 2.5.2 须声明固定完整版本与站点绑定的健康检查处理器")
		}
	}
	if manifest.ID == "anti-intrusion" {
		base, _, _ := strings.Cut(manifest.Version, "-")
		comparison, valid := CompareVersions(base, "1.1.0")
		if !valid {
			return errors.New("防入侵处理器版本无法核对")
		}
		if comparison >= 0 && (manifest.Version != "1.1.0" || len(manifest.RequiredPanelFeatures) != 1 || manifest.RequiredPanelFeatures[0] != IntrusionJournalFeature) {
			return errors.New("防入侵1.1.0须声明固定完整版本与保留封禁的持久事务处理器")
		}
	}
	if manifest.ID == "system-hardening" {
		base, _, _ := strings.Cut(manifest.Version, "-")
		comparison, valid := CompareVersions(base, "1.1.0")
		if !valid {
			return errors.New("系统加固处理器版本无法核对")
		}
		if comparison >= 0 && (manifest.Version != "1.1.0" || len(manifest.RequiredPanelFeatures) != 1 || manifest.RequiredPanelFeatures[0] != HardeningJournalFeature) {
			return errors.New("系统加固1.1.0仅接受固定完整版本及可逆持久事务处理器声明")
		}
	}
	if handled, err := validateMemcachedDigestRequirement(manifest, available); handled {
		return err
	}
	if manifest.ID == "website-analytics" {
		base, _, _ := strings.Cut(manifest.Version, "-")
		comparison, valid := CompareVersions(base, "2.3.1")
		if !valid {
			return errors.New("浏览器分析会话处理器版本无法核对")
		}
		if comparison >= 0 && (manifest.Version != "2.3.1" || len(manifest.RequiredPanelFeatures) != 1 || manifest.RequiredPanelFeatures[0] != AnalyticsSessionFeature) {
			return errors.New("浏览器分析2.3.1仅接受固定完整版本及有界会话生命周期处理器声明")
		}
	}
	if manifest.ID == "disk-analysis" {
		base, _, _ := strings.Cut(manifest.Version, "-")
		comparison, valid := CompareVersions(base, "1.3.0")
		if !valid {
			return errors.New("磁盘分析版本无法核对")
		}
		if comparison >= 0 {
			switch manifest.Version {
			case "1.3.0":
				if len(manifest.RequiredPanelFeatures) != 1 || manifest.RequiredPanelFeatures[0] != DiskInodeUsageFeature {
					return errors.New("磁盘分析1.3仅接受 inode 分配块、有界不跟随链接处理器声明")
				}
			case "1.4.0":
				inode, host := false, false
				for _, f := range manifest.RequiredPanelFeatures {
					inode = inode || f == DiskInodeUsageFeature
					host = host || f == DiskHostJobsFeature
				}
				if len(manifest.RequiredPanelFeatures) != 2 || !inode || !host {
					return errors.New("磁盘分析1.4须同时声明 inode 空间与独立全盘后台任务处理器")
				}
			case "1.4.1", "1.4.2":
				inode, host, cancel, age := false, false, false, false
				for _, f := range manifest.RequiredPanelFeatures {
					inode = inode || f == DiskInodeUsageFeature
					host = host || f == DiskHostJobsFeature
					cancel = cancel || f == DiskHostCancelSealFeature
					age = age || f == DiskHostFileAgeFeature
				}
				expected := 3
				withAge := manifest.Version == "1.4.2"
				if withAge {
					expected++
				}
				if len(manifest.RequiredPanelFeatures) != expected || !inode || !host || !cancel || age != withAge {
					return errors.New("磁盘分析版本缺少相应的全盘扫描、取消或文件时间分布能力")
				}
			default:
				return errors.New("磁盘分析新格式仅允许固定完整版本1.3.0、1.4.0、1.4.1或1.4.2")
			}
		}
	}
	if manifest.ID == "platform-ops" {
		base, _, _ := strings.Cut(manifest.Version, "-")
		comparison, valid := CompareVersions(base, "1.3.0")
		if !valid {
			return errors.New("维护应用版本无法核对")
		}
		if comparison >= 0 {
			expected := []string{PlatformMaintenanceFeature}
			switch manifest.Version {
			case "1.3.0":
			case "1.3.1":
				expected = append(expected, PlatformMaintenanceFleetFeature)
			case PlatformResourceAlertsVersion:
				expected = append(expected, PlatformMaintenanceFleetFeature, PlatformResourceAlertsFeature)
			case PlatformLoadAlertsVersion:
				expected = append(expected, PlatformMaintenanceFleetFeature, PlatformResourceAlertsFeature, PlatformLoadAlertsFeature)
			case PlatformSwapAlertsVersion, PlatformHostAlertLifecycleVersion:
				expected = append(expected, PlatformMaintenanceFleetFeature, PlatformResourceAlertsFeature, PlatformLoadAlertsFeature, PlatformSwapAlertsFeature)
				if manifest.Version == PlatformHostAlertLifecycleVersion {
					expected = append(expected, PlatformHostAlertLifecycleFeature)
				}
			default:
				return errors.New("维护应用需要固定版本及匹配的处理器")
			}
			if len(manifest.RequiredPanelFeatures) != len(expected) {
				return errors.New("维护应用缺少对应版本的处理器")
			}
			for _, required := range expected {
				found := false
				for _, feature := range manifest.RequiredPanelFeatures {
					found = found || feature == required
				}
				if !found {
					return fmt.Errorf("维护应用缺少 %s 处理器", required)
				}
			}
		}
	}
	if manifest.ID == "website-statistics-v2" {
		base, _, _ := strings.Cut(manifest.Version, "-")
		comparison, valid := CompareVersions(base, "2.4.1")
		if !valid {
			return errors.New("统计历史处理器版本无法核对，未安装或更新应用")
		}
		if comparison >= 0 {
			found := false
			for _, feature := range manifest.RequiredPanelFeatures {
				found = found || feature == StatisticsCursorRetirementFeature
			}
			if !found {
				return errors.New("统计历史新版本缺少必需的面板处理器声明，未安装或更新应用")
			}
		}
		identity, valid := CompareVersions(base, "2.5.0")
		if !valid {
			return errors.New("统计请求标识版本无法核对")
		}
		if identity >= 0 {
			found := false
			for _, feature := range manifest.RequiredPanelFeatures {
				found = found || feature == StatisticsRequestIdentityFeature
			}
			if !found {
				return errors.New("统计2.5缺少必需的请求标识、迁移恢复及压缩归档处理器声明")
			}
		}
		geography, valid := CompareVersions(base, "2.6.0")
		if !valid {
			return errors.New("统计地域版本无法核对")
		}
		if geography >= 0 {
			found := false
			for _, feature := range manifest.RequiredPanelFeatures {
				found = found || feature == StatisticsGeographyFeature
			}
			if !found {
				return errors.New("统计2.6缺少独立签名的离线地域数据处理器声明")
			}
		}
	}
	if len(manifest.RequiredPanelFeatures) == 0 {
		return nil
	}
	if len(manifest.RequiredPanelFeatures) > 8 || manifest.Delivery.Provider != "panel-module" || available == nil {
		return errors.New("应用面板处理器要求无效")
	}
	seen := map[string]bool{}
	for _, feature := range manifest.RequiredPanelFeatures {
		if !idPattern.MatchString(feature) || seen[feature] {
			return errors.New("应用面板处理器要求无效或重复")
		}
		seen[feature] = true
		if feature == TaskInventoryFeature && (manifest.ID != "task-manager" || manifest.Version != TaskInventoryVersion || manifest.Delivery.Target != manifest.ID || manifest.Delivery.ManageRoute != "app-modules") {
			return errors.New("系统清单处理器仅属于任务管理器 1.3.0")
		}
		if feature == TaskSysVStartupFeature && (manifest.ID != "task-manager" || manifest.Version != TaskSysVStartupVersion ||
			manifest.Delivery.Target != manifest.ID || manifest.Delivery.ManageRoute != "app-modules") {
			return errors.New("SysV 启动清单处理器仅属于任务管理器 1.3.1")
		}
		if feature == TaskOpenSSHInventoryFeature && (manifest.ID != "task-manager" || manifest.Version != TaskOpenSSHInventoryVersion ||
			manifest.Delivery.Target != manifest.ID || manifest.Delivery.ManageRoute != "app-modules") {
			return errors.New("OpenSSH 会话清单处理器仅属于任务管理器 1.3.2")
		}
		if feature == UserAccessOverviewFeature && (manifest.ID != "user-manager" || manifest.Version != UserAccessOverviewVersion || manifest.Delivery.Target != manifest.ID || manifest.Delivery.ManageRoute != "app-modules") {
			return errors.New("账户权限总览仅属于用户管理 1.3.2")
		}
		if feature == SiteDiagnosisFeature && (manifest.ID != "site-diagnosis" || manifest.Version != SiteDiagnosisVersion || manifest.Delivery.Target != manifest.ID || manifest.Delivery.ManageRoute != "app-modules") {
			return errors.New("站点入口检查处理器仅属于网站诊断 1.3.0")
		}
		if feature == SiteDiagnosisApacheFeature && (manifest.ID != "site-diagnosis" || !SiteDiagnosisApacheSupported(manifest.Version) || manifest.Delivery.Target != manifest.ID || manifest.Delivery.ManageRoute != "app-modules") {
			return errors.New("Apache 诊断须绑定受支持的网站诊断版本")
		}
		if feature == SiteDiagnosisHistoryFeature && (manifest.ID != "site-diagnosis" || !SiteDiagnosisHistorySupported(manifest.Version) ||
			manifest.Delivery.Provider != "panel-module" || manifest.Delivery.Target != manifest.ID || manifest.Delivery.ManageRoute != "app-modules") {
			return errors.New("历史报告须绑定受支持的网站诊断版本")
		}
		if feature == SiteDiagnosisHTTPSRedirectFeature && (manifest.ID != "site-diagnosis" ||
			manifest.Version != SiteDiagnosisHTTPSRedirectVersion || manifest.Delivery.Provider != "panel-module" ||
			manifest.Delivery.Target != manifest.ID || manifest.Delivery.ManageRoute != "app-modules") {
			return errors.New("受管 HTTPS 跳转检查须绑定网站诊断 1.3.3")
		}
		if feature == PHPProcessPolicyFeature && (manifest.ID != "php-code-security" || manifest.Version != PHPProcessPolicyVersion || manifest.Delivery.Target != manifest.ID || manifest.Delivery.ManageRoute != "app-modules") {
			return errors.New("站点 PHP-FPM 进程限制处理器仅属于 PHP 代码安全 1.3.1")
		}
		if feature == WAFBoundHealthFeature && (manifest.ID != "nginx-waf" || manifest.Version != "2.5.2" || manifest.Delivery.Target != manifest.ID || manifest.Delivery.ManageRoute != "security") {
			return errors.New("站点绑定健康检查处理器仅属于nginx-waf2.5.2的固定安全管理目标")
		}
		if feature == IntrusionJournalFeature && (manifest.ID != "anti-intrusion" || manifest.Version != "1.1.0" || manifest.Delivery.Target != "intrusion-prevention" || manifest.Delivery.ManageRoute != "security") {
			return errors.New("防入侵事务处理器仅属于anti-intrusion1.1.0的固定安全管理目标")
		}
		if feature == HardeningJournalFeature && (manifest.ID != "system-hardening" || manifest.Version != "1.1.0" || manifest.Delivery.Target != manifest.ID || manifest.Delivery.ManageRoute != "security") {
			return errors.New("可逆加固事务处理器要求仅属于system-hardening1.1.0")
		}
		if feature == AnalyticsSessionFeature && (manifest.ID != "website-analytics" || manifest.Version != "2.3.1" || manifest.Delivery.Target != manifest.ID || manifest.Delivery.ManageRoute != "app-modules") {
			return errors.New("浏览器会话处理器要求仅属于website-analytics2.3.1")
		}
		if feature == DiskInodeUsageFeature && (manifest.ID != "disk-analysis" || manifest.Version != "1.3.0" && manifest.Version != "1.4.0" && manifest.Version != "1.4.1" && manifest.Version != "1.4.2" || manifest.Delivery.Target != manifest.ID || manifest.Delivery.ManageRoute != "app-modules") {
			return errors.New("inode 空间处理器要求须绑定磁盘分析的受支持版本")
		}
		if feature == DiskHostJobsFeature && (manifest.ID != "disk-analysis" || manifest.Version != "1.4.0" && manifest.Version != "1.4.1" && manifest.Version != "1.4.2" || manifest.Delivery.Target != manifest.ID || manifest.Delivery.ManageRoute != "app-modules") {
			return errors.New("全盘后台任务处理器须绑定磁盘分析的受支持版本")
		}
		if feature == DiskHostCancelSealFeature && (manifest.ID != "disk-analysis" || manifest.Version != "1.4.1" && manifest.Version != "1.4.2" || manifest.Delivery.Target != manifest.ID || manifest.Delivery.ManageRoute != "app-modules") {
			return errors.New("原取消收尾处理器须绑定磁盘分析的受支持版本")
		}
		if feature == DiskHostFileAgeFeature && (manifest.ID != "disk-analysis" || manifest.Version != "1.4.2" ||
			manifest.Delivery.Provider != "panel-module" || manifest.Delivery.Target != manifest.ID || manifest.Delivery.ManageRoute != "app-modules") {
			return errors.New("按修改时间的空间统计须绑定磁盘分析1.4.2")
		}
		if feature == PlatformMaintenanceFeature && (manifest.ID != "platform-ops" || manifest.Version != "1.3.0" && manifest.Version != "1.3.1" && manifest.Version != PlatformResourceAlertsVersion && !PlatformLoadAlertsSupported(manifest.Version) || manifest.Delivery.Target != manifest.ID) {
			return errors.New("独立维护处理器仅适用于固定版本的平台运维")
		}
		if feature == PlatformMaintenanceFleetFeature && (manifest.ID != "platform-ops" || manifest.Version != "1.3.1" && manifest.Version != PlatformResourceAlertsVersion && !PlatformLoadAlertsSupported(manifest.Version) || manifest.Delivery.Target != manifest.ID) {
			return errors.New("批量检查处理器须绑定受支持的平台运维版本")
		}
		if feature == PlatformResourceAlertsFeature && (manifest.ID != "platform-ops" || manifest.Version != PlatformResourceAlertsVersion && !PlatformLoadAlertsSupported(manifest.Version) ||
			manifest.Delivery.Provider != "panel-module" || manifest.Delivery.Target != manifest.ID || manifest.Delivery.ManageRoute != "app-modules") {
			return errors.New("指标告警处理器须绑定受支持的平台运维版本和固定管理目标")
		}
		if feature == PlatformLoadAlertsFeature && (manifest.ID != "platform-ops" || !PlatformLoadAlertsSupported(manifest.Version) ||
			manifest.Delivery.Provider != "panel-module" || manifest.Delivery.Target != manifest.ID || manifest.Delivery.ManageRoute != "app-modules") {
			return errors.New("负载告警处理器须绑定受支持的平台运维版本")
		}
		if feature == PlatformSwapAlertsFeature && (manifest.ID != "platform-ops" || !PlatformSwapAlertsSupported(manifest.Version) ||
			manifest.Delivery.Provider != "panel-module" || manifest.Delivery.Target != manifest.ID || manifest.Delivery.ManageRoute != "app-modules") {
			return errors.New("Swap 告警处理器须绑定受支持的平台运维版本")
		}
		if feature == PlatformHostAlertLifecycleFeature && (manifest.ID != "platform-ops" || manifest.Version != PlatformHostAlertLifecycleVersion ||
			manifest.Delivery.Provider != "panel-module" || manifest.Delivery.Target != manifest.ID || manifest.Delivery.ManageRoute != "app-modules") {
			return errors.New("主机登记变更后的告警收尾须绑定平台运维 1.3.6")
		}
		if (feature == StatisticsCursorRetirementFeature || feature == StatisticsRequestIdentityFeature || feature == StatisticsGeographyFeature) && (manifest.ID != "website-statistics-v2" || manifest.Delivery.Target != manifest.ID) {
			return errors.New("统计历史处理器要求不属于该应用")
		}
		if !available(feature) {
			return fmt.Errorf("面板处理器不支持 %s；请先升级面板，未安装或更新应用", feature)
		}
	}
	return nil
}
