package appcatalog

import (
	"errors"
	"strings"
)

const FilesSyncUnpublishedRetentionVersion = "2.0.1"
const FilesSyncUnpublishedStableRevision = "2.0.2"
const FilesSyncUnpublishedRetentionFeature = "files-sync-unpublished-retention-v1"
const FilesSyncPlanPreviewVersion = "2.0.3"
const FilesSyncPlanPreviewFeature = "files-sync-saved-plan-preview-v1"

func FilesSyncPlanPreviewSupported(version string) bool {
	return version == FilesSyncPlanPreviewVersion
}

// FilesSyncIndependentBackupRecordVersion returns the durable format carried by
// a supported signed application revision. Package revisions can advance while
// the record version stays readable by previously deployed executors.
func FilesSyncIndependentBackupRecordVersion(version string) string {
	switch version {
	case FilesSyncIndependentBackupVersion:
		return FilesSyncIndependentBackupVersion
	case FilesSyncUnpublishedRetentionVersion, FilesSyncUnpublishedStableRevision, FilesSyncPlanPreviewVersion:
		return FilesSyncUnpublishedRetentionVersion
	default:
		return ""
	}
}

func FilesSyncIndependentBackupSupported(version string) bool {
	return FilesSyncIndependentBackupRecordVersion(version) != ""
}

func FilesSyncUnpublishedRetentionSupported(version string) bool {
	return FilesSyncIndependentBackupRecordVersion(version) == FilesSyncUnpublishedRetentionVersion
}

// The old independent-copy ABI must not authorize forensic retention merely
// because the package label advanced. Preserve its exact 2.0.0 contract.
func validateFilesSyncUnpublishedRequirement(m Manifest, available func(string) bool) (bool, error) {
	mentions := false
	for _, f := range m.RequiredPanelFeatures {
		mentions = mentions || f == FilesSyncUnpublishedRetentionFeature || f == FilesSyncPlanPreviewFeature
	}
	if m.ID != "files-sync" {
		if mentions {
			return true, errors.New("未发布原片段保留处理器不能授权其他应用")
		}
		return false, nil
	}
	base, _, _ := strings.Cut(m.Version, "-")
	cmp, valid := CompareVersions(base, FilesSyncUnpublishedRetentionVersion)
	if !mentions && (!valid || cmp < 0) {
		return false, nil
	}
	features := map[string]bool{}
	for _, f := range m.RequiredPanelFeatures {
		if features[f] {
			return true, errors.New("文件同步须声明互不重复的固定处理器")
		}
		features[f] = true
	}
	preview := FilesSyncPlanPreviewSupported(m.Version)
	featureCount := 2
	if preview {
		featureCount++
	}
	if !FilesSyncUnpublishedRetentionSupported(m.Version) || m.Delivery.Provider != "panel-module" || m.Delivery.Target != "files-sync" || m.Delivery.ManageRoute != "app-modules" ||
		len(features) != featureCount || !features[FilesSyncIndependentBackupFeature] || !features[FilesSyncUnpublishedRetentionFeature] ||
		features[FilesSyncPlanPreviewFeature] != preview {
		return true, errors.New("文件同步须声明与签名版本对应的固定处理器")
	}
	if available == nil || !available(FilesSyncIndependentBackupFeature) || !available(FilesSyncUnpublishedRetentionFeature) ||
		preview && !available(FilesSyncPlanPreviewFeature) {
		return true, errors.New("请先升级面板：缺少未发布主意图的有界离线核对、原字节保留和固定版本处理器")
	}
	return true, nil
}
