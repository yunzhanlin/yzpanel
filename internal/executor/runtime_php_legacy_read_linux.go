//go:build linux

package executor

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"runtime"
	"time"

	"local/panel/internal/core"
	"local/panel/internal/runtimecatalog"
)

// These are the exact four C755 release identities, retained for reading an
// original installation. A human-readable source label changed in Main; that
// does not authorize rewriting an installed manifest or inventing a newer
// compiler-collection witness. New publications still use the current catalogue
// and its mandatory nativeCompilerCollectionContract.
func reviewedLegacyPHPRelease(record, expected runtimecatalog.Release) bool {
	official, found := runtimecatalog.Find(expected.ID)
	if !found || official != expected || expected.Family != "php" {
		return false
	}
	switch expected.ID {
	case "php-8.2.35", "php-8.3.36", "php-8.4.27", "php-8.5.12":
	default:
		return false
	}
	legacy := expected
	legacy.Source = "PHP 官方安全补丁 · 2026-10-21 · CVE-2026-109618 / CVE-2026-109619 · 官方 SHA-256 核对"
	return record == legacy && record != expected
}

func legacyPHPBuildMetadata(m RuntimeManifest, r runtimecatalog.Release) bool {
	if !reviewedLegacyPHPRelease(m.Release, r) || m.Architecture != runtime.GOARCH || m.CompilerCollection != "" {
		return false
	}
	if _, err := time.Parse(time.RFC3339, m.InstalledAt); err != nil {
		return false
	}
	if r.ID == "php-8.2.35" || r.ID == "php-8.3.36" {
		want := RuntimeCompilerPolicy{runtimePHPCompilerGCID, r.ID, r.SHA256, runtimePHPCompilerGCFlags}
		return m.CompilerPolicy != nil && *m.CompilerPolicy == want && validateRuntimePHPBuildTransforms(r, m.BuildTransforms) == nil
	}
	// The original 8.4/8.5 builds did not use the fileinfo representation or GC
	// policy. Never attach those newer records to the original old binaries.
	return m.CompilerPolicy == nil && len(m.BuildTransforms) == 0
}

func verifyLegacyPHPRuntime(r runtimecatalog.Release, m RuntimeManifest, original []byte) error {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if !legacyPHPBuildMetadata(m, r) {
		return errRuntimePHPPublication
	}
	ancestry, err := runtimePHPPublicationAncestry(r.Prefix())
	if err != nil {
		return err
	}
	records, err := runtimeInstallRecordRoot()
	if err != nil {
		return err
	}
	defer records.Close()
	return verifyLegacyPHPRuntimeTree(ctx, r, m, original, r.Prefix(), ancestry, records)
}

// The production entry above always uses the exact catalogue prefix and fixed
// private original installation ledger. This seam only permits Root fixtures.
func verifyLegacyPHPRuntimeTree(ctx context.Context, r runtimecatalog.Release, m RuntimeManifest, original []byte, prefix string, ancestry []programQueueSnapshot, records *os.Root) error {
	if ctx == nil || ctx.Err() != nil || records == nil || !legacyPHPBuildMetadata(m, r) || len(ancestry) == 0 || ancestry[0].path != prefix || !runtimePHPAncestryCurrent(ancestry) {
		return errRuntimePHPPublication
	}
	rootInfo, err := records.Stat(".")
	if err != nil || !runtimeInstallPrivateDirectory(rootInfo) {
		return errRuntimePHPPublication
	}
	recordsCurrent := func() bool {
		held, e1 := records.Stat(".")
		named, e2 := os.Lstat(records.Name())
		return e1 == nil && e2 == nil && runtimeInstallPrivateDirectory(named) && programQueueSame(rootInfo, held) && programQueueSame(rootInfo, named)
	}
	if !recordsCurrent() {
		return errRuntimePHPPublication
	}
	canonical, err := json.MarshalIndent(m, "", "  ")
	if err != nil || !bytes.Equal(canonical, original) {
		return errRuntimePHPPublication
	}
	tree, err := holdRuntimePHPFiles(ctx, prefix, runtime.GOARCH, true)
	if err != nil {
		return err
	}
	defer tree.close()
	seal := m.Publication
	if !bytes.Equal(tree.manifest, original) || seal == nil || seal.Format != 1 || !core.ValidID(seal.JobID) || seal.SourceSHA256 != r.SHA256 || len(seal.Artifacts) != 2 {
		return errRuntimePHPPublication
	}
	for _, name := range []string{"bin/php", "sbin/php-fpm"} {
		if seal.Artifacts[name] != tree.artifacts[name] {
			return errRuntimePHPPublication
		}
	}
	info, err := records.Lstat(seal.JobID + ".json")
	if err != nil || !runtimeInstallPrivateFile(info) {
		return errRuntimePHPPublication
	}
	raw, err := readRuntimeInstallPrivateFile(records, seal.JobID+".json")
	if err != nil {
		return err
	}
	var publisher InstallStatus
	if json.Unmarshal(raw, &publisher) != nil || validateRuntimeInstallStatus(publisher, seal.JobID) != nil || publisher.ReleaseID != r.ID || publisher.ExtensionID != "" || publisher.State != "succeeded" || publisher.Error != "" || !legacyPHPPublisherSteps(r.ID, publisher.Steps) {
		return errRuntimePHPPublication
	}
	canonical, err = json.Marshal(publisher)
	if err != nil || !bytes.Equal(canonical, raw) {
		return errRuntimePHPPublication
	}
	if _, err = os.Lstat(prefix + ".pending-" + publisher.JobID); !errors.Is(err, os.ErrNotExist) {
		return errRuntimePHPPublication
	}
	latest, err := readRuntimeInstallPrivateFile(records, publisher.JobID+".json")
	now, e2 := records.Lstat(publisher.JobID + ".json")
	if err != nil || e2 != nil || !bytes.Equal(raw, latest) || !runtimeInstallSamePrivateFile(info, now) || !recordsCurrent() || !runtimePHPAncestryCurrent(ancestry) || !tree.bytesCurrent(ctx) || !runtimePHPAncestryCurrent(ancestry) {
		return errRuntimePHPPublication
	}
	latest, err = readRuntimeInstallPrivateFile(records, publisher.JobID+".json")
	now, e2 = records.Lstat(publisher.JobID + ".json")
	if ctx.Err() != nil || err != nil || e2 != nil || !bytes.Equal(raw, latest) || !runtimeInstallSamePrivateFile(info, now) || !recordsCurrent() || !tree.current(ctx) || !runtimePHPAncestryCurrent(ancestry) {
		return errRuntimePHPPublication
	}
	return nil
}

// A historical producer emitted one additional download-progress step at this
// exact position. Validate its complete original sequence; do not edit/filter
// records or reuse this variant as a current build/old OOM admission witness.
func legacyPHPPublisherSteps(release string, steps []core.Step) bool {
	if core.RuntimePHPPublicationSteps(release, steps) {
		return true
	}
	r, ok := runtimecatalog.Find(release)
	if !ok || r.Family != "php" {
		return false
	}
	switch release {
	case "php-8.2.35", "php-8.3.36", "php-8.4.27", "php-8.5.12":
	default:
		return false
	}
	messages := []string{"核对固定版本目录，等待源码构建锁", "本次安装总时限 240 分钟；超时即失败，不发布未校验程序", "正在从官方站点下载精确版本源码并校验完整性", "已从官方站点下载源码，并通过目录中固定的 SHA-256 校验"}
	selected := release == "php-8.2.35" || release == "php-8.3.36"
	if selected {
		messages = append(messages, "已逐字节核对 fileinfo 原始数据库；仅使用审核过的低内存构建表示，保留原文件、全部扩展及优化参数")
	}
	messages = append(messages, "以独立构建用户配置精确版本及固定模块")
	if selected {
		messages = append(messages, "已启用固定 GCC 低内存编译策略；保留 -O2 和全部扩展，安装单元硬限 1 GiB、零交换，启动前保留 512 MiB 主机余量")
	}
	if len(steps) != len(messages)+4 {
		return false
	}
	for i, message := range messages {
		if steps[i].Message != message {
			return false
		}
	}
	compiled := false
	for jobs := 1; jobs <= 4; jobs++ {
		compiled = compiled || steps[len(messages)].Message == fmt.Sprintf("开始源码编译（%d 个并行任务）；完整构建日志保存在专用缓存目录", jobs)
	}
	return compiled && steps[len(messages)+1].Message == "编译完成，安装到暂存目录" && steps[len(messages)+2].Message == core.RuntimePHPPublicationStep && steps[len(messages)+3].Message == "独立目录安装完成；精确版本与固定构建模块核对通过"
}
