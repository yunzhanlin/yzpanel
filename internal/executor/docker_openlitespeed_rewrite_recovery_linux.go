//go:build linux

package executor

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"time"

	"golang.org/x/sys/unix"
	"local/panel/internal/core"
)

func readOpenLiteSpeedRewriteJournal(root *os.Root, project string) (openLiteSpeedRewriteJournal, error) {
	var record openLiteSpeedRewriteJournal
	file, err := root.OpenFile(openLiteSpeedPendingRewrite, os.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		return record, err
	}
	defer file.Close()
	info, err := file.Stat()
	badRecord := errors.New("OpenLiteSpeed 原重写事务记录无法核对，已保留")
	const maximum = 512 << 10
	if err != nil || !moduleRecordInfo(info, false, false) || info.Mode().Perm() != 0600 || info.Size() == 0 || info.Size() > maximum {
		return record, badRecord
	}
	decoder := json.NewDecoder(io.LimitReader(file, maximum+1))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&record) != nil || decoder.Decode(new(any)) != io.EOF ||
		!core.ValidID(record.ID) || record.Project != project || (record.Site != core.OpenLiteSpeedMain && !core.ValidOpenLiteSpeedConfigName(record.Site)) ||
		len(record.Original) == 0 || len(record.Original) > openLiteSpeedConfigReadLimit ||
		len(record.Candidate) == 0 || len(record.Candidate) > openLiteSpeedConfigReadLimit {
		return record, badRecord
	}
	if record.Site == core.OpenLiteSpeedMain {
		if record.Path != openLiteSpeedMainFile || record.ServerSHA256 != core.Hash(string(record.Original)) {
			return record, badRecord
		}
	} else if path, ok := openLiteSpeedVhostConfigPath(record.Path); !ok || path != record.Path {
		return record, badRecord
	}
	return record, nil
}

func recoverOpenLiteSpeedRewrite(ctx context.Context, id, siteName string) (core.OpenLiteSpeedRewriteResult, error) {
	admission, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	locked, unlock, err := composeLockWithAdmission(ctx, admission)
	if err != nil {
		return core.OpenLiteSpeedRewriteResult{}, err
	}
	defer unlock()
	d, err := openComposeUpdateDirectory(dockerProjects, id)
	if err != nil {
		return core.OpenLiteSpeedRewriteResult{}, err
	}
	defer d.Close()
	record, err := readOpenLiteSpeedRewriteJournal(d.root, id)
	if err != nil || record.Site != siteName {
		return core.OpenLiteSpeedRewriteResult{}, errors.New("找不到所选网站可恢复的原重写事务")
	}
	plan := openLiteSpeedRewritePlan{operation: record.ID, path: record.Path,
		original: string(record.Original), candidate: string(record.Candidate)}
	err = withVerifiedOpenLiteSpeed(locked, id, func(project composeMetadata, instance composeHTTPContainer) error {
		plan.project, plan.instance = project, instance
		server, err := readOpenLiteSpeedConfigFile(locked, instance.ID, openLiteSpeedConfigRoot+"httpd_config.conf")
		if err != nil || (core.Hash(server) != record.ServerSHA256 && !(siteName == core.OpenLiteSpeedMain && server == plan.candidate)) {
			return errors.New("OpenLiteSpeed 主配置已变化，原备份保留")
		}
		file, err := openLiteSpeedIndependentRewritePath(locked, instance.ID, server, siteName)
		if err != nil || file != record.Path {
			return errors.New("原重写事务与当前网站配置路径不符")
		}
		return nil
	})
	if err != nil {
		return plan.report, err
	}
	volume, err := openOpenLiteSpeedRewriteVolume(locked, plan.project, plan.instance, plan.path)
	if err != nil {
		return plan.report, err
	}
	defer volume.close()
	if err := rollbackOpenLiteSpeedRewrite(volume, plan); err != nil {
		return plan.report, err
	}
	if err := closeOpenLiteSpeedRewriteJournal(d.root, plan.operation, "restored"); err != nil {
		return plan.report, err
	}
	plan.report = core.OpenLiteSpeedRewriteResult{ProjectID: id, Site: siteName, State: "restored"}
	return plan.report, nil
}
