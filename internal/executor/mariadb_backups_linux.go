//go:build linux

package executor

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"local/panel/internal/core"
	"local/panel/internal/runtimecatalog"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

var mariadbBackupsRoot = "/var/backups/panel/mariadb"

func mariaDBBackupDir(instanceID string) string { return filepath.Join(mariadbBackupsRoot, instanceID) }

func validMariaDBBackup(backup core.MariaDBBackup) bool {
	return core.ValidID(backup.ID) && core.ValidID(backup.DatabaseID) && core.ValidID(backup.InstanceID) && core.ValidDatabaseName(backup.DatabaseName) && backup.Bytes >= 0 && backup.Bytes <= 4*1024*1024*1024 && len(backup.SHA256) == 64 && backup.Version != "" && backup.CreatedAt != ""
}

func readMariaDBBackupMetadataAt(dir *os.File, instanceID, id string) (core.MariaDBBackup, error) {
	file, backup, err := openMariaDBBackupMetadataAt(dir, instanceID, id)
	if file != nil {
		file.Close()
	}
	return backup, err
}

func openMariaDBBackupMetadataAt(dir *os.File, instanceID, id string) (*os.File, core.MariaDBBackup, error) {
	var backup core.MariaDBBackup
	file, err := openPrivateBackupFile(dir, id+".json")
	if err != nil {
		return nil, backup, err
	}
	ok := false
	defer func() {
		if !ok {
			file.Close()
		}
	}()
	raw, err := io.ReadAll(io.LimitReader(file, 16385))
	if err != nil {
		return nil, backup, err
	}
	if len(raw) > 16384 || json.Unmarshal(raw, &backup) != nil || !validMariaDBBackup(backup) || backup.ID != id || backup.InstanceID != instanceID {
		return nil, backup, errors.New("MariaDB 备份清单不匹配或过大")
	}
	ok = true
	return file, backup, nil
}

func readMariaDBBackup(instanceID, id string) (core.MariaDBBackup, error) {
	var empty core.MariaDBBackup
	if !core.ValidID(instanceID) || !core.ValidID(id) {
		return empty, errors.New("MariaDB 备份标识无效")
	}
	dir, err := openPrivateBackupDirectory(mariadbBackupsRoot, instanceID)
	if err != nil {
		return empty, err
	}
	defer dir.Close()
	return readMariaDBBackupMetadataAt(dir, instanceID, id)
}

func openVerifiedMariaDBBackup(ctx context.Context, expected core.MariaDBBackup) (*os.File, core.MariaDBBackup, error) {
	var empty core.MariaDBBackup
	if !core.ValidID(expected.InstanceID) || !core.ValidID(expected.ID) || !core.ValidID(expected.DatabaseID) || !core.ValidDatabaseName(expected.DatabaseName) || expected.Bytes < 0 || expected.Bytes > 4*1024*1024*1024 || len(expected.SHA256) != 64 || expected.Version == "" {
		return nil, empty, errors.New("MariaDB 备份标识、大小或摘要无效")
	}
	dir, err := openPrivateBackupDirectory(mariadbBackupsRoot, expected.InstanceID)
	if err != nil {
		return nil, empty, err
	}
	defer dir.Close()
	actual, err := readMariaDBBackupMetadataAt(dir, expected.InstanceID, expected.ID)
	if err != nil {
		return nil, empty, err
	}
	if actual.DatabaseID != expected.DatabaseID || actual.DatabaseName != expected.DatabaseName || actual.Version != expected.Version || actual.Bytes != expected.Bytes || actual.SHA256 != expected.SHA256 || (expected.CreatedAt != "" && actual != expected) {
		return nil, empty, errors.New("MariaDB 备份清单与请求不匹配")
	}
	file, err := openVerifiedBackupContentAt(ctx, dir, actual.ID+".sql", actual.Bytes, actual.SHA256)
	if err != nil {
		return nil, empty, err
	}
	return file, actual, nil
}

func findMariaDBBackup(id string) (core.MariaDBBackup, error) {
	var empty core.MariaDBBackup
	entries, e := os.ReadDir(mariadbBackupsRoot)
	if errors.Is(e, os.ErrNotExist) {
		return empty, os.ErrNotExist
	}
	if e != nil {
		return empty, e
	}
	for _, entry := range entries {
		if !entry.IsDir() || !core.ValidID(entry.Name()) {
			continue
		}
		backup, er := readMariaDBBackup(entry.Name(), id)
		if er == nil {
			return backup, nil
		}
		if !errors.Is(er, os.ErrNotExist) {
			return empty, er
		}
	}
	return empty, os.ErrNotExist
}

func listMariaDBBackups() ([]core.MariaDBBackup, error) {
	instances, e := os.ReadDir(mariadbBackupsRoot)
	if errors.Is(e, os.ErrNotExist) {
		return []core.MariaDBBackup{}, nil
	}
	if e != nil {
		return nil, e
	}
	out := []core.MariaDBBackup{}
	for _, instance := range instances {
		if !instance.IsDir() || !core.ValidID(instance.Name()) {
			continue
		}
		entries, er := os.ReadDir(mariaDBBackupDir(instance.Name()))
		if er != nil {
			return nil, er
		}
		for _, entry := range entries {
			if entry.IsDir() || filepath.Ext(entry.Name()) != ".json" {
				continue
			}
			id := strings.TrimSuffix(entry.Name(), ".json")
			// Durable deletion receipts are internal operation records, not
			// backup manifests. Keep rejecting all other malformed manifests.
			if strings.HasPrefix(id, ".deleted-") && core.ValidID(strings.TrimPrefix(id, ".deleted-")) {
				continue
			}
			backup, er := readMariaDBBackup(instance.Name(), id)
			if er != nil {
				return nil, er
			}
			out = append(out, backup)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt > out[j].CreatedAt })
	return out, nil
}

func dumpMariaDBInto(ctx context.Context, instance core.MariaDBInstance, database string, f *os.File) (int64, string, error) {
	release, ok := runtimecatalog.Find(instance.ReleaseID)
	if !ok || release.Family != "mariadb" {
		return 0, "", errors.New("MariaDB 运行环境不存在")
	}
	h := sha256.New()
	writer := &limitBackupWriter{w: io.MultiWriter(f, h), remaining: 4 * 1024 * 1024 * 1024}
	cmd := exec.CommandContext(ctx, release.Prefix()+"/bin/mariadb-dump", "--no-defaults", "--socket=/run/panel-mariadb-"+instance.ID+"/mariadb.sock", "--user=root", "--single-transaction", "--routines", "--triggers", "--events", "--hex-blob", database)
	cmd.Env = mariadbEnv(release)
	cmd.Stdout = writer
	stderr := &boundedBuffer{max: 4096}
	cmd.Stderr = stderr
	cmd.WaitDelay = 2 * time.Second
	if e := cmd.Run(); e != nil {
		return 0, "", fmt.Errorf("MariaDB 备份失败: %w: %v", e, mariaDBManagementError(stderr.String()))
	}
	if e := f.Sync(); e != nil {
		return 0, "", e
	}
	if e := ctx.Err(); e != nil {
		return 0, "", e
	}
	return 4*1024*1024*1024 - writer.remaining, hex.EncodeToString(h.Sum(nil)), nil
}

func createMariaDBBackupFor(ctx context.Context, manifest mariaDBDatabaseManifest, instance core.MariaDBInstance, requestedID string) (core.MariaDBBackup, error) {
	dir, unlock, e := lockMariaDBBackupOperations(ctx, instance.ID)
	if e != nil {
		return core.MariaDBBackup{}, e
	}
	defer unlock()
	if e = requireMariaDBOverwriteClearAt(dir, manifest.Database.ID); e != nil {
		return core.MariaDBBackup{}, e
	}
	return createMariaDBBackupForAt(ctx, manifest, instance, requestedID, dir)
}

func createMariaDBBackupForAt(ctx context.Context, manifest mariaDBDatabaseManifest, instance core.MariaDBInstance, requestedID string, dir *os.File) (core.MariaDBBackup, error) {
	id := requestedID
	if id == "" {
		id = core.ID()
	}
	backup := core.MariaDBBackup{ID: id, DatabaseID: manifest.Database.ID, InstanceID: instance.ID, DatabaseName: manifest.Database.Name, Version: strings.TrimPrefix(instance.ReleaseID, "mariadb-"), CreatedAt: core.Now()}
	if !core.ValidID(id) || core.ValidateMariaDBInstance(instance) != nil || core.ValidateMariaDBDatabase(manifest.Database) != nil || manifest.Database.InstanceID != instance.ID {
		return backup, errors.New("MariaDB 备份归属或实例无效")
	}
	// The held instance lock serializes creation and deletion. A receipt of any
	// type reserves this identifier permanently: even a malformed/dangling
	// receipt is not proof that the former archive belongs to a new attempt.
	var receiptStat unix.Stat_t
	if err := unix.Fstatat(int(dir.Fd()), ".deleted-"+id+".json", &receiptStat, unix.AT_SYMLINK_NOFOLLOW); err == nil {
		return backup, errors.New("MariaDB 备份标识已有清理回执，不能重新使用，请创建新的备份任务")
	} else if !errors.Is(err, unix.ENOENT) {
		return backup, fmt.Errorf("MariaDB 备份清理回执不可核对，保留原产物: %w", err)
	}
	if result, found, err := resumeMariaDBCreationAt(ctx, dir, backup); found || err != nil {
		return result, err
	}
	existing, e := readMariaDBBackupMetadataAt(dir, instance.ID, id)
	if e == nil {
		if existing.DatabaseID != backup.DatabaseID || existing.DatabaseName != backup.DatabaseName || existing.Version != backup.Version {
			return backup, errors.New("MariaDB 预留备份身份已被不同产物使用")
		}
		file, err := openVerifiedBackupContentAt(ctx, dir, id+".sql", existing.Bytes, existing.SHA256)
		if file != nil {
			file.Close()
		}
		if err != nil {
			return backup, err
		}
		return existing, nil
	}
	if !errors.Is(e, os.ErrNotExist) {
		return backup, fmt.Errorf("MariaDB 已有备份清单不可验证，保留原产物: %w", e)
	}
	// Absence of metadata is never proof that an existing SQL/partial file belongs
	// to this attempt. Retain it for explicit recovery instead of silently erasing.
	for _, name := range []string{id + ".sql", id + ".sql.part"} {
		var st unix.Stat_t
		err := unix.Fstatat(int(dir.Fd()), name, &st, unix.AT_SYMLINK_NOFOLLOW)
		if err == nil {
			return backup, errors.New("MariaDB 备份标识已有未完成或未登记文件，请核对后恢复")
		}
		if !errors.Is(err, unix.ENOENT) {
			return backup, err
		}
	}
	if e = scanMariaDBCreationsAt(dir, instance.ID, false, ctx); e != nil {
		return backup, e
	}
	u, e := newMariaDBCreationAt(dir, backup)
	if e != nil {
		return backup, e
	}
	defer u.File.Close()
	defer u.Records.Close()
	defer func() {
		if u.Journal.Phase == "dumping" {
			cleanupCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			_ = reconcileMariaDBCreationAt(cleanupCtx, dir, u.Records, &u.Journal)
		}
	}()
	backup.Bytes, backup.SHA256, e = dumpMariaDBInto(ctx, instance, backup.DatabaseName, u.File)
	if e != nil {
		return backup, e
	}
	if e = u.seal(ctx, dir, backup.Bytes, backup.SHA256); e != nil {
		return backup, e
	}
	if e = reconcileMariaDBCreationAt(ctx, dir, u.Records, &u.Journal); e != nil {
		return backup, e
	}
	return backup, nil
}

func createMariaDBBackup(ctx context.Context, databaseID, requestedID string) (core.MariaDBBackup, error) {
	if requestedID != "" && !core.ValidID(requestedID) {
		return core.MariaDBBackup{}, errors.New("MariaDB 预留备份标识无效")
	}
	manifest, instance, e := findMariaDBDatabase(databaseID)
	if e != nil {
		return core.MariaDBBackup{}, e
	}
	if e = mariadbPing(ctx, instance); e != nil {
		return core.MariaDBBackup{}, e
	}
	return createMariaDBBackupFor(ctx, manifest, instance, requestedID)
}

func verifyMariaDBBackup(backup core.MariaDBBackup) error {
	file, _, err := openVerifiedMariaDBBackup(context.Background(), backup)
	if file != nil {
		file.Close()
	}
	return err
}

func restoreMariaDBBackup(ctx context.Context, databaseID, backupID, confirm string) (core.MariaDBBackup, error) {
	manifest, instance, e := findMariaDBDatabase(databaseID)
	if e != nil {
		return core.MariaDBBackup{}, e
	}
	if confirm != manifest.Database.Name {
		return core.MariaDBBackup{}, errors.New("请输入完整数据库名称确认恢复")
	}
	backup, e := findMariaDBBackup(backupID)
	if e != nil || backup.DatabaseID != databaseID || backup.InstanceID != instance.ID || backup.DatabaseName != manifest.Database.Name || backup.Version != strings.TrimPrefix(instance.ReleaseID, "mariadb-") {
		return core.MariaDBBackup{}, errors.New("备份不属于当前数据库和精确版本")
	}
	dir, unlock, e := lockMariaDBBackupOperations(ctx, instance.ID)
	if e != nil {
		return core.MariaDBBackup{}, e
	}
	defer unlock()
	source, _, e := openVerifiedMariaDBBackup(ctx, backup)
	if e != nil {
		return core.MariaDBBackup{}, e
	}
	defer source.Close()
	return replaceMariaDBDurably(ctx, manifest, instance, dir, source, backup)
}

func dumpMariaDB(ctx context.Context, instance core.MariaDBInstance, database, path string) (int64, string, error) {
	release, ok := runtimecatalog.Find(instance.ReleaseID)
	if !ok || release.Family != "mariadb" {
		return 0, "", errors.New("MariaDB 运行环境不存在")
	}
	f, e := os.OpenFile(path+".part", os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if e != nil {
		return 0, "", e
	}
	defer os.Remove(path + ".part")
	h := sha256.New()
	writer := &limitBackupWriter{w: io.MultiWriter(f, h), remaining: 4 * 1024 * 1024 * 1024}
	cmd := exec.CommandContext(ctx, release.Prefix()+"/bin/mariadb-dump", "--no-defaults", "--socket=/run/panel-mariadb-"+instance.ID+"/mariadb.sock", "--user=root", "--single-transaction", "--routines", "--triggers", "--events", "--hex-blob", database)
	cmd.Env = mariadbEnv(release)
	cmd.Stdout = writer
	var stderr strings.Builder
	cmd.Stderr = &stderr
	e = cmd.Run()
	if e == nil {
		e = f.Sync()
	}
	closeErr := f.Close()
	if e != nil {
		return 0, "", fmt.Errorf("MariaDB 备份失败: %w: %s", e, strings.TrimSpace(stderr.String()))
	}
	if closeErr != nil {
		return 0, "", closeErr
	}
	if e = os.Rename(path+".part", path); e != nil {
		return 0, "", e
	}
	return 4*1024*1024*1024 - writer.remaining, hex.EncodeToString(h.Sum(nil)), nil
}
