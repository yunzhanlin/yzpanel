//go:build linux

package executor

import (
	"context"
	"errors"
	"os"
	"strings"
	"time"

	"golang.org/x/sys/unix"
	"local/panel/internal/core"
)

func RecoverMariaDBOverwrites() error {
	root, e := openPrivateBackupRoot(mariadbBackupsRoot)
	if errors.Is(e, os.ErrNotExist) {
		return nil
	}
	if e != nil {
		return e
	}
	defer root.Close()
	instances, e := root.ReadDir(-1)
	if e != nil {
		return e
	}
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Minute)
	defer cancel()
	var failures []error
	for _, entry := range instances {
		if !entry.IsDir() || !core.ValidID(entry.Name()) {
			continue
		}
		backupDir, unlock, e := lockExistingMariaDBBackupOperations(ctx, entry.Name())
		if e != nil {
			if !errors.Is(e, unix.EWOULDBLOCK) {
				failures = append(failures, e)
			}
			continue
		}
		e = scanMariaDBCreationsAt(backupDir, entry.Name(), true, ctx)
		if e == nil {
			e = recoverMariaDBOverwriteDirectory(ctx, backupDir, entry.Name())
		}
		if e == nil {
			e = scanMariaDBUploadsAt(backupDir, entry.Name(), true, ctx)
		}
		unlock()
		if e != nil {
			failures = append(failures, e)
		}
		if ctx.Err() != nil {
			failures = append(failures, ctx.Err())
			break
		}
	}
	return errors.Join(failures...)
}

func recoverMariaDBOverwriteDirectory(ctx context.Context, backupDir *os.File, instanceID string) error {
	dir, e := mariaDBOverwriteDirectoryAt(backupDir, false)
	if errors.Is(e, os.ErrNotExist) {
		return nil
	}
	if e != nil {
		return e
	}
	defer dir.Close()
	entries, e := dir.ReadDir(-1)
	if e != nil {
		return e
	}
	var failures []error
	for _, entry := range entries {
		// A pre-publication part can never authorize SQL. Leave it for inspection.
		if strings.HasPrefix(entry.Name(), ".journal-") && strings.HasSuffix(entry.Name(), ".part") {
			continue
		}
		id := strings.TrimSuffix(entry.Name(), ".json")
		if !strings.HasSuffix(entry.Name(), ".json") || !core.ValidID(id) {
			failures = append(failures, errors.New("MariaDB 恢复目录存在未知记录"))
			continue
		}
		j, f, e := readMariaDBOverwriteAt(dir, id)
		if f != nil {
			f.Close()
		}
		if e != nil {
			failures = append(failures, e)
			continue
		}
		if j.Instance.ID != instanceID {
			failures = append(failures, errors.New("MariaDB 恢复记录实例归属不符"))
			continue
		}
		// Terminal records survive database deletion. They must never execute SQL,
		// require old credentials, or restore over later application writes.
		if mariaDBOverwriteAction(j.Phase) == "none" {
			continue
		}
		i, e := readMariaDB(instanceID)
		if e != nil || i.ReleaseID != j.Instance.ReleaseID || i.Port != j.Instance.Port {
			failures = append(failures, errors.New("MariaDB 原恢复实例或精确版本已变化"))
			continue
		}
		m, e := readMariaDBDatabase(instanceID, id)
		if e != nil || mariaDBManifestDigest(m) != j.ManifestSHA256 {
			failures = append(failures, errors.New("MariaDB 原数据库身份或凭据已变化"))
			continue
		}
		// A stopped instance remains stopped. No implicit service start/reinstall.
		if _, e = mariaDBSQL(ctx, i, "SELECT 1;"); e == nil {
			e = recoverMariaDBOverwriteAt(ctx, dir, &j, m)
		}
		if e != nil {
			failures = append(failures, errors.New("MariaDB 覆盖恢复记录 "+j.ID+" 保留："+e.Error()))
		}
	}
	return errors.Join(failures...)
}

// The installer runs this again after closing Core admission and stopping its
// writers. It must retain the installed release when any recovery is pending.
func CheckMariaDBOverwrites() error {
	root, e := openPrivateBackupRoot(mariadbBackupsRoot)
	if errors.Is(e, os.ErrNotExist) {
		return nil
	}
	if e != nil {
		return e
	}
	defer root.Close()
	entries, e := root.ReadDir(-1)
	if e != nil {
		return e
	}
	for _, entry := range entries {
		if !entry.IsDir() || !core.ValidID(entry.Name()) {
			continue
		}
		backupDir, e := openPrivateBackupChild(root, entry.Name())
		if e != nil {
			return e
		}
		backupDir.Close()
		locked, unlock, e := lockExistingMariaDBBackupOperations(context.Background(), entry.Name())
		if e != nil {
			return e
		}
		e = checkMariaDBOverwriteDirectory(locked, entry.Name())
		if e == nil {
			e = checkMariaDBUploadsAt(locked, entry.Name())
		}
		if e == nil {
			e = scanMariaDBCreationsAt(locked, entry.Name(), false, context.Background())
		}
		unlock()
		if e != nil {
			return e
		}
	}
	return nil
}

func checkMariaDBOverwriteDirectory(backupDir *os.File, instanceID string) error {
	dir, e := mariaDBOverwriteDirectoryAt(backupDir, false)
	if errors.Is(e, os.ErrNotExist) {
		return nil
	}
	if e != nil {
		return e
	}
	defer dir.Close()
	entries, e := dir.ReadDir(-1)
	if e != nil {
		return e
	}
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), ".journal-") && strings.HasSuffix(entry.Name(), ".part") {
			continue
		}
		id := strings.TrimSuffix(entry.Name(), ".json")
		if !strings.HasSuffix(entry.Name(), ".json") || !core.ValidID(id) {
			return errors.New("MariaDB 恢复目录存在未知记录，保留当前版本")
		}
		j, f, e := readMariaDBOverwriteAt(dir, id)
		if f != nil {
			f.Close()
		}
		if e != nil {
			return e
		}
		if j.Instance.ID != instanceID || mariaDBOverwriteAction(j.Phase) != "none" {
			return errors.New("MariaDB 覆盖恢复尚未完成，保留当前版本并由原恢复服务处理")
		}
	}
	return nil
}
