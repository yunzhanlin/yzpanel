//go:build linux

package executor

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"sort"

	"golang.org/x/sys/unix"
	"local/panel/internal/core"
)

type mariaDBDeletionReceipt struct {
	Backup core.MariaDBBackup `json:"backup"`
	State  string             `json:"state"`
}

// Scheduled cleanup carries the durable Core identity, not optional metadata.
// Receipts always retain the full validated backup, including its original time.
func validMariaDBDeletionExpected(v core.MariaDBBackup) bool {
	return core.ValidID(v.ID) && core.ValidID(v.InstanceID) && core.ValidID(v.DatabaseID) && v.Bytes >= 0 && v.Bytes <= 4*1024*1024*1024 && len(v.SHA256) == 64 && (v.DatabaseName == "" || core.ValidDatabaseName(v.DatabaseName))
}

func matchesMariaDBDeletionBackup(actual, expected core.MariaDBBackup) bool {
	return validMariaDBBackup(actual) && validMariaDBDeletionExpected(expected) && actual.ID == expected.ID && actual.InstanceID == expected.InstanceID && actual.DatabaseID == expected.DatabaseID && actual.Bytes == expected.Bytes && actual.SHA256 == expected.SHA256 && (expected.DatabaseName == "" || actual.DatabaseName == expected.DatabaseName) && (expected.Version == "" || actual.Version == expected.Version) && (expected.CreatedAt == "" || actual.CreatedAt == expected.CreatedAt)
}

func openMariaDBDeletionReceiptAt(dir *os.File, instanceID, id string) (*os.File, mariaDBDeletionReceipt, error) {
	var receipt mariaDBDeletionReceipt
	file, err := openPrivateBackupFile(dir, ".deleted-"+id+".json")
	if errors.Is(err, os.ErrNotExist) {
		return nil, receipt, nil
	}
	if err != nil {
		return nil, receipt, err
	}
	ok := false
	defer func() {
		if !ok {
			file.Close()
		}
	}()
	raw, err := io.ReadAll(io.LimitReader(file, 16385))
	if err != nil {
		return nil, receipt, err
	}
	if len(raw) > 16384 || json.Unmarshal(raw, &receipt) != nil || !validMariaDBBackup(receipt.Backup) || receipt.Backup.ID != id || receipt.Backup.InstanceID != instanceID || (receipt.State != "pending" && receipt.State != "deleted") {
		return nil, receipt, errors.New("MariaDB 备份清理回执身份、状态或大小无效")
	}
	ok = true
	return file, receipt, nil
}

// The new receipt remains open after publication. A new name is exclusive;
// an update checks the held previous member before replacement in the same dir.
func publishMariaDBDeletionReceiptAt(dir *os.File, previous *os.File, receipt mariaDBDeletionReceipt) (*os.File, error) {
	if !validMariaDBBackup(receipt.Backup) || (receipt.State != "pending" && receipt.State != "deleted") {
		return nil, errors.New("MariaDB 备份清理回执无效")
	}
	raw, err := json.Marshal(receipt)
	if err != nil || len(raw) > 16384 {
		return nil, errors.New("MariaDB 备份清理回执编码或大小无效")
	}
	name := ".mariadb-retention-" + core.ID() + ".part"
	file, err := newMariaDBBackupFileAt(dir, name)
	if err != nil {
		return nil, err
	}
	ok := false
	defer func() {
		_ = removeOwnMariaDBBackupFileAt(dir, name, file)
		if !ok {
			file.Close()
		}
	}()
	if _, err = file.Write(raw); err == nil {
		err = file.Sync()
	}
	if err != nil {
		return nil, err
	}
	if err = sameBackupMemberAt(dir, name, file); err != nil {
		return nil, err
	}
	target := ".deleted-" + receipt.Backup.ID + ".json"
	if err = sameBackupMemberAt(dir, target, previous); err != nil {
		return nil, err
	}
	if previous == nil {
		err = unix.Renameat2(int(dir.Fd()), name, int(dir.Fd()), target, unix.RENAME_NOREPLACE)
	} else {
		err = unix.Renameat(int(dir.Fd()), name, int(dir.Fd()), target)
	}
	if err != nil {
		return nil, err
	}
	if err = dir.Sync(); err != nil {
		return nil, err
	}
	ok = true
	return file, nil
}

func findMariaDBBackupForDeletion(id string) (core.MariaDBBackup, error) {
	var empty core.MariaDBBackup
	if !core.ValidID(id) {
		return empty, errors.New("MariaDB 备份标识无效")
	}
	root, err := openPrivateBackupRoot(mariadbBackupsRoot)
	if err != nil {
		return empty, err
	}
	defer root.Close()
	entries, err := root.Readdir(-1)
	if err != nil {
		return empty, err
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].Name() < entries[j].Name() })
	for _, entry := range entries {
		if !entry.IsDir() || !core.ValidID(entry.Name()) {
			continue
		}
		dir, er := openPrivateBackupChild(root, entry.Name())
		if er != nil {
			return empty, er
		}
		backup, er := readMariaDBBackupMetadataAt(dir, entry.Name(), id)
		if er == nil {
			dir.Close()
			return backup, nil
		}
		if !errors.Is(er, os.ErrNotExist) {
			dir.Close()
			return empty, er
		}
		file, receipt, er := openMariaDBDeletionReceiptAt(dir, entry.Name(), id)
		if file != nil {
			file.Close()
		}
		dir.Close()
		if er != nil {
			return empty, er
		}
		if receipt.State != "" {
			return receipt.Backup, nil
		}
	}
	return empty, os.ErrNotExist
}

func deleteMariaDBBackup(ctx context.Context, id, confirm string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	backup, err := findMariaDBBackupForDeletion(id)
	if err != nil {
		return err
	}
	if confirm != backup.DatabaseName {
		return errors.New("请输入完整数据库名称确认删除备份")
	}
	return deleteVerifiedMariaDBBackup(ctx, backup)
}

func deleteVerifiedMariaDBBackup(ctx context.Context, expected core.MariaDBBackup) error {
	if !validMariaDBDeletionExpected(expected) {
		return errors.New("MariaDB 备份清理身份、大小或摘要无效")
	}
	dir, unlock, err := lockExistingMariaDBBackupOperations(ctx, expected.InstanceID)
	if err != nil {
		return err
	}
	defer unlock()
	if err = requireMariaDBOverwriteClearAt(dir, expected.DatabaseID); err != nil {
		return err
	}
	receiptFile, receipt, err := openMariaDBDeletionReceiptAt(dir, expected.InstanceID, expected.ID)
	if err != nil {
		return err
	}
	if receiptFile != nil {
		defer receiptFile.Close()
	}
	if receipt.State != "" && !matchesMariaDBDeletionBackup(receipt.Backup, expected) {
		return errors.New("MariaDB 备份清理回执与请求不匹配")
	}
	if receipt.State == "deleted" {
		// A completed receipt cannot erase or acknowledge a reappeared artifact.
		for _, ext := range []string{".sql", ".json"} {
			if err = sameBackupMemberAt(dir, expected.ID+ext, nil); err != nil {
				return err
			}
		}
		return ctx.Err()
	}
	pending := receipt.State == "pending"
	meta, actual, err := openMariaDBBackupMetadataAt(dir, expected.InstanceID, expected.ID)
	if err != nil && !(pending && errors.Is(err, os.ErrNotExist)) {
		return err
	}
	if meta != nil {
		defer meta.Close()
	}
	if pending {
		if meta != nil && actual != receipt.Backup {
			return errors.New("MariaDB 剩余清单与清理回执不匹配")
		}
		actual = receipt.Backup
	} else if !matchesMariaDBDeletionBackup(actual, expected) {
		return errors.New("MariaDB 备份清单与清理请求不匹配")
	}
	file, err := openVerifiedBackupContentAt(ctx, dir, actual.ID+".sql", actual.Bytes, actual.SHA256)
	if err != nil && !(pending && errors.Is(err, os.ErrNotExist)) {
		return err
	}
	if file != nil {
		defer file.Close()
	}
	members := []struct {
		name string
		file *os.File
	}{{actual.ID + ".sql", file}, {actual.ID + ".json", meta}}
	for _, member := range members {
		if err = sameBackupMemberAt(dir, member.name, member.file); err != nil {
			return err
		}
	}
	if err = ctx.Err(); err != nil {
		return err
	}
	if !pending {
		receipt = mariaDBDeletionReceipt{Backup: actual, State: "pending"}
		receiptFile, err = publishMariaDBDeletionReceiptAt(dir, nil, receipt)
		if err != nil {
			return err
		}
		defer receiptFile.Close()
	}
	for _, member := range members {
		if err = ctx.Err(); err != nil {
			return err
		}
		if err = sameBackupMemberAt(dir, member.name, member.file); err != nil {
			return err
		}
		if member.file != nil {
			if err = unix.Unlinkat(int(dir.Fd()), member.name, 0); err != nil {
				return err
			}
		}
	}
	if err = dir.Sync(); err != nil {
		return err
	}
	receipt.State = "deleted"
	completed, err := publishMariaDBDeletionReceiptAt(dir, receiptFile, receipt)
	if completed != nil {
		completed.Close()
	}
	return err
}
