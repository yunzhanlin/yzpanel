//go:build linux

package executor

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"strings"

	"golang.org/x/sys/unix"
	"local/panel/internal/core"
)

// The caller holds the instance operations lock. This receipt owns a single
// archive inode; reconciliation never connects to MariaDB or runs SQL.
type mariaDBCreationJournal struct {
	Format       int                `json:"format"`
	Backup       core.MariaDBBackup `json:"backup"`
	Nonce        string             `json:"nonce"`
	DirectoryDev uint64             `json:"directory_device"`
	DirectoryIno uint64             `json:"directory_inode"`
	FileDev      uint64             `json:"file_device"`
	FileIno      uint64             `json:"file_inode"`
	Phase        string             `json:"phase"`
}

type mariaDBCreation struct {
	File    *os.File
	Records *os.File
	Journal mariaDBCreationJournal
}

const mariaDBCreationAttribute = "user.panel.backup"

func validMariaDBCreation(j mariaDBCreationJournal) bool {
	b := j.Backup
	if j.Format != 1 || !core.ValidID(b.ID) || !core.ValidID(b.InstanceID) || !core.ValidID(b.DatabaseID) || !core.ValidDatabaseName(b.DatabaseName) || b.Version == "" || b.CreatedAt == "" || !core.ValidID(j.Nonce) || j.DirectoryIno == 0 || j.FileIno == 0 || j.DirectoryDev != j.FileDev {
		return false
	}
	switch j.Phase {
	case "reserved", "dumping", "aborted":
		return b.Bytes == 0 && b.SHA256 == ""
	case "sealed", "completed":
		return validMariaDBBackup(b) && validMariaDBDigest(b.SHA256)
	}
	return false
}

func mariaDBCreationTerminal(j mariaDBCreationJournal) bool {
	return j.Phase == "aborted" || j.Phase == "completed"
}

func mariaDBCreationDirectoryAt(backupDir *os.File, create bool) (*os.File, error) {
	info, e := backupDir.Stat()
	if e == nil {
		e = privateBackupEntry(info, true)
	}
	if e != nil {
		return nil, e
	}
	if create {
		if e = unix.Mkdirat(int(backupDir.Fd()), "creations", 0700); e != nil && !errors.Is(e, unix.EEXIST) {
			return nil, e
		}
		if e = backupDir.Sync(); e != nil {
			return nil, e
		}
	}
	return openMariaDBCredentialChild(backupDir, "creations", true)
}

func readMariaDBCreationAt(records *os.File, id string) (mariaDBCreationJournal, *os.File, error) {
	var j mariaDBCreationJournal
	if !core.ValidID(id) {
		return j, nil, errors.New("MariaDB 备份创建记录编号无效")
	}
	f, e := openPrivateBackupFile(records, id+".json")
	if e != nil {
		return j, nil, e
	}
	info, e := f.Stat()
	if e != nil || info.Mode().Perm() != 0600 || info.Mode()&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky) != 0 {
		f.Close()
		return j, nil, errors.New("MariaDB 备份创建记录私有权限无效")
	}
	raw, e := io.ReadAll(io.LimitReader(f, 8193))
	if e == nil && len(raw) <= 8192 {
		dec := json.NewDecoder(bytes.NewReader(raw))
		dec.DisallowUnknownFields()
		e = dec.Decode(&j)
		var extra any
		if e == nil && dec.Decode(&extra) != io.EOF {
			e = errors.New("extra JSON")
		}
	} else {
		e = errors.New("oversized creation journal")
	}
	if e != nil || !validMariaDBCreation(j) || j.Backup.ID != id {
		f.Close()
		return j, nil, errors.New("MariaDB 备份创建记录格式、归属或阶段无效")
	}
	return j, f, nil
}

func sameMariaDBCreationIdentity(a, b mariaDBCreationJournal) bool {
	a.Phase, b.Phase = "", ""
	a.Backup.Bytes, b.Backup.Bytes = 0, 0
	a.Backup.SHA256, b.Backup.SHA256 = "", ""
	return a == b
}

func saveMariaDBCreationAt(records *os.File, j mariaDBCreationJournal, previous *mariaDBCreationJournal) error {
	if !validMariaDBCreation(j) {
		return errors.New("MariaDB 备份创建记录无效")
	}
	name := j.Backup.ID + ".json"
	old, oldFile, e := readMariaDBCreationAt(records, j.Backup.ID)
	if oldFile != nil {
		defer oldFile.Close()
	}
	if previous == nil {
		if !errors.Is(e, os.ErrNotExist) || j.Phase != "reserved" {
			return errors.New("MariaDB 备份创建编号已存在或初始阶段无效")
		}
	} else {
		transition := old.Phase == "reserved" && j.Phase == "dumping" || old.Phase == "dumping" && j.Phase == "sealed" || old.Phase == "sealed" && j.Phase == "completed" || (old.Phase == "reserved" || old.Phase == "dumping") && j.Phase == "aborted"
		if e != nil || old != *previous || !sameMariaDBCreationIdentity(old, j) || !transition || old.Phase == "sealed" && old.Backup != j.Backup {
			return errors.New("MariaDB 备份创建记录身份或阶段已改变")
		}
	}
	f, e := newMariaDBAnonymousAt(records)
	if e != nil {
		return e
	}
	defer f.Close()
	raw, e := json.Marshal(j)
	if e == nil {
		_, e = f.Write(raw)
	}
	if e == nil {
		e = f.Sync()
	}
	if e != nil {
		return e
	}
	if previous == nil {
		e = unix.Linkat(int(f.Fd()), "", int(records.Fd()), name, unix.AT_EMPTY_PATH)
	} else {
		part := ".journal-" + core.ID() + ".part"
		if e = unix.Linkat(int(f.Fd()), "", int(records.Fd()), part, unix.AT_EMPTY_PATH); e != nil {
			return e
		}
		defer func() { _ = removeOwnMariaDBBackupFileAt(records, part, f) }()
		if e = sameBackupMemberAt(records, name, oldFile); e == nil {
			e = unix.Renameat(int(records.Fd()), part, int(records.Fd()), name)
		}
	}
	if e != nil {
		return e
	}
	return records.Sync()
}

func reserveMariaDBCreationAt(backupDir *os.File, backup core.MariaDBBackup) (*mariaDBCreation, error) {
	records, e := mariaDBCreationDirectoryAt(backupDir, true)
	if e != nil {
		return nil, e
	}
	f, e := newMariaDBAnonymousAt(backupDir)
	if e != nil {
		records.Close()
		return nil, e
	}
	j := mariaDBCreationJournal{Format: 1, Backup: backup, Nonce: core.ID(), Phase: "reserved"}
	var ds, fs unix.Stat_t
	if e = unix.Fstat(int(backupDir.Fd()), &ds); e == nil {
		e = unix.Fstat(int(f.Fd()), &fs)
	}
	j.DirectoryDev, j.DirectoryIno, j.FileDev, j.FileIno = uint64(ds.Dev), ds.Ino, uint64(fs.Dev), fs.Ino
	if e == nil {
		e = unix.Fsetxattr(int(f.Fd()), mariaDBCreationAttribute, []byte(j.Nonce), unix.XATTR_CREATE)
	}
	if e == nil {
		e = f.Sync()
	}
	// This is durable before the SQL inode acquires a filesystem name.
	if e == nil {
		e = saveMariaDBCreationAt(records, j, nil)
	}
	if e != nil {
		f.Close()
		records.Close()
		return nil, e
	}
	return &mariaDBCreation{File: f, Records: records, Journal: j}, nil
}

func newMariaDBCreationAt(backupDir *os.File, backup core.MariaDBBackup) (*mariaDBCreation, error) {
	u, e := reserveMariaDBCreationAt(backupDir, backup)
	if e != nil {
		return nil, e
	}
	if e = unix.Linkat(int(u.File.Fd()), "", int(backupDir.Fd()), backup.ID+".sql.part", unix.AT_EMPTY_PATH); e == nil {
		e = backupDir.Sync()
	}
	if e == nil {
		next := u.Journal
		next.Phase = "dumping"
		e = saveMariaDBCreationAt(u.Records, next, &u.Journal)
		if e == nil {
			u.Journal = next
		}
	}
	if e != nil {
		// A failed durable write may already have published its next phase. The
		// original recovery service will re-read it before deciding what to do.
		u.File.Close()
		u.Records.Close()
		return nil, e
	}
	return u, nil
}

func verifyMariaDBCreationFile(ctx context.Context, backupDir *os.File, name string, j mariaDBCreationJournal, f *os.File) error {
	if e := ctx.Err(); e != nil {
		return e
	}
	info, e := backupDir.Stat()
	if e == nil {
		e = privateBackupEntry(info, true)
	}
	if e != nil {
		return e
	}
	var ds, fs unix.Stat_t
	if e = unix.Fstat(int(backupDir.Fd()), &ds); e != nil {
		return e
	}
	if e = unix.Fstat(int(f.Fd()), &fs); e != nil {
		return e
	}
	if uint64(ds.Dev) != j.DirectoryDev || ds.Ino != j.DirectoryIno || uint64(fs.Dev) != j.FileDev || fs.Ino != j.FileIno || fs.Uid != 0 || fs.Mode&unix.S_IFMT != unix.S_IFREG || fs.Mode&07777 != 0600 || fs.Nlink != 1 || fs.Size < 0 || fs.Size > 4*1024*1024*1024 {
		return errors.New("MariaDB 备份文件身份、权限或大小已改变，保留文件")
	}
	marker := make([]byte, 33)
	n, e := unix.Fgetxattr(int(f.Fd()), mariaDBCreationAttribute, marker)
	if e != nil || string(marker[:n]) != j.Nonce {
		return errors.New("MariaDB 备份文件归属标记已改变，保留文件")
	}
	if j.Phase == "sealed" || j.Phase == "completed" {
		if fs.Size != j.Backup.Bytes {
			return errors.New("MariaDB 已完成备份大小已改变，保留文件")
		}
		if _, e = f.Seek(0, io.SeekStart); e != nil {
			return e
		}
		h := sha256.New()
		if _, e = io.Copy(h, &contextReader{ctx: ctx, r: io.LimitReader(f, j.Backup.Bytes+1)}); e != nil {
			return e
		}
		if hex.EncodeToString(h.Sum(nil)) != j.Backup.SHA256 {
			return errors.New("MariaDB 已完成备份摘要已改变，保留文件")
		}
	}
	return sameBackupMemberAt(backupDir, name, f)
}

func (u *mariaDBCreation) seal(ctx context.Context, backupDir *os.File, size int64, digest string) error {
	next := u.Journal
	next.Phase, next.Backup.Bytes, next.Backup.SHA256 = "sealed", size, digest
	if !validMariaDBCreation(next) {
		return errors.New("MariaDB 备份长度或摘要无效")
	}
	if e := u.File.Sync(); e != nil {
		return e
	}
	if e := verifyMariaDBCreationFile(ctx, backupDir, next.Backup.ID+".sql.part", next, u.File); e != nil {
		return e
	}
	if e := saveMariaDBCreationAt(u.Records, next, &u.Journal); e != nil {
		return e
	}
	u.Journal = next
	return nil
}

func reconcileMariaDBCreationAt(ctx context.Context, backupDir, records *os.File, expected *mariaDBCreationJournal) error {
	j, recordFile, e := readMariaDBCreationAt(records, expected.Backup.ID)
	if recordFile != nil {
		defer recordFile.Close()
	}
	if e != nil || j != *expected {
		return errors.New("MariaDB 备份创建恢复记录已改变，保留文件")
	}
	if mariaDBCreationTerminal(j) {
		return nil // Never examine or touch later artifacts reusing an old name.
	}
	if e = ctx.Err(); e != nil {
		return e
	}
	var ds unix.Stat_t
	info, e := backupDir.Stat()
	if e == nil {
		e = privateBackupEntry(info, true)
	}
	if e != nil {
		return e
	}
	if e = unix.Fstat(int(backupDir.Fd()), &ds); e != nil || uint64(ds.Dev) != j.DirectoryDev || ds.Ino != j.DirectoryIno {
		return errors.New("MariaDB 备份创建目录身份已改变，保留文件")
	}
	id := j.Backup.ID
	part, final := id+".sql.part", id+".sql"
	if j.Phase != "sealed" {
		// An unsealed file cannot authorize publication, even if it looks like SQL.
		for _, name := range []string{final, id + ".json", ".deleted-" + id + ".json"} {
			if e = sameBackupMemberAt(backupDir, name, nil); e != nil {
				return e
			}
		}
		f, e := openPrivateBackupFile(backupDir, part)
		if e == nil {
			defer f.Close()
			if e = verifyMariaDBCreationFile(ctx, backupDir, part, j, f); e == nil {
				e = sameBackupMemberAt(records, id+".json", recordFile)
			}
			if e == nil {
				e = ctx.Err()
			}
			if e == nil {
				e = removeOwnMariaDBBackupFileAt(backupDir, part, f)
			}
		} else if errors.Is(e, os.ErrNotExist) {
			e = sameBackupMemberAt(backupDir, part, nil)
		}
		if e != nil {
			return e
		}
		if e = backupDir.Sync(); e != nil {
			return e
		}
		if e = ctx.Err(); e != nil {
			return e
		}
		next := j
		next.Phase = "aborted"
		if e = saveMariaDBCreationAt(records, next, &j); e == nil {
			*expected = next
		}
		return e
	}
	// Deletion can finish between metadata publication and this completion
	// receipt. Its exact durable identity always takes precedence: no resurrection.
	receiptFile, receipt, e := openMariaDBDeletionReceiptAt(backupDir, j.Backup.InstanceID, id)
	if e != nil {
		return e
	}
	if receiptFile != nil {
		defer receiptFile.Close()
		if receipt.Backup != j.Backup {
			return errors.New("MariaDB 备份清理回执与创建记录不匹配，保留文件")
		}
		if e = sameBackupMemberAt(backupDir, ".deleted-"+id+".json", receiptFile); e != nil {
			return e
		}
	} else {
		name := part
		f, e := openPrivateBackupFile(backupDir, part)
		if errors.Is(e, os.ErrNotExist) {
			name = final
			f, e = openPrivateBackupFile(backupDir, final)
		}
		if e != nil {
			return e
		}
		defer f.Close()
		other := final
		if name == final {
			other = part
		}
		if e = sameBackupMemberAt(backupDir, other, nil); e != nil {
			return e
		}
		if e = verifyMariaDBCreationFile(ctx, backupDir, name, j, f); e != nil {
			return e
		}
		if e = sameBackupMemberAt(records, id+".json", recordFile); e != nil {
			return e
		}
		if e = ctx.Err(); e != nil {
			return e
		}
		if name == part {
			if e = unix.Renameat2(int(backupDir.Fd()), part, int(backupDir.Fd()), final, unix.RENAME_NOREPLACE); e != nil {
				return e
			}
		}
		if e = backupDir.Sync(); e != nil {
			return e
		}
		meta, actual, e := openMariaDBBackupMetadataAt(backupDir, j.Backup.InstanceID, id)
		if meta != nil {
			defer meta.Close()
			if e == nil && actual != j.Backup {
				e = errors.New("MariaDB 备份清单与创建记录不匹配，保留文件")
			}
			if e == nil {
				e = sameBackupMemberAt(backupDir, id+".json", meta)
			}
		} else if errors.Is(e, os.ErrNotExist) {
			if e = ctx.Err(); e == nil {
				e = publishMariaDBBackupMetadataAt(backupDir, j.Backup)
			}
		}
		if e != nil {
			return e
		}
		if e = backupDir.Sync(); e != nil {
			return e
		}
	}
	if e = ctx.Err(); e != nil {
		return e
	}
	next := j
	next.Phase = "completed"
	if e = saveMariaDBCreationAt(records, next, &j); e == nil {
		*expected = next
	}
	return e
}

func scanMariaDBCreationsAt(backupDir *os.File, instanceID string, recover bool, ctx context.Context) error {
	records, e := mariaDBCreationDirectoryAt(backupDir, false)
	if errors.Is(e, os.ErrNotExist) {
		return nil
	}
	if e != nil {
		return e
	}
	defer records.Close()
	entries, e := records.ReadDir(-1)
	if e != nil {
		return e
	}
	var failures []error
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), ".journal-") && strings.HasSuffix(entry.Name(), ".part") {
			continue // An unpublished record never owns SQL bytes.
		}
		id := strings.TrimSuffix(entry.Name(), ".json")
		j, f, e := readMariaDBCreationAt(records, id)
		if f != nil {
			f.Close()
		}
		if !strings.HasSuffix(entry.Name(), ".json") || e != nil || j.Backup.InstanceID != instanceID {
			failures = append(failures, errors.New("MariaDB 备份创建目录存在无法确认的记录，保留文件"))
			continue
		}
		if mariaDBCreationTerminal(j) {
			continue
		}
		if !recover {
			failures = append(failures, errors.New("MariaDB 备份创建恢复未完成，请由原恢复服务处理"))
			continue
		}
		if e = reconcileMariaDBCreationAt(ctx, backupDir, records, &j); e != nil {
			failures = append(failures, e)
		}
	}
	return errors.Join(failures...)
}

func resumeMariaDBCreationAt(ctx context.Context, backupDir *os.File, requested core.MariaDBBackup) (core.MariaDBBackup, bool, error) {
	records, e := mariaDBCreationDirectoryAt(backupDir, false)
	if errors.Is(e, os.ErrNotExist) {
		return requested, false, nil
	}
	if e != nil {
		return requested, false, e
	}
	defer records.Close()
	j, f, e := readMariaDBCreationAt(records, requested.ID)
	if f != nil {
		f.Close()
	}
	if errors.Is(e, os.ErrNotExist) {
		return requested, false, nil
	}
	if e != nil {
		return requested, true, e
	}
	b := j.Backup
	if b.DatabaseID != requested.DatabaseID || b.InstanceID != requested.InstanceID || b.DatabaseName != requested.DatabaseName || b.Version != requested.Version {
		return requested, true, errors.New("MariaDB 备份创建记录与请求归属不匹配")
	}
	switch j.Phase {
	case "reserved", "dumping":
		return b, true, errors.New("MariaDB 备份创建曾被中断，请等待原恢复服务清理后创建新的备份任务")
	case "aborted":
		return b, true, errors.New("MariaDB 备份创建已中止，标识不能重复使用，请创建新的备份任务")
	case "sealed":
		if e = reconcileMariaDBCreationAt(ctx, backupDir, records, &j); e != nil {
			return b, true, e
		}
	}
	actual, e := readMariaDBBackupMetadataAt(backupDir, b.InstanceID, b.ID)
	if e != nil || actual != b {
		return b, true, errors.New("MariaDB 已完成创建清单已变化或缺失，保留原产物")
	}
	sql, e := openVerifiedBackupContentAt(ctx, backupDir, b.ID+".sql", b.Bytes, b.SHA256)
	if sql != nil {
		sql.Close()
	}
	return b, true, e
}
