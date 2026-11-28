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

// Upload ownership is published before the anonymous file gets a name or any
// caller bytes. A crash before publication leaves no named untracked SQL file.
// This journal authorizes file cleanup only, never SQL or account changes.
type mariaDBUploadJournal struct {
	Format        int    `json:"format"`
	ID            string `json:"id"`
	InstanceID    string `json:"instance_id"`
	DatabaseID    string `json:"database_id"`
	Name          string `json:"name"`
	DirectoryDev  uint64 `json:"directory_device"`
	DirectoryIno  uint64 `json:"directory_inode"`
	FileDev       uint64 `json:"file_device"`
	FileIno       uint64 `json:"file_inode"`
	ExpectedBytes int64  `json:"expected_bytes"`
	Bytes         int64  `json:"bytes"`
	SHA256        string `json:"sha256"`
	Phase         string `json:"phase"`
}

type mariaDBUpload struct {
	File    *os.File
	Records *os.File
	Journal mariaDBUploadJournal
}

const mariaDBUploadAttribute = "user.panel.upload"

func validMariaDBUpload(j mariaDBUploadJournal) bool {
	if j.Format != 1 || !core.ValidID(j.ID) || !core.ValidID(j.InstanceID) || !core.ValidID(j.DatabaseID) || j.Name != "import-"+j.ID+".sql.part" || j.DirectoryIno == 0 || j.FileIno == 0 || j.DirectoryDev != j.FileDev || j.ExpectedBytes < 1 || j.ExpectedBytes > 4*1024*1024*1024 {
		return false
	}
	known := j.Bytes == j.ExpectedBytes && validMariaDBDigest(j.SHA256)
	unknown := j.Bytes == 0 && j.SHA256 == ""
	switch j.Phase {
	case "reserved", "receiving":
		return unknown
	case "ready":
		return known
	case "cleaned":
		return unknown || known
	}
	return false
}

func mariaDBUploadDirectoryAt(backupDir *os.File, create bool) (*os.File, error) {
	info, e := backupDir.Stat()
	if e == nil {
		e = privateBackupEntry(info, true)
	}
	if e != nil {
		return nil, e
	}
	if create {
		if e = unix.Mkdirat(int(backupDir.Fd()), "uploads", 0700); e != nil && !errors.Is(e, unix.EEXIST) {
			return nil, e
		}
		if e = backupDir.Sync(); e != nil {
			return nil, e
		}
	}
	return openMariaDBCredentialChild(backupDir, "uploads", true)
}

func newMariaDBAnonymousAt(dir *os.File) (*os.File, error) {
	fd, e := unix.Openat(int(dir.Fd()), ".", unix.O_TMPFILE|unix.O_RDWR|unix.O_CLOEXEC, 0600)
	if e != nil {
		return nil, errors.New("当前备份文件系统无法提供安全匿名暂存文件，数据库未改变")
	}
	f := os.NewFile(uintptr(fd), "MariaDB anonymous temporary file")
	var st unix.Stat_t
	if e = unix.Fstat(fd, &st); e != nil || st.Mode&unix.S_IFMT != unix.S_IFREG || st.Mode&0777 != 0600 || st.Uid != 0 || st.Nlink != 0 {
		f.Close()
		return nil, errors.New("MariaDB 匿名暂存文件身份无效")
	}
	return f, nil
}

func readMariaDBUploadAt(records *os.File, id string) (mariaDBUploadJournal, *os.File, error) {
	var j mariaDBUploadJournal
	if !core.ValidID(id) {
		return j, nil, errors.New("MariaDB 上传记录编号无效")
	}
	f, e := openPrivateBackupFile(records, id+".json")
	if e != nil {
		return j, nil, e
	}
	raw, e := io.ReadAll(io.LimitReader(f, 4097))
	if e == nil && len(raw) <= 4096 {
		dec := json.NewDecoder(bytes.NewReader(raw))
		dec.DisallowUnknownFields()
		e = dec.Decode(&j)
		var extra any
		if e == nil && dec.Decode(&extra) != io.EOF {
			e = errors.New("extra JSON")
		}
	} else {
		e = errors.New("oversized upload journal")
	}
	if e != nil || !validMariaDBUpload(j) || j.ID != id {
		f.Close()
		return j, nil, errors.New("MariaDB 上传记录格式、归属或阶段无效")
	}
	return j, f, nil
}

func sameMariaDBUploadIdentity(a, b mariaDBUploadJournal) bool {
	a.Phase, b.Phase = "", ""
	a.Bytes, b.Bytes = 0, 0
	a.SHA256, b.SHA256 = "", ""
	return a == b
}

func saveMariaDBUploadAt(records *os.File, j mariaDBUploadJournal, previous *mariaDBUploadJournal) error {
	if !validMariaDBUpload(j) {
		return errors.New("MariaDB 上传记录无效")
	}
	name := j.ID + ".json"
	old, oldFile, e := readMariaDBUploadAt(records, j.ID)
	if oldFile != nil {
		defer oldFile.Close()
	}
	if previous == nil {
		if !errors.Is(e, os.ErrNotExist) || j.Phase != "reserved" {
			return errors.New("MariaDB 上传编号已存在或初始阶段无效")
		}
	} else {
		transition := old.Phase == "reserved" && j.Phase == "receiving" || old.Phase == "receiving" && j.Phase == "ready" || old.Phase != "cleaned" && j.Phase == "cleaned"
		if e != nil || old != *previous || !sameMariaDBUploadIdentity(old, j) || !transition || j.Phase == "cleaned" && (old.Bytes != j.Bytes || old.SHA256 != j.SHA256) {
			return errors.New("MariaDB 上传记录身份或阶段已改变")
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
		if e = unix.Linkat(int(f.Fd()), "", int(records.Fd()), name, unix.AT_EMPTY_PATH); e != nil {
			return e
		}
	} else {
		part := ".journal-" + core.ID() + ".part"
		if e = unix.Linkat(int(f.Fd()), "", int(records.Fd()), part, unix.AT_EMPTY_PATH); e != nil {
			return e
		}
		defer func() { _ = removeOwnMariaDBBackupFileAt(records, part, f) }()
		if e = sameBackupMemberAt(records, name, oldFile); e != nil {
			return e
		}
		if e = unix.Renameat(int(records.Fd()), part, int(records.Fd()), name); e != nil {
			return e
		}
	}
	return records.Sync()
}

func reserveMariaDBUploadAt(backupDir *os.File, instanceID, databaseID string, size int64) (*mariaDBUpload, error) {
	if e := checkMariaDBUploadsAt(backupDir, instanceID); e != nil {
		return nil, e
	}
	records, e := mariaDBUploadDirectoryAt(backupDir, true)
	if e != nil {
		return nil, e
	}
	f, e := newMariaDBAnonymousAt(backupDir)
	if e != nil {
		records.Close()
		return nil, e
	}
	j := mariaDBUploadJournal{Format: 1, ID: core.ID(), InstanceID: instanceID, DatabaseID: databaseID, ExpectedBytes: size, Phase: "reserved"}
	j.Name = "import-" + j.ID + ".sql.part"
	var ds, fs unix.Stat_t
	if e = unix.Fstat(int(backupDir.Fd()), &ds); e == nil {
		e = unix.Fstat(int(f.Fd()), &fs)
	}
	j.DirectoryDev, j.DirectoryIno, j.FileDev, j.FileIno = uint64(ds.Dev), ds.Ino, uint64(fs.Dev), fs.Ino
	if e == nil {
		e = unix.Fsetxattr(int(f.Fd()), mariaDBUploadAttribute, []byte(j.ID), unix.XATTR_CREATE)
	}
	if e == nil {
		e = f.Sync()
	}
	if e == nil {
		e = saveMariaDBUploadAt(records, j, nil)
	}
	if e != nil {
		f.Close()
		records.Close()
		return nil, e
	}
	return &mariaDBUpload{File: f, Records: records, Journal: j}, nil
}

func newMariaDBUploadAt(backupDir *os.File, instanceID, databaseID string, size int64) (*mariaDBUpload, error) {
	u, e := reserveMariaDBUploadAt(backupDir, instanceID, databaseID, size)
	if e != nil {
		return nil, e
	}
	f, records, j := u.File, u.Records, u.Journal
	if e = unix.Linkat(int(f.Fd()), "", int(backupDir.Fd()), j.Name, unix.AT_EMPTY_PATH); e == nil {
		e = backupDir.Sync()
	}
	if e == nil {
		next := j
		next.Phase = "receiving"
		e = saveMariaDBUploadAt(records, next, &j)
		if e == nil {
			u.Journal = next
		}
	}
	if e != nil {
		_ = cleanupMariaDBUploadAt(context.Background(), backupDir, records, &u.Journal)
		f.Close()
		records.Close()
		return nil, e
	}
	return u, nil
}

func (u *mariaDBUpload) ready(ctx context.Context, backupDir *os.File, bytes int64, digest string) error {
	j := u.Journal
	j.Phase, j.Bytes, j.SHA256 = "ready", bytes, digest
	if !validMariaDBUpload(j) {
		return errors.New("MariaDB 上传长度或摘要无效")
	}
	if e := verifyMariaDBUploadFile(ctx, backupDir, j, u.File); e != nil {
		return e
	}
	if e := saveMariaDBUploadAt(u.Records, j, &u.Journal); e != nil {
		return e
	}
	u.Journal = j
	return nil
}

func verifyMariaDBUploadFile(ctx context.Context, backupDir *os.File, j mariaDBUploadJournal, f *os.File) error {
	var ds, fs unix.Stat_t
	if e := unix.Fstat(int(backupDir.Fd()), &ds); e != nil {
		return e
	}
	if e := unix.Fstat(int(f.Fd()), &fs); e != nil {
		return e
	}
	if uint64(ds.Dev) != j.DirectoryDev || ds.Ino != j.DirectoryIno || uint64(fs.Dev) != j.FileDev || fs.Ino != j.FileIno || fs.Uid != 0 || fs.Mode&unix.S_IFMT != unix.S_IFREG || fs.Mode&0777 != 0600 || fs.Nlink != 1 || fs.Size < 0 || fs.Size > j.ExpectedBytes+1 {
		return errors.New("MariaDB 上传文件身份、权限或大小已改变，保留文件")
	}
	marker := make([]byte, 33)
	n, e := unix.Fgetxattr(int(f.Fd()), mariaDBUploadAttribute, marker)
	if e != nil || string(marker[:n]) != j.ID {
		return errors.New("MariaDB 上传文件归属标记已改变，保留文件")
	}
	if j.Phase == "ready" {
		if fs.Size != j.Bytes {
			return errors.New("MariaDB 已完成上传大小已改变，保留文件")
		}
		if _, e = f.Seek(0, io.SeekStart); e != nil {
			return e
		}
		h := sha256.New()
		if _, e = io.Copy(h, &contextReader{ctx: ctx, r: io.LimitReader(f, j.Bytes+1)}); e != nil {
			return e
		}
		if hex.EncodeToString(h.Sum(nil)) != j.SHA256 {
			return errors.New("MariaDB 已完成上传摘要已改变，保留文件")
		}
	}
	return sameBackupMemberAt(backupDir, j.Name, f)
}

func cleanupMariaDBUploadAt(ctx context.Context, backupDir, records *os.File, expected *mariaDBUploadJournal) error {
	j, recordFile, e := readMariaDBUploadAt(records, expected.ID)
	if recordFile != nil {
		defer recordFile.Close()
	}
	if e != nil || j != *expected {
		return errors.New("MariaDB 上传清理记录已改变，保留文件")
	}
	if j.Phase == "cleaned" {
		return nil // Never inspect/unlink a later file reusing a terminal name.
	}
	var ds unix.Stat_t
	if e = unix.Fstat(int(backupDir.Fd()), &ds); e != nil || uint64(ds.Dev) != j.DirectoryDev || ds.Ino != j.DirectoryIno {
		return errors.New("MariaDB 上传清理目录身份已改变，保留文件")
	}
	f, e := openPrivateBackupFile(backupDir, j.Name)
	if e == nil {
		defer f.Close()
		if e = verifyMariaDBUploadFile(ctx, backupDir, j, f); e != nil {
			return e
		}
		if e = sameBackupMemberAt(records, j.ID+".json", recordFile); e != nil {
			return e
		}
		e = removeOwnMariaDBBackupFileAt(backupDir, j.Name, f)
	} else if errors.Is(e, os.ErrNotExist) {
		// Crash before Linkat, or after durable Unlinkat but before its receipt.
		e = sameBackupMemberAt(backupDir, j.Name, nil)
	}
	if e != nil {
		return e
	}
	if e = backupDir.Sync(); e != nil {
		return e
	}
	next := j
	next.Phase = "cleaned"
	if e = saveMariaDBUploadAt(records, next, &j); e != nil {
		return e
	}
	*expected = next
	return nil
}

func scanMariaDBUploadsAt(backupDir *os.File, instanceID string, recover bool, ctx context.Context) error {
	records, e := mariaDBUploadDirectoryAt(backupDir, false)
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
			continue // Unpublished metadata never authorizes SQL-file deletion.
		}
		id := strings.TrimSuffix(entry.Name(), ".json")
		j, f, e := readMariaDBUploadAt(records, id)
		if f != nil {
			f.Close()
		}
		if !strings.HasSuffix(entry.Name(), ".json") || e != nil || j.InstanceID != instanceID {
			failures = append(failures, errors.New("MariaDB 上传目录存在无法确认的记录，保留文件"))
			continue
		}
		if j.Phase == "cleaned" {
			continue
		}
		if !recover {
			failures = append(failures, errors.New("MariaDB 上传暂存清理未完成，请由原恢复服务处理"))
			continue
		}
		if e = cleanupMariaDBUploadAt(ctx, backupDir, records, &j); e != nil {
			failures = append(failures, e)
		}
	}
	return errors.Join(failures...)
}

func checkMariaDBUploadsAt(backupDir *os.File, instanceID string) error {
	return scanMariaDBUploadsAt(backupDir, instanceID, false, context.Background())
}
