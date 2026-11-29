//go:build linux

package executor

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"golang.org/x/sys/unix"
	"io"
	"local/panel/internal/core"
	"mime"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
)

func privateBackupEntry(info os.FileInfo, dir bool) error {
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || stat.Uid != 0 || info.Mode().Perm()&0077 != 0 || info.IsDir() != dir || (!dir && (!info.Mode().IsRegular() || stat.Nlink != 1)) {
		return errors.New("备份路径归属、类型或私有权限异常")
	}
	return nil
}

// Pin both the backup root and server directory before reading or mutating
// anything. Absolute ancestors are walked without following even contained links.
func openPrivateBackupRoot(base string) (*os.File, error) {
	if !filepath.IsAbs(base) || filepath.Clean(base) != base {
		return nil, errors.New("备份根目录无效")
	}
	anchor, err := os.OpenRoot("/")
	if err != nil {
		return nil, err
	}
	defer anchor.Close()
	root, err := openRootPathNoLinks(anchor, strings.TrimPrefix(base, "/"), os.O_RDONLY|unix.O_DIRECTORY, 0)
	if err != nil {
		return nil, err
	}
	info, err := root.Stat()
	if err == nil {
		err = privateBackupEntry(info, true)
	}
	if err != nil {
		root.Close()
		return nil, err
	}
	return root, nil
}

func openPrivateBackupChild(root *os.File, serverID string) (*os.File, error) {
	if !core.ValidID(serverID) {
		return nil, errors.New("备份实例标识无效")
	}
	fd, err := unix.Openat(int(root.Fd()), serverID, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: serverID, Err: err}
	}
	dir := os.NewFile(uintptr(fd), serverID)
	info, err := dir.Stat()
	if err == nil {
		err = privateBackupEntry(info, true)
	}
	if err != nil {
		dir.Close()
		return nil, err
	}
	return dir, nil
}

func openPrivateBackupDirectory(base, serverID string) (*os.File, error) {
	root, err := openPrivateBackupRoot(base)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	return openPrivateBackupChild(root, serverID)
}

func createPrivateBackupDirectory(base, serverID string) (*os.File, error) {
	if !core.ValidID(serverID) {
		return nil, errors.New("备份实例标识无效")
	}
	root, err := openPrivateBackupRoot(base)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	if err = unix.Mkdirat(int(root.Fd()), serverID, 0700); err != nil && !errors.Is(err, unix.EEXIST) {
		return nil, err
	}
	if err = root.Sync(); err != nil {
		return nil, err
	}
	return openPrivateBackupChild(root, serverID)
}

func openPrivateBackupFile(dir *os.File, name string) (*os.File, error) {
	if name == "." || name == ".." || filepath.Base(name) != name || strings.ContainsRune(name, 0) {
		return nil, errors.New("备份文件名无效")
	}
	fd, err := unix.Openat(int(dir.Fd()), name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: name, Err: err}
	}
	file := os.NewFile(uintptr(fd), name)
	info, err := file.Stat()
	if err == nil {
		err = privateBackupEntry(info, false)
	}
	if err != nil {
		file.Close()
		return nil, err
	}
	return file, nil
}

func readBackupMetadataAt(dir *os.File, expected core.DatabaseBackup) (*os.File, core.DatabaseBackup, error) {
	var empty core.DatabaseBackup
	meta, err := openPrivateBackupFile(dir, expected.ID+".json")
	if err != nil {
		return nil, empty, err
	}
	ok := false
	defer func() {
		if !ok {
			meta.Close()
		}
	}()
	b, err := io.ReadAll(io.LimitReader(meta, 16385))
	if err != nil {
		return nil, empty, err
	}
	if len(b) > 16384 {
		return nil, empty, errors.New("备份清单过大")
	}
	var actual core.DatabaseBackup
	decoder := json.NewDecoder(bytes.NewReader(b))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&actual) != nil || decoder.Decode(new(any)) != io.EOF || core.ValidateDatabaseBackupProvenance(actual) != nil {
		return nil, empty, errors.New("备份清单无效")
	}
	if actual.ID != expected.ID || actual.ServerID != expected.ServerID || actual.DatabaseID != expected.DatabaseID || actual.Bytes != expected.Bytes || actual.SHA256 != expected.SHA256 || actual.Version != expected.Version {
		return nil, empty, errors.New("备份清单与面板记录不一致")
	}
	if expected.Provenance != nil && (actual.Provenance == nil || *actual.Provenance != *expected.Provenance) {
		return nil, empty, errors.New("备份来源清单与面板记录不一致")
	}
	ok = true
	return meta, actual, nil
}

func openVerifiedBackupContentAt(ctx context.Context, dir *os.File, name string, size int64, sha string) (*os.File, error) {
	file, err := openPrivateBackupFile(dir, name)
	if err != nil {
		return nil, err
	}
	ok := false
	defer func() {
		if !ok {
			file.Close()
		}
	}()
	info, err := file.Stat()
	if err != nil {
		return nil, err
	}
	if info.Size() != size {
		return nil, errors.New("备份大小不一致")
	}
	h := sha256.New()
	buf := make([]byte, 256*1024)
	reader := io.LimitReader(file, size+1)
	var total int64
	for {
		if err = ctx.Err(); err != nil {
			return nil, err
		}
		n, readErr := reader.Read(buf)
		if n > 0 {
			total += int64(n)
			_, _ = h.Write(buf[:n])
		}
		if readErr == io.EOF {
			break
		}
		if readErr != nil {
			return nil, readErr
		}
	}
	if total != size || hex.EncodeToString(h.Sum(nil)) != sha {
		return nil, errors.New("备份 SHA-256 不匹配，拒绝操作")
	}
	if _, err = file.Seek(0, io.SeekStart); err != nil {
		return nil, err
	}
	ok = true
	return file, nil
}

func openBackupSQLAt(ctx context.Context, dir *os.File, expected core.DatabaseBackup) (*os.File, error) {
	return openVerifiedBackupContentAt(ctx, dir, expected.ID+".sql", expected.Bytes, expected.SHA256)
}

func openVerifiedBackup(ctx context.Context, base string, expected core.DatabaseBackup) (*os.File, core.DatabaseBackup, error) {
	var empty core.DatabaseBackup
	if !validBackupIdentity(expected) {
		return nil, empty, errors.New("备份标识、大小或摘要无效")
	}
	dir, err := openPrivateBackupDirectory(base, expected.ServerID)
	if err != nil {
		return nil, empty, err
	}
	defer dir.Close()
	meta, actual, err := readBackupMetadataAt(dir, expected)
	if err != nil {
		return nil, empty, err
	}
	defer meta.Close()
	file, err := openBackupSQLAt(ctx, dir, expected)
	if err != nil {
		return nil, empty, err
	}
	return file, actual, nil
}
func mysqlBackupDownloadRoutes(m *http.ServeMux) {
	m.HandleFunc("GET /v1/databases/backups/{server}/{id}/download", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		size, err := strconv.ParseInt(q.Get("bytes"), 10, 64)
		if err != nil {
			respond(w, 400, map[string]string{"error": "备份大小无效"})
			return
		}
		expected := core.DatabaseBackup{ID: r.PathValue("id"), ServerID: r.PathValue("server"), DatabaseID: q.Get("database_id"), Bytes: size, SHA256: q.Get("sha256"), Version: q.Get("version")}
		file, backup, err := openVerifiedBackup(r.Context(), mysqlBackups, expected)
		if err != nil {
			respond(w, 409, map[string]string{"error": err.Error()})
			return
		}
		defer file.Close()
		if err = verifyMySQLProvenanceDigest(backup, q.Get("provenance_sha256")); err != nil {
			respond(w, 409, map[string]string{"error": err.Error()})
			return
		}
		manifest, err := readMySQL(backup.ServerID)
		if err != nil {
			respond(w, 409, map[string]string{"error": "所属实例记录不可读取"})
			return
		}
		db, err := readOwnedDatabase(manifest.Server, backup.DatabaseID)
		if err != nil {
			respond(w, 409, map[string]string{"error": "所属数据库记录不可读取"})
			return
		}
		_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(30 * time.Minute))
		w.Header().Set("Content-Type", "application/sql")
		w.Header().Set("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{"filename": db.Name + "-" + backup.ID[:8] + ".sql"}))
		w.Header().Set("Content-Length", strconv.FormatInt(backup.Bytes, 10))
		w.Header().Set("X-Content-SHA256", backup.SHA256)
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusOK)
		_, _ = io.CopyN(w, file, backup.Bytes)
	})
	m.HandleFunc("DELETE /v1/databases/backups/{server}/{id}", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		size, err := strconv.ParseInt(q.Get("bytes"), 10, 64)
		if err != nil {
			respond(w, 400, map[string]string{"error": "备份大小无效"})
			return
		}
		expected := core.DatabaseBackup{ID: r.PathValue("id"), ServerID: r.PathValue("server"), DatabaseID: q.Get("database_id"), Bytes: size, SHA256: q.Get("sha256"), Version: q.Get("version")}
		if err = deleteVerifiedBackup(r.Context(), mysqlBackups, expected, q.Get("provenance_sha256")); err != nil {
			respond(w, 409, map[string]string{"error": err.Error()})
			return
		}
		respond(w, 200, map[string]bool{"deleted": true})
	})
}

type backupDeletionReceipt struct {
	Backup core.DatabaseBackup `json:"backup"`
	State  string              `json:"state"`
}

func validBackupIdentity(v core.DatabaseBackup) bool {
	return core.ValidID(v.ID) && core.ValidID(v.ServerID) && core.ValidID(v.DatabaseID) && v.Bytes >= 0 && v.Bytes <= 4*1024*1024*1024 && len(v.SHA256) == 64 && v.Version != "" && core.ValidateDatabaseBackupProvenance(v) == nil
}

func verifyMySQLProvenanceDigest(b core.DatabaseBackup, expected string) error {
	actual, err := core.DatabaseBackupProvenanceDigest(b)
	if err != nil {
		return err
	}
	// Old callers had no provenance digest. New Core explicitly sends "legacy"
	// for old rows, so stripping a new row's provenance fails closed.
	if expected != "" && expected != actual {
		return errors.New("MySQL 备份来源清单摘要不一致")
	}
	return nil
}

func matchesMySQLBackupExpectation(actual, expected core.DatabaseBackup) bool {
	return actual.ID == expected.ID && actual.DatabaseID == expected.DatabaseID && actual.ServerID == expected.ServerID && actual.Version == expected.Version && actual.Bytes == expected.Bytes && actual.SHA256 == expected.SHA256 &&
		(expected.CreatedAt == "" || expected.CreatedAt == actual.CreatedAt) && (expected.Provenance == nil || actual.Provenance != nil && *expected.Provenance == *actual.Provenance)
}

func readBackupDeletionReceiptAt(dir *os.File, expected core.DatabaseBackup) (backupDeletionReceipt, error) {
	var receipt backupDeletionReceipt
	file, err := openPrivateBackupFile(dir, ".deleted-"+expected.ID+".json")
	if errors.Is(err, os.ErrNotExist) {
		return receipt, nil
	}
	if err != nil {
		return receipt, err
	}
	defer file.Close()
	raw, err := io.ReadAll(io.LimitReader(file, 16385))
	if err != nil {
		return receipt, err
	}
	if len(raw) > 16384 || json.Unmarshal(raw, &receipt) != nil || !matchesMySQLBackupExpectation(receipt.Backup, expected) || core.ValidateDatabaseBackupProvenance(receipt.Backup) != nil || (receipt.State != "pending" && receipt.State != "deleted") {
		return receipt, errors.New("备份清理回执与请求不一致或过大")
	}
	return receipt, nil
}

// Rename and fsync relative to the same pinned directory; never reopen a path
// after an interrupted request or after an absolute ancestor was replaced.
func writeBackupDeletionReceiptAt(dir *os.File, receipt backupDeletionReceipt) error {
	raw, err := json.Marshal(receipt)
	if err != nil {
		return err
	}
	return writePrivateBackupJSONAt(dir, ".deleted-"+receipt.Backup.ID+".json", raw)
}

func writePrivateBackupJSONAt(dir *os.File, target string, raw []byte) error {
	if target == "." || target == ".." || filepath.Base(target) != target || strings.ContainsRune(target, 0) || len(raw) > 16384 {
		return errors.New("备份回执文件名或大小无效")
	}
	name := ".panel-retention-" + core.ID() + ".tmp"
	fd, err := unix.Openat(int(dir.Fd()), name, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0600)
	if err != nil {
		return err
	}
	file := os.NewFile(uintptr(fd), name)
	defer unix.Unlinkat(int(dir.Fd()), name, 0)
	if _, err = file.Write(raw); err == nil {
		err = file.Sync()
	}
	closeErr := file.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	if err = unix.Renameat(int(dir.Fd()), name, int(dir.Fd()), target); err != nil {
		return err
	}
	return dir.Sync()
}

func sameBackupMemberAt(dir *os.File, name string, file *os.File) error {
	var actual unix.Stat_t
	err := unix.Fstatat(int(dir.Fd()), name, &actual, unix.AT_SYMLINK_NOFOLLOW)
	if file == nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return errors.New("已缺失的备份成员重新出现，拒绝清理")
	}
	if err != nil {
		return err
	}
	info, err := file.Stat()
	if err != nil {
		return err
	}
	original, ok := info.Sys().(*syscall.Stat_t)
	if !ok || uint64(actual.Dev) != uint64(original.Dev) || actual.Ino != original.Ino || actual.Mode != original.Mode || actual.Uid != original.Uid || actual.Gid != original.Gid || actual.Nlink != original.Nlink || actual.Size != original.Size {
		return errors.New("备份成员身份或权限已改变，拒绝清理")
	}
	return nil
}

func deleteVerifiedBackup(ctx context.Context, base string, expected core.DatabaseBackup, provenanceDigest ...string) error {
	if base == mysqlBackups {
		lock, err := lockMySQLBackupUse(true)
		if err != nil {
			return err
		}
		defer lock.Close()
		if err = checkMySQLBackupRecoveryUse(ctx, expected); err != nil {
			return err
		}
	}
	digest := ""
	if len(provenanceDigest) > 0 {
		digest = provenanceDigest[0]
	}
	if !validBackupIdentity(expected) {
		return errors.New("备份标识、大小或摘要无效")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	dir, err := openPrivateBackupDirectory(base, expected.ServerID)
	if err != nil {
		return err
	}
	defer dir.Close()
	receipt, err := readBackupDeletionReceiptAt(dir, expected)
	if err != nil {
		return err
	}
	if receipt.State != "" {
		if err = verifyMySQLProvenanceDigest(receipt.Backup, digest); err != nil {
			return err
		}
	}
	if receipt.State == "deleted" {
		return nil
	}
	pending := receipt.State == "pending"
	meta, actual, err := readBackupMetadataAt(dir, expected)
	if err != nil && !(pending && errors.Is(err, os.ErrNotExist)) {
		return err
	}
	if meta != nil {
		defer meta.Close()
		if err = verifyMySQLProvenanceDigest(actual, digest); err != nil {
			return err
		}
		if pending && !matchesMySQLBackupExpectation(actual, receipt.Backup) {
			return errors.New("待清理 MySQL 来源清单已改变")
		}
	}
	file, err := openBackupSQLAt(ctx, dir, expected)
	if err != nil && !(pending && errors.Is(err, os.ErrNotExist)) {
		return err
	}
	if file != nil {
		defer file.Close()
	}
	members := []struct {
		name string
		file *os.File
	}{{expected.ID + ".sql", file}, {expected.ID + ".json", meta}}
	for _, member := range members {
		if err = sameBackupMemberAt(dir, member.name, member.file); err != nil {
			return err
		}
	}
	if err = ctx.Err(); err != nil {
		return err
	}
	if !pending {
		receipt = backupDeletionReceipt{Backup: actual, State: "pending"}
		if err = writeBackupDeletionReceiptAt(dir, receipt); err != nil {
			return err
		}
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
	return writeBackupDeletionReceiptAt(dir, receipt)
}

func removeBackupPair(serverDir, id string) error {
	root, e := os.OpenRoot(serverDir)
	if e != nil {
		return e
	}
	defer root.Close()
	if e = root.Remove(id + ".sql"); e != nil && !errors.Is(e, os.ErrNotExist) {
		return e
	}
	if e = root.Remove(id + ".json"); e != nil && !errors.Is(e, os.ErrNotExist) {
		return e
	}
	dir, e := os.Open(serverDir)
	if e == nil {
		e = dir.Sync()
		dir.Close()
	}
	if e != nil {
		return e
	}
	return nil
}
