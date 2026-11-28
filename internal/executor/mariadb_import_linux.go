//go:build linux

package executor

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"local/panel/internal/core"
	"net/http"
	"strconv"
	"syscall"
	"time"
)

func importMariaDBSQL(ctx context.Context, databaseID, confirm string, size int64, input io.Reader) (safety core.MariaDBBackup, sha string, ret error) {
	manifest, instance, e := findMariaDBDatabase(databaseID)
	if e != nil {
		return safety, "", e
	}
	if confirm != manifest.Database.Name {
		return safety, "", errors.New("请输入完整数据库名称确认导入")
	}
	if size < 1 || size > 4*1024*1024*1024 {
		return safety, "", errors.New("MariaDB SQL 文件大小无效")
	}
	dir, unlock, e := lockMariaDBBackupOperations(ctx, instance.ID)
	if e != nil {
		return safety, "", e
	}
	defer unlock()
	var disk syscall.Statfs_t
	if e = syscall.Fstatfs(int(dir.Fd()), &disk); e != nil {
		return safety, "", e
	}
	if uint64(disk.Bavail)*uint64(disk.Bsize) < uint64(size)+512*1024*1024 {
		return safety, "", errors.New("SQL 上传后需保留至少 512 MiB 可用空间")
	}
	upload, e := newMariaDBUploadAt(dir, instance.ID, databaseID, size)
	if e != nil {
		return safety, "", e
	}
	temp := upload.File
	defer func() {
		cleanupCtx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
		defer cancel()
		if e := cleanupMariaDBUploadAt(cleanupCtx, dir, upload.Records, &upload.Journal); e != nil {
			ret = errors.Join(ret, e)
		}
		temp.Close()
		upload.Records.Close()
	}()
	h := sha256.New()
	n, e := io.Copy(io.MultiWriter(temp, h), &contextReader{ctx: ctx, r: io.LimitReader(input, size+1)})
	if e == nil {
		e = temp.Sync()
	}
	if e != nil {
		return safety, "", errors.New("MariaDB SQL 上传中断，在线数据库未改变")
	}
	if n != size {
		return safety, "", errors.New("MariaDB SQL 上传长度不符，在线数据库未改变")
	}
	sha = hex.EncodeToString(h.Sum(nil))
	if e = upload.ready(ctx, dir, n, sha); e != nil {
		return safety, sha, e
	}
	safety, e = replaceMariaDBDurably(ctx, manifest, instance, dir, temp, core.MariaDBBackup{})
	return safety, sha, e
}

func mariaDBImportRoutes(m *http.ServeMux) {
	m.HandleFunc("POST /v1/mariadb/databases/{id}/import", func(w http.ResponseWriter, r *http.Request) {
		size, e := strconv.ParseInt(r.URL.Query().Get("bytes"), 10, 64)
		if e != nil || r.ContentLength != size {
			respond(w, 400, map[string]string{"error": "MariaDB SQL 文件长度无效"})
			return
		}
		safety, sha, e := importMariaDBSQL(r.Context(), r.PathValue("id"), r.URL.Query().Get("confirm_name"), size, r.Body)
		if e != nil {
			respond(w, 409, map[string]any{"error": e.Error(), "safety_backup": safety, "sha256": sha})
			return
		}
		respond(w, 200, map[string]any{"ok": true, "safety_backup": safety, "sha256": sha, "bytes": size})
	})
}
