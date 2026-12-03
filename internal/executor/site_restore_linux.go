//go:build linux

package executor

import (
	"archive/zip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"local/panel/internal/core"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

type siteRestoreReceipt struct {
	JobID    string               `json:"job_id"`
	SiteID   string               `json:"site_id"`
	BackupID string               `json:"backup_id"`
	State    string               `json:"state"`
	Error    string               `json:"error,omitempty"`
	Exchange *siteRestoreExchange `json:"exchange,omitempty"`
}

func saveSiteRestoreReceipt(path string, receipt siteRestoreReceipt) error {
	raw, err := json.Marshal(receipt)
	if err != nil {
		return err
	}
	return atomicWrite(path, raw, 0600)
}

func setSiteRestoreDirectory(files *siteFiles, path string, mode os.FileMode) error {
	dir, err := openRootPathNoLinks(files.root, path, os.O_RDONLY|syscall.O_DIRECTORY, 0)
	if err != nil {
		return err
	}
	defer dir.Close()
	if err = dir.Chown(files.uid, files.gid); err != nil {
		return err
	}
	if err = dir.Chmod(mode); err != nil {
		return err
	}
	return dir.Sync()
}

func (s *Service) restoreSiteBackup(ctx context.Context, request core.SiteRestoreRequest) (core.ApplyResult, error) {
	result := core.ApplyResult{Steps: []core.Step{}}
	add := func(message string) {
		result.Steps = append(result.Steps, core.Step{Time: core.Now(), Message: message})
	}
	if !core.ValidID(request.JobID) || !core.ValidID(request.Site.ID) || request.Backup.SiteID != request.Site.ID || !core.ValidID(request.Backup.ID) {
		return result, errors.New("网站恢复身份无效")
	}
	root, e := s.openManagedSiteRoot(request.Site.ID)
	if e != nil {
		result.Status = "needs_attention"
		return result, e
	}
	defer root.Close()
	stateDir := filepath.Join(s.Config.StateDir, "site-restores")
	if e = os.MkdirAll(stateDir, 0700); e != nil {
		return result, e
	}
	receiptPath := filepath.Join(stateDir, request.JobID+".json")
	receipt := siteRestoreReceipt{JobID: request.JobID, SiteID: request.Site.ID, BackupID: request.Backup.ID}
	if raw, readErr := os.ReadFile(receiptPath); readErr == nil {
		var old siteRestoreReceipt
		result.Status = "needs_attention"
		if json.Unmarshal(raw, &old) != nil || old.JobID != receipt.JobID || old.SiteID != receipt.SiteID || old.BackupID != receipt.BackupID || old.State == "" {
			return result, errors.New("网站恢复回执与任务不一致")
		}
		receipt = old
		if receipt.Exchange != nil && !receipt.Exchange.matches(request, receipt.State) {
			return result, errors.New("网站恢复原请求或目录身份不一致")
		}
		if receipt.State == "completed" {
			result.Status = request.Site.Status
			add("同一恢复任务已完成，执行器按回执返回")
			return result, nil
		}
		if receipt.State == "rolled_back" {
			result.Status = request.Site.Status
			result.Restored = true
			return result, errors.New("上次恢复验证失败且已恢复原目录：" + receipt.Error)
		}
	} else if !errors.Is(readErr, os.ErrNotExist) {
		result.Status = "needs_attention"
		return result, readErr
	}
	restoreDir := filePrivate + "/site-restores/" + request.JobID
	newDir := restoreDir + "/new"
	if receipt.State == "" || receipt.State == "staging" {
		archiveFile, actual, verifyErr := openVerifiedSiteBackup(ctx, request.Backup)
		if verifyErr != nil {
			return result, verifyErr
		}
		defer archiveFile.Close()
		archive, openErr := zip.NewReader(archiveFile, actual.Bytes)
		if openErr != nil {
			return result, openErr
		}
		publicDir, openErr := openRootPathNoLinks(root, "public", os.O_RDONLY|syscall.O_DIRECTORY, 0)
		if openErr != nil {
			result.Status = "needs_attention"
			return result, openErr
		}
		public, statErr := publicDir.Stat()
		publicDir.Close()
		if statErr != nil {
			return result, statErr
		}
		owner := public.Sys().(*syscall.Stat_t)
		original := siteRestoreDirectoryID{Device: uint64(owner.Dev), Inode: owner.Ino}
		if receipt.State == "" {
			work, err := siteRestoreDirectory(root, restoreDir)
			if err != nil || work.Inode != 0 {
				result.Status = "needs_attention"
				return result, errors.New("发现缺少回执的网站恢复目录，保留现场")
			}
			receipt.State = "staging"
			receipt.Exchange = &siteRestoreExchange{Original: original, RequestSHA: core.SiteRestoreRequestSHA(request)}
			result.Status = "needs_attention"
			parent, err := os.Open(s.Config.StateDir)
			if err != nil {
				return result, err
			}
			err = parent.Sync()
			parent.Close()
			if err != nil {
				return result, err
			}
			if e = saveSiteRestoreReceipt(receiptPath, receipt); e != nil {
				return result, e
			}
		}
		if receipt.Exchange == nil || receipt.Exchange.Original != original {
			return result, errors.New("网站公开目录已偏离原准备回执")
		}
		for _, name := range []string{"previous", "failed"} {
			retained, err := siteRestoreDirectory(root, restoreDir+"/"+name)
			if err != nil || retained.Inode != 0 {
				return result, errors.New("恢复准备目录包含需保留的现场")
			}
		}
		files := &siteFiles{root: root, uid: int(owner.Uid), gid: int(owner.Gid)}
		if e = files.root.RemoveAll(restoreDir); e != nil {
			return result, e
		}
		if e = files.root.MkdirAll(newDir, 0700); e != nil {
			return result, e
		}
		var total int64
		for index, item := range archive.File {
			if e = ctx.Err(); e != nil {
				break
			}
			if index >= 100000 || !strings.HasPrefix(item.Name, "public/") {
				e = errors.New("网站备份条目范围无效")
				break
			}
			rel := strings.TrimPrefix(item.Name, "public/")
			rel = strings.TrimSuffix(rel, "/")
			if rel == "" {
				continue
			}
			if !core.ValidFilePath(rel, false) || (!item.FileInfo().IsDir() && !item.Mode().IsRegular()) {
				e = errors.New("网站备份包含越界、链接或特殊条目")
				break
			}
			dest := newDir + "/" + filepath.FromSlash(rel)
			mode := item.Mode().Perm() & 0755
			if item.FileInfo().IsDir() {
				if e = files.root.MkdirAll(dest, 0700); e == nil {
					e = setSiteRestoreDirectory(files, dest, mode)
				}
				if e != nil {
					break
				}
				continue
			}
			if item.UncompressedSize64 > uint64(2*1024*1024*1024-total) {
				e = errors.New("网站备份解压内容超过 2 GiB")
				break
			}
			total += int64(item.UncompressedSize64)
			if e = files.root.MkdirAll(filepath.Dir(dest), 0755); e != nil {
				break
			}
			reader, openErr := item.Open()
			if openErr != nil {
				e = openErr
				break
			}
			out, openErr := files.root.OpenFile(dest, os.O_CREATE|os.O_EXCL|os.O_WRONLY|syscall.O_NOFOLLOW, mode)
			if openErr != nil {
				reader.Close()
				e = openErr
				break
			}
			written, copyErr := io.Copy(out, io.LimitReader(reader, int64(item.UncompressedSize64)+1))
			reader.Close()
			if copyErr == nil && written != int64(item.UncompressedSize64) {
				copyErr = errors.New("网站备份条目长度不一致")
			}
			if copyErr == nil {
				copyErr = out.Chown(files.uid, files.gid)
			}
			if copyErr == nil {
				// The executor's umask must not remove bits from the archive mode.
				copyErr = out.Chmod(mode)
			}
			if copyErr == nil {
				copyErr = out.Sync()
			}
			closeErr := out.Close()
			if copyErr != nil {
				e = copyErr
			} else {
				e = closeErr
			}
			if e != nil {
				break
			}
		}
		if e == nil {
			// Keep the private staging ancestors restricted. Only the directory
			// that will become public inherits the current document root mode.
			e = setSiteRestoreDirectory(files, newDir, public.Mode().Perm())
		}
		if e != nil {
			_ = files.root.RemoveAll(restoreDir)
			return result, e
		}
		if e = fs.WalkDir(root.FS(), newDir, func(path string, entry fs.DirEntry, err error) error {
			if err != nil || !entry.IsDir() {
				return err
			}
			dir, err := openRootPathNoLinks(root, path, os.O_RDONLY|syscall.O_DIRECTORY, 0)
			if err != nil {
				return err
			}
			defer dir.Close()
			return dir.Sync()
		}); e != nil {
			return result, e
		}
		staged, e := siteRestoreDirectory(root, newDir)
		if e != nil {
			return result, e
		}
		receipt.Exchange = &siteRestoreExchange{Original: original, Staged: staged, RequestSHA: core.SiteRestoreRequestSHA(request)}
		if !receipt.Exchange.matches(request, "exchange_prepared") {
			return result, errors.New("网站恢复公开目录与备份目录身份无效")
		}
		if e = syncSiteRestoreDirectories(root, restoreDir); e != nil {
			return result, e
		}
		receipt.State = "exchange_prepared"
		result.Status = "needs_attention"
		if e = saveSiteRestoreReceipt(receiptPath, receipt); e != nil {
			return result, e
		}
		add(fmt.Sprintf("备份摘要通过，%d 个条目已解压到隔离目录", actual.Files))
	}
	if receipt.State == "prepared" || receipt.State == "old_moved" {
		receipt, e = resumeLegacySiteRestore(root, restoreDir, receiptPath, request, receipt)
		if e != nil {
			return result, e
		}
	}
	finishRollback := func() (core.ApplyResult, error) {
		if e := exchangeSiteRestoreDirectories(root, restoreDir, "previous", "failed", "new", receipt.Exchange.Staged, receipt.Exchange.Original); e != nil {
			return result, fmt.Errorf("网站原目录回退尚未核对：%w", e)
		}
		receipt.State = "rolled_back"
		if e := saveSiteRestoreReceipt(receiptPath, receipt); e != nil {
			return result, e
		}
		result.Status, result.Restored = request.Site.Status, true
		add("验证失败，已恢复原网站目录")
		add(receipt.Error)
		return result, errors.New("网站恢复验证失败，已恢复原目录")
	}
	if receipt.Exchange == nil {
		return result, errors.New("网站恢复回执缺少已确认目录身份")
	}
	if receipt.State == "exchange_rollback" {
		return finishRollback()
	}
	if receipt.State != "exchange_prepared" {
		return result, errors.New("网站恢复回执阶段无效")
	}
	if e = exchangeSiteRestoreDirectories(root, restoreDir, "new", "previous", "failed", receipt.Exchange.Original, receipt.Exchange.Staged); e != nil {
		return result, e
	}
	add("原网站目录已保留，备份目录已切换为网站公开目录")
	verifyErr := verifySiteIngress(ctx, request.Site, true)
	if verifyErr == nil && request.Site.Status != "stopped" {
		client := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{Proxy: nil}}
		var status int
		status, verifyErr = verifySiteHomepage(ctx, client, request.Site, false)
		if verifyErr == nil && status >= 400 {
			verifyErr = fmt.Errorf("恢复后网站首页 HTTP %d", status)
		}
		client.CloseIdleConnections()
	}
	if verifyErr != nil {
		if ctx.Err() != nil {
			return result, ctx.Err()
		}
		receipt.State, receipt.Error = "exchange_rollback", verifyErr.Error()
		if e = saveSiteRestoreReceipt(receiptPath, receipt); e != nil {
			return result, e
		}
		return finishRollback()
	}
	receipt.State, receipt.Error = "completed", ""
	if e = saveSiteRestoreReceipt(receiptPath, receipt); e != nil {
		return result, e
	}
	result.Status = request.Site.Status
	add("站点入口与首页响应通过，网站文件恢复完成")
	return result, nil
}

func (s *Service) siteRestoreRoutes(m *http.ServeMux) {
	m.HandleFunc("POST /v1/sites/{id}/restore", func(w http.ResponseWriter, r *http.Request) {
		var request core.SiteRestoreRequest
		if !readJSON(w, r, &request) {
			return
		}
		if request.Site.ID != r.PathValue("id") {
			respond(w, 400, map[string]string{"error": "网站恢复归属不匹配"})
			return
		}
		lock := fileMutex(request.Site.ID)
		lock.Lock()
		defer lock.Unlock()
		result, e := s.restoreSiteBackup(r.Context(), request)
		if e != nil {
			respond(w, 409, map[string]any{"error": e.Error(), "steps": result.Steps, "status": result.Status, "restored": result.Restored})
			return
		}
		respond(w, 200, result)
	})
}

func rootedExists(root *os.Root, path string) (bool, error) {
	_, e := root.Lstat(path)
	if e == nil {
		return true, nil
	}
	if errors.Is(e, os.ErrNotExist) {
		return false, nil
	}
	return false, e
}
