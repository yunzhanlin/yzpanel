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
	"os"
	"time"

	"golang.org/x/sys/unix"
)

func (s *Service) previewRecoveryExport(ctx context.Context, in core.RecoveryExportPreviewRequest) (core.RecoveryExportPreview, error) {
	var empty core.RecoveryExportPreview
	if in.Export.State != "succeeded" || validateBackupPassphrase(in.Passphrase) != nil {
		return empty, errors.New("invalid completed collection")
	}
	w, err := s.openRecoveryExportWork(in.Export.ID, false)
	if err != nil {
		return empty, err
	}
	defer w.close()
	locked, err := w.lockGlobal()
	if err != nil || !locked {
		return empty, errors.New("another collection operation is active")
	}
	j, err := w.read()
	if err != nil || !sameCompletedRecoveryExport(j.Status, in.Export) {
		return empty, errors.New("completed collection receipt changed")
	}
	if err = w.validateContents(j); err != nil {
		return empty, err
	}
	f, err := openRootPathNoLinks(w.root, "full.prset.age", os.O_RDONLY|unix.O_NONBLOCK, 0)
	if err != nil {
		return empty, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || privateBackupEntry(info, false) != nil || info.Mode().Perm() != 0600 || info.Size() != in.Export.Bytes {
		return empty, errors.New("collection file identity invalid")
	}
	var before, after unix.Stat_t
	if err = unix.Fstat(int(f.Fd()), &before); err != nil {
		return empty, err
	}
	a, ok := j.Artifacts["full.prset.age"]
	if !ok || a != (recoveryExportArtifact{Bytes: in.Export.Bytes, SHA256: in.Export.SHA256, Device: uint64(before.Dev), Inode: before.Ino}) {
		return empty, errors.New("original collection replaced")
	}
	h := sha256.New()
	counter := &countingReader{reader: io.TeeReader(&contextReader{ctx: ctx, r: io.LimitReader(f, in.Export.Bytes+1)}, h)}
	report, err := inspectRecoverySetStream(ctx, counter, in.Passphrase)
	if err != nil {
		return empty, err
	}
	if err = unix.Fstat(int(f.Fd()), &after); err != nil || !sameRecoveryStageSource(before, after) || counter.n != in.Export.Bytes || hex.EncodeToString(h.Sum(nil)) != in.Export.SHA256 {
		return empty, errors.New("collection changed during authentication")
	}
	// Check the current named inode as well as the held descriptor. A same-byte
	// replacement must not be accepted as the originally recorded collection.
	named, err := openRootPathNoLinks(w.root, "full.prset.age", os.O_RDONLY|unix.O_NONBLOCK, 0)
	if err != nil {
		return empty, err
	}
	var current unix.Stat_t
	err = unix.Fstat(int(named.Fd()), &current)
	named.Close()
	if err != nil || !sameRecoveryStageSource(before, current) {
		return empty, errors.New("current collection name changed")
	}
	latest, err := w.read()
	if err != nil || latest.Status != j.Status || latest.Artifacts["full.prset.age"] != a {
		return empty, errors.New("collection receipt changed during authentication")
	}
	p := core.RecoveryExportPreview{ExportID: in.Export.ID, CollectionID: report.ID, Format: report.Format, Scope: report.Scope, Schema: report.Schema, Architecture: report.Architecture, ArchitectureMatches: report.ArchitectureMatches, SnapshotSHA256: report.SnapshotSHA256, Members: report.Members, NativeWAFComponents: report.NativeWAFComponents, PlainBytes: report.PlainBytes, CipherBytes: counter.n, CipherSHA256: hex.EncodeToString(h.Sum(nil)), Authenticated: true, Limitations: []string{
		"网站和数据库归档来自各自备份时间点，不保证跨组件事务一致。",
		"网站范围为 public 目录和已登记 SQL；归档网站、目录外文件、Redis、Docker、Node.js 业务数据未包含。",
		"已核验集合内容；目标运行版本、用户、服务和完整恢复仍需独立检查。",
	}}
	if !core.ValidRecoveryExportPreview(in.Export, p) {
		return empty, errors.New("authenticated collection differs from recorded export")
	}
	return p, nil
}

// Core reserves an operation before the privileged worker creates its journal.
// Each layer keeps its own creation timestamp; material identity must match.
func sameCompletedRecoveryExport(a, b core.RecoveryExport) bool {
	return a.State == "succeeded" && b.State == "succeeded" && a.Phase == "complete" && b.Phase == "complete" &&
		a.ID == b.ID && a.Backup == b.Backup && a.NativeWAF == b.NativeWAF && a.Bytes == b.Bytes &&
		a.SHA256 == b.SHA256 && a.Format == b.Format && a.Members == b.Members && a.Components == b.Components &&
		a.Error == "" && b.Error == ""
}

func (s *Service) recoveryExportPreview(w http.ResponseWriter, r *http.Request) {
	if r.URL.RawQuery != "" {
		respond(w, 400, map[string]string{"error": "unexpected query"})
		return
	}
	var in core.RecoveryExportPreviewRequest
	if !readJSON(w, r, &in) {
		return
	}
	if in.Export.ID != r.PathValue("id") {
		respond(w, 409, map[string]string{"error": "collection identity differs"})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 85*time.Second)
	defer cancel()
	p, err := s.previewRecoveryExport(ctx, in)
	in.Passphrase = ""
	if err != nil {
		respond(w, 409, map[string]string{"error": "集合认证或身份核验失败，原文件已保留"})
		return
	}
	respond(w, 200, p)
}
