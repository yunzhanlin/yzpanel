//go:build linux

package executor

import (
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"io"
	"local/panel/internal/core"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

const recoveryControlBase = "/var/lib/panel-executor/recovery-control"

type recoveryRunControl struct {
	Format         string                 `json:"format"`
	TokenHash      string                 `json:"token_hash"`
	SnapshotSHA256 string                 `json:"snapshot_sha256"`
	Status         core.RecoveryRunStatus `json:"status"`
}

func (s *Service) openRecoveryControl(create bool) (*os.File, error) {
	base := s.systemPath(recoveryControlBase)
	if create {
		all, e := os.OpenRoot("/")
		if e != nil {
			return nil, e
		}
		defer all.Close()
		parent, e := openRootPathNoLinks(all, strings.TrimPrefix(filepath.Dir(base), "/"), os.O_RDONLY|unix.O_DIRECTORY, 0)
		if e != nil {
			return nil, e
		}
		defer parent.Close()
		var st unix.Stat_t
		if e = unix.Fstat(int(parent.Fd()), &st); e != nil || st.Uid != 0 || st.Mode&0022 != 0 {
			return nil, errors.New("unsafe recovery control parent")
		}
		if e = unix.Mkdirat(int(parent.Fd()), filepath.Base(base), 0700); e != nil && !errors.Is(e, unix.EEXIST) {
			return nil, e
		}
		if e = parent.Sync(); e != nil {
			return nil, e
		}
	}
	return openPrivateBackupRoot(base)
}
func (s *Service) readRecoveryControl(id string) (recoveryRunControl, error) {
	var v recoveryRunControl
	if !core.ValidID(id) {
		return v, errors.New("invalid recovery operation")
	}
	d, e := s.openRecoveryControl(false)
	if e != nil {
		return v, e
	}
	d.Close()
	raw, e := readPrivateSystemRestoreFile(filepath.Join(s.systemPath(recoveryControlBase), id+".json"), 16384)
	if e != nil {
		return v, e
	}
	decode := json.NewDecoder(bytes.NewReader(raw))
	decode.DisallowUnknownFields()
	if validateWAFRotationJSONShape(raw) != nil || decode.Decode(&v) != nil || decode.Decode(new(any)) != io.EOF || v.Format != "panel-recovery-control-v1" || !core.ValidRecoveryRunStatus(v.Status) || v.Status.ID != id || !wafLogDigestValid(v.TokenHash) || !wafLogDigestValid(v.SnapshotSHA256) {
		return v, errors.New("invalid recovery control receipt")
	}
	return v, nil
}
func (s *Service) writeRecoveryControl(v recoveryRunControl) error {
	if !core.ValidRecoveryRunStatus(v.Status) || !wafLogDigestValid(v.TokenHash) || !wafLogDigestValid(v.SnapshotSHA256) || v.Format != "panel-recovery-control-v1" {
		return errors.New("invalid recovery control update")
	}
	// Empty public status arrays are valid. Keep the private journal's strict
	// JSON shape readable even when a caller used nil slices for a queued run.
	if v.Status.Phases == nil {
		v.Status.Phases = []core.RecoveryRunPhase{}
	}
	if v.Status.EntryPaths == nil {
		v.Status.EntryPaths = []string{}
	}
	d, e := s.openRecoveryControl(true)
	if e != nil {
		return e
	}
	defer d.Close()
	raw, e := json.Marshal(v)
	if e != nil {
		return e
	}
	return writePrivateBackupJSONAt(d, v.Status.ID+".json", raw)
}
func (s *Service) recoveryProgress(ctx context.Context, id, token string) (core.RecoveryRunStatus, error) {
	if !core.ValidRecoveryProgressToken(token) {
		return core.RecoveryRunStatus{}, errors.New("unknown progress link")
	}
	v, e := s.readRecoveryControl(id)
	if e != nil {
		return v.Status, e
	}
	expiry, e := time.Parse(time.RFC3339, v.Status.ExpiresAt)
	if e != nil || !time.Now().Before(expiry) || expiry.After(time.Now().Add(24*time.Hour)) || subtle.ConstantTimeCompare([]byte(core.Hash(token)), []byte(v.TokenHash)) != 1 {
		return core.RecoveryRunStatus{}, errors.New("unknown or expired progress link")
	}
	if e = ctx.Err(); e != nil {
		return core.RecoveryRunStatus{}, e
	}
	return v.Status, nil
}
func (s *Service) recoveryProgressRoutes(m *http.ServeMux) {
	m.HandleFunc("GET /v1/recovery-progress/{id}/{token}", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.RawQuery != "" {
			respond(w, 404, map[string]string{"error": "unknown progress link"})
			return
		}
		v, e := s.recoveryProgress(r.Context(), r.PathValue("id"), r.PathValue("token"))
		if e != nil {
			respond(w, 404, map[string]string{"error": "unknown progress link"})
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		respond(w, 200, v)
	})
}

type recoveryLoopbackProgress struct {
	server   *http.Server
	listener net.Listener
}

func (s *Service) startRecoveryLoopbackProgress() (*recoveryLoopbackProgress, error) {
	return s.startRecoveryLoopbackProgressAt("127.0.0.1:19100")
}
func (s *Service) startRecoveryLoopbackProgressAt(address string) (*recoveryLoopbackProgress, error) {
	return startRecoveryLoopbackProgressReader(address, s.recoveryProgress)
}

func startRecoveryLoopbackProgressReader(address string, read func(context.Context, string, string) (core.RecoveryRunStatus, error)) (*recoveryLoopbackProgress, error) {
	host, _, e := net.SplitHostPort(address)
	if e != nil || host != "127.0.0.1" {
		return nil, errors.New("recovery progress must bind the Core loopback interface")
	}
	listener, e := net.Listen("tcp", address)
	if e != nil {
		return nil, e
	}
	server := &http.Server{Handler: core.RecoveryProgressHandler(read), ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second, WriteTimeout: 10 * time.Second, IdleTimeout: 15 * time.Second}
	go server.Serve(listener)
	return &recoveryLoopbackProgress{server, listener}, nil
}
func (p *recoveryLoopbackProgress) close() {
	if p != nil {
		p.server.Close()
		p.listener.Close()
	}
}
