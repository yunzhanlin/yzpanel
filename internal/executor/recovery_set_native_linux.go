//go:build linux

package executor

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"local/panel/internal/core"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"
)

// Original, independently encrypted components travel unchanged. Staging
// authenticates them but never installs an engine or replaces current logs.
type RecoveryNativeInputs struct {
	Engine string
	Logs   string
}

type recoveryNativeComponent struct {
	Kind        string `json:"kind"`
	Path        string `json:"path"`
	Bytes       int64  `json:"bytes"`
	SHA256      string `json:"sha256"`
	EngineJobID string `json:"engine_job_id"`
}

func validateRecoveryNativeComponents(m recoverySetManifest) error {
	if m.Format == recoverySetFormat && len(m.NativeWAF) == 0 {
		return nil
	}
	if m.Format != recoverySetNativeFormat || len(m.NativeWAF) != 2 {
		return errors.New("v2 recovery set requires both native engine and log history")
	}
	for i, c := range m.NativeWAF {
		kind, name, limit := "engine", "native-waf/engine.pwaf", int64(wafNativeBackupMax)
		if i == 1 {
			kind, name, limit = "logs", "native-waf/history.pwaflogs.age", wafNativeLogCipherMax
		}
		if c.Kind != kind || c.Path != name || c.Bytes < 1 || c.Bytes > limit || !wafLogDigestValid(c.SHA256) || !core.ValidID(c.EngineJobID) || c.EngineJobID != m.NativeWAF[0].EngineJobID {
			return errors.New("native recovery component identity, order or capacity invalid")
		}
	}
	return nil
}

func authenticateRecoveryNativeComponent(ctx context.Context, src io.Reader, c recoveryNativeComponent, password string, v verifiedSystemBundle) error {
	cfg, err := nativeLogSourcePolicy(v)
	if err != nil || cfg.Body.EngineJobID != c.EngineJobID {
		return errors.New("native recovery component differs from authenticated control policy")
	}
	if c.Kind == "logs" {
		r, err := processNativeLogStream(ctx, src, password, v, nil)
		if err != nil {
			return err
		}
		if r.EngineJobID != c.EngineJobID {
			return errors.New("native log engine differs")
		}
		return nil
	}
	data, err := io.ReadAll(io.LimitReader(src, wafNativeBackupMax+1))
	if err != nil || int64(len(data)) != c.Bytes || len(data) > wafNativeBackupMax {
		return errors.New("native engine component size differs")
	}
	raw, err := decryptSystemBundle(data, password)
	if err != nil || len(raw) > wafNativeBackupMax {
		return errors.New("native engine component authentication failed")
	}
	var m wafNativeBackupManifest
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if d.Decode(&m) != nil || d.Decode(new(any)) != io.EOF {
		return errors.New("native engine component format invalid")
	}
	if _, err = validateWAFNativeBackup(m); err != nil {
		return err
	}
	if err = ctx.Err(); err != nil {
		return err
	}
	if m.ControlSHA256 != v.digest || m.Record.Architecture != v.manifest.Arch || m.Record.JobID != c.EngineJobID {
		return errors.New("native engine control snapshot, architecture or engine differs")
	}
	return nil
}

type recoveryNativeSource struct {
	root      *os.Root
	file      *os.File
	name      string
	identity  unix.Stat_t
	component recoveryNativeComponent
}

func (s *recoveryNativeSource) unchanged() error {
	var st unix.Stat_t
	if err := unix.Fstat(int(s.file.Fd()), &st); err != nil || !sameRecoveryStageSource(s.identity, st) {
		return errors.New("native recovery opened component changed")
	}
	f, err := openRootPathNoLinks(s.root, s.name, os.O_RDONLY|unix.O_NONBLOCK, 0)
	if err != nil {
		return err
	}
	defer f.Close()
	if err = unix.Fstat(int(f.Fd()), &st); err != nil || !sameRecoveryStageSource(s.identity, st) {
		return errors.New("native recovery component name changed")
	}
	return nil
}

func closeRecoveryNativeSources(sources []*recoveryNativeSource) {
	for _, s := range sources {
		_ = s.file.Close()
		_ = s.root.Close()
	}
}

func openRecoveryNativeSources(ctx context.Context, inputs RecoveryNativeInputs, password string, v verifiedSystemBundle) (out []*recoveryNativeSource, err error) {
	if inputs.Engine == "" && inputs.Logs == "" {
		return nil, nil
	}
	if inputs.Engine == "" || inputs.Logs == "" {
		return nil, errors.New("both native engine and history inputs are required")
	}
	cfg, err := nativeLogSourcePolicy(v)
	if err != nil {
		return nil, err
	}
	defer func() {
		if err != nil {
			closeRecoveryNativeSources(out)
			out = nil
		}
	}()
	for i, name := range []string{inputs.Engine, inputs.Logs} {
		if !filepath.IsAbs(name) || filepath.Clean(name) != name {
			return out, errors.New("native recovery input must be an exact absolute path")
		}
		root, e := os.OpenRoot("/")
		if e != nil {
			return out, e
		}
		f, e := openRootPathNoLinks(root, strings.TrimPrefix(name, "/"), os.O_RDONLY|unix.O_NONBLOCK, 0)
		if e != nil {
			root.Close()
			return out, e
		}
		s := &recoveryNativeSource{root: root, file: f, name: strings.TrimPrefix(name, "/"), component: recoveryNativeComponent{Kind: "engine", Path: "native-waf/engine.pwaf", EngineJobID: cfg.Body.EngineJobID}}
		out = append(out, s)
		limit := int64(wafNativeBackupMax)
		if i == 1 {
			s.component.Kind, s.component.Path, limit = "logs", "native-waf/history.pwaflogs.age", wafNativeLogCipherMax
		}
		info, e := f.Stat()
		if e != nil || privateBackupEntry(info, false) != nil || info.Mode().Perm() != 0600 || info.Size() < 1 || info.Size() > limit {
			return out, errors.New("native recovery input must be a private root-owned bounded single-link 0600 file")
		}
		if e = unix.Fstat(int(f.Fd()), &s.identity); e != nil {
			return out, e
		}
		s.component.Bytes = info.Size()
		h := sha256.New()
		r := &countingReader{reader: io.TeeReader(io.LimitReader(f, info.Size()+1), h)}
		if e = authenticateRecoveryNativeComponent(ctx, r, s.component, password, v); e != nil {
			return out, e
		}
		if r.n != info.Size() {
			return out, errors.New("native recovery input authentication incomplete")
		}
		if e = s.unchanged(); e != nil {
			return out, e
		}
		s.component.SHA256 = hex.EncodeToString(h.Sum(nil))
	}
	return out, nil
}

func (s *recoveryNativeSource) writeTar(ctx context.Context, tw *tar.Writer, c recoveryNativeComponent) error {
	if c != s.component {
		return errors.New("native recovery manifest differs from pinned component")
	}
	if err := s.unchanged(); err != nil {
		return err
	}
	if _, err := s.file.Seek(0, io.SeekStart); err != nil {
		return err
	}
	if err := tw.WriteHeader(&tar.Header{Name: c.Path, Typeflag: tar.TypeReg, Mode: 0600, Size: c.Bytes}); err != nil {
		return err
	}
	if err := consumeRecoverySetMember(ctx, io.TeeReader(s.file, tw), c.Bytes, c.SHA256, c.Path, nil); err != nil {
		return err
	}
	return s.unchanged()
}

func consumeRecoveryNativeComponent(ctx context.Context, src io.Reader, c recoveryNativeComponent, password string, v verifiedSystemBundle, stage *recoverySetStage) (err error) {
	if stage != nil && stage.collectManifest != nil {
		stage = nil
	}
	var f *os.File
	if stage != nil {
		f, err = stage.openFile(c.Path)
		if err != nil {
			return err
		}
		defer func() { err = errors.Join(err, f.Close()) }()
	}
	h := sha256.New()
	dst := io.Writer(h)
	if f != nil {
		if stage.verifyOnly {
			info, e := f.Stat()
			if e != nil || privateBackupEntry(info, false) != nil || info.Mode().Perm() != 0600 || info.Size() != c.Bytes {
				return errors.New("staged native identity invalid")
			}
			dst = io.MultiWriter(h, recoveryCompareWriter{file: f})
		} else {
			var writer io.Writer = f
			if stage.resume {
				writer = recoveryResumeWriter{file: f}
			}
			dst = io.MultiWriter(h, writer)
		}
	}
	r := &countingReader{reader: io.TeeReader(io.LimitReader(src, c.Bytes), dst)}
	if err = authenticateRecoveryNativeComponent(ctx, r, c, password, v); err != nil {
		return err
	}
	if r.n != c.Bytes || hex.EncodeToString(h.Sum(nil)) != c.SHA256 {
		return errors.New("native recovery component ciphertext size or digest differs")
	}
	if f != nil && !stage.verifyOnly {
		if stage.resume {
			info, e := f.Stat()
			if e != nil || info.Size() != c.Bytes {
				return errors.New("partial native component has extra bytes")
			}
		}
		return f.Sync()
	}
	return nil
}

type recoveryResumeWriter struct{ file *os.File }

func (w recoveryResumeWriter) Write(p []byte) (int, error) {
	offset, err := w.file.Seek(0, io.SeekCurrent)
	if err != nil {
		return 0, err
	}
	info, err := w.file.Stat()
	if err != nil {
		return 0, err
	}
	remaining := info.Size() - offset
	if remaining < 0 {
		return 0, errors.New("partial file offset invalid")
	}
	existing := len(p)
	if int64(existing) > remaining {
		existing = int(remaining)
	}
	if existing > 0 {
		b := make([]byte, existing)
		if _, err = io.ReadFull(w.file, b); err != nil || !bytes.Equal(b, p[:existing]) {
			return 0, errors.New("original partial bytes differ")
		}
	}
	if existing < len(p) {
		n, e := w.file.Write(p[existing:])
		if e != nil {
			return existing + n, e
		}
		if n != len(p)-existing {
			return existing + n, io.ErrShortWrite
		}
	}
	return len(p), nil
}

type recoveryCompareWriter struct{ file *os.File }

func (w recoveryCompareWriter) Write(p []byte) (int, error) {
	b := make([]byte, len(p))
	if _, err := io.ReadFull(w.file, b); err != nil {
		return 0, err
	}
	if !bytes.Equal(p, b) {
		return 0, errors.New("staged native bytes differ")
	}
	return len(p), nil
}

func ExportRecoverySetWithNative(ctx context.Context, bundle, passphraseFile, output string, inputs RecoveryNativeInputs) (RecoverySetReport, error) {
	return exportRecoveryScopeWithNative(ctx, bundle, passphraseFile, output, recoverySetScope, inputs)
}

func verifyRecoveryStagedNative(ctx context.Context, stage, passFile string, m recoverySetManifest, v verifiedSystemBundle) error {
	pass, err := readPrivateSystemRestoreFile(passFile, 258)
	if err != nil {
		return err
	}
	return verifyRecoveryStagedNativePassword(ctx, stage, strings.TrimRight(string(pass), "\r\n"), m, v)
}

func verifyRecoveryStagedNativePassword(ctx context.Context, stage, password string, m recoverySetManifest, v verifiedSystemBundle) error {
	root, err := os.OpenRoot(stage)
	if err != nil {
		return err
	}
	defer root.Close()
	dir, err := openRootPathNoLinks(root, "native-waf", os.O_RDONLY|unix.O_DIRECTORY, 0)
	if len(m.NativeWAF) == 0 {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		if dir != nil {
			dir.Close()
		}
		return errors.New("legacy recovery manifest cannot hide staged native components")
	}
	if err != nil {
		return err
	}
	info, err := dir.Stat()
	if err != nil || privateBackupEntry(info, true) != nil || info.Mode().Perm() != 0700 {
		dir.Close()
		return errors.New("native staging directory ownership or mode invalid")
	}
	entries, err := dir.ReadDir(3)
	err = errors.Join(err, dir.Close())
	if err != nil && !errors.Is(err, io.EOF) || len(entries) != 2 {
		return errors.New("native staging directory contains unexpected or missing entries")
	}
	for _, entry := range entries {
		if entry.Name() != "engine.pwaf" && entry.Name() != "history.pwaflogs.age" {
			return errors.New("native staging entry is not registered")
		}
	}
	sources, err := openRecoveryNativeSources(ctx, RecoveryNativeInputs{Engine: filepath.Join(stage, m.NativeWAF[0].Path), Logs: filepath.Join(stage, m.NativeWAF[1].Path)}, password, v)
	if err != nil {
		return err
	}
	defer closeRecoveryNativeSources(sources)
	for i, source := range sources {
		if source.component != m.NativeWAF[i] {
			return errors.New("staged native component differs from recovery set manifest")
		}
	}
	return nil
}
