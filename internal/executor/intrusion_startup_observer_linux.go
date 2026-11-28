//go:build linux

package executor

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

// Only this attempt's transient observer receives these fixed parents. The
// resident executor and legacy observer keep their original write profile.
// Every directory must already exist safely; never prefix an optional '-'.
func (s *Service) intrusionStartupObserverWritablePaths(g intrusionBackendGuard) ([]string, error) {
	paths := []string{s.Config.SecurityDir}
	if g.Startup == nil {
		return paths, nil
	}
	if !filepath.IsAbs(s.Config.SecurityDir) || filepath.Clean(s.Config.SecurityDir) != s.Config.SecurityDir || strings.ContainsAny(s.Config.SecurityDir, " \\\t\r\n\x00") {
		return nil, errors.New("启动独立恢复记录目录不是固定规范路径")
	}
	for _, leaf := range []string{intrusionStartupLauncher, intrusionStartupDropIn} {
		label := filepath.ToSlash(filepath.Dir(leaf)) + "/"
		found := false
		for _, p := range g.Startup.Before.Pins {
			if p.Label == label && p.Exists {
				found = true
			}
		}
		if !found {
			return nil, errors.New("独立启动恢复父目录缺原BEFORE身份，未临时创建")
		}
	}
	for _, item := range []struct {
		path    string
		private bool
	}{
		{"etc/panel/security-apps", false},
		{"etc/systemd/system/fail2ban.service.d", false},
		{"etc/panel/security-apps/.startup-trash", true},
		{"etc/systemd/system/.panel-intrusion-startup-trash", true},
	} {
		path := s.systemPath("/" + item.path)
		root, err := intrusionBackendProgramParent(path)
		if err != nil {
			return nil, err
		}
		info, err := root.Stat(".")
		root.Close()
		if err != nil || item.private && !hardeningJournalDirectoryInfo(info) {
			return nil, errors.New("独立启动恢复隔离目录不是原私有布局")
		}
		if item.private {
			continue // Already below the fixed launcher parent.
		}
		if item.path == "etc/systemd/system/fail2ban.service.d" {
			// Target and quarantine must be beneath ONE writable bind mount.
			// Separate ReadWritePaths bind mounts return EXDEV even when
			// st_dev is equal. Only this fixed transient recovery receives
			// the common parent; the resident service is unchanged.
			path = filepath.Dir(path)
		}
		if !slices.Contains(paths, path) {
			paths = append(paths, path)
		}
	}
	extra, err := s.intrusionColdFactoryObserverPaths(g)
	if err != nil {
		return nil, err
	}
	for _, path := range extra {
		if !slices.Contains(paths, path) {
			paths = append(paths, path)
		}
	}
	return paths, nil
}

// File retraction is safe only before the backend's first dispatch intent.
// Read the exact original operation without weakening the ordinary reader's
// startup-BEFORE contract. Missing/partial/extra evidence never means empty.
func (s *Service) intrusionStartupNoBackendDispatch(lock *os.File, g intrusionBackendGuard, raw []byte) error {
	if err := s.intrusionBackendGuardIdentity(lock, g, raw); err != nil {
		return err
	}
	if err := s.intrusionStartupBackendDispatchAbsent(g, raw); err != nil {
		return err
	}
	if err := s.intrusionBackendGuardStillCurrent(lock, g, raw); err != nil {
		return err
	}
	return s.intrusionStartupBackendDispatchAbsent(g, raw)
}

func (s *Service) intrusionStartupBackendDispatchAbsent(g intrusionBackendGuard, raw []byte) error {
	root, _, err := s.intrusionBackendOperationRoot(g, false)
	if err != nil {
		return err
	}
	defer root.Close()
	f, err := root.Open(".")
	if err != nil {
		return err
	}
	entries, err := f.ReadDir(2)
	f.Close()
	if err != nil && !errors.Is(err, io.EOF) || len(entries) != 1 || entries[0].Name() != "guard.json" {
		return errors.New("启动文件恢复只允许原后端零派发，原部分或未知步骤保留")
	}
	stored, err := intrusionBackendReadGuard(root, "guard.json")
	if err != nil || !stored.existed || stored.mode != 0600 || !bytes.Equal(stored.data, raw) {
		return errors.New("启动文件恢复缺原完整操作guard")
	}
	return s.intrusionBackendOperationCurrent(root, g)
}

// Called by the already validated/fenced/drained original observer under EX.
// Absence is read through trusted parents; no spec, intent, timestamps or
// service state are fabricated for a never-started file publication.
func (s *Service) retractIntrusionStartupFiles(ctx context.Context, lock *os.File, g intrusionBackendGuard, raw []byte) (bool, error) {
	if g.Startup == nil {
		return false, nil
	}
	if err := s.intrusionStartupProtectionFileRetractionAdmission(ctx, g); err != nil {
		return false, err
	}
	root, err := s.intrusionJournalRoot()
	if err != nil {
		return false, err
	}
	defer root.Close()
	if _, err = root.Lstat(intrusionStartupFileDirectory); errors.Is(err, os.ErrNotExist) {
		if !s.intrusionManifestAnchorCurrent(root) {
			return false, errors.New("启动发布缺失观察祖先改变")
		}
		if _, err = root.Lstat(intrusionStartupFileDirectory); !errors.Is(err, os.ErrNotExist) {
			return false, errors.New("启动发布缺失观察改变")
		}
		return false, nil
	} else if err != nil {
		return false, err
	}
	// A peer can die before capture, with only private gate records. Only
	// require a complete capture when there are actual file records to undo.
	if err := s.intrusionStartupGateRetractionAdmission(ctx, g); err != nil {
		return false, err
	}
	if err := s.intrusionStartupNoBackendDispatch(lock, g, raw); err != nil {
		return false, err
	}
	c, err := s.openIntrusionStartupFileControl(lock, g, raw, false)
	if err != nil {
		return false, err
	}
	defer c.Close()
	definition, _, err := intrusionBackendOpenPrivate(c.root, intrusionStartupDefinitionDirectory, false)
	if err == nil {
		state, readErr := c.readDefinition(definition)
		definition.Close()
		if readErr != nil || state.LoadRaw != nil {
			return false, errors.New("已记录加载意图，必须由独立定义恢复先还原管理器")
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return false, err
	}
	c.boundary = func(ctx context.Context) error {
		if err := s.intrusionStartupNoBackendDispatch(lock, g, raw); err != nil {
			return err
		}
		return c.requireCurrent(ctx)
	}
	if err = c.Retract(ctx); err != nil {
		return false, err
	}
	// A cached files-only receipt is never current native/service health.
	// Explicitly recheck current runtime/projection before reporting success.
	if err = c.boundary(ctx); err != nil {
		return false, err
	}
	return true, nil
}
