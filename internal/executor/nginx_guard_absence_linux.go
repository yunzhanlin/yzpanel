//go:build linux

package executor

import (
	"errors"
	"local/panel/internal/core"
	"os"
	"path/filepath"
)

// Only an independently armed attempt whose producer never published a guard
// can finish without recovery. Unsafe ancestors, dangling links and any file
// that appears during verification are not interpreted as absence.
func verifiedNginxGuardAbsence(s *Service, dir, id string) error {
	if !core.ValidID(id) {
		return errors.New("Nginx 恢复尝试身份无效")
	}
	if err := s.wafOwnedDirectory(dir, false); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if _, err := os.Lstat(filepath.Join(dir, id+".json")); !errors.Is(err, os.ErrNotExist) {
		return errors.New("Nginx 原恢复记录并非可核实的未发布状态")
	}
	return nil
}
