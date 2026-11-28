//go:build linux

package executor

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"time"
)

// InitializePanelAccess has no caller-selected data or paths and is not exposed
// through HTTP. The installer invokes it before the first gateway migration.
func InitializePanelAccess() error {
	if os.Geteuid() != 0 {
		return errors.New("first entry initialization requires root")
	}
	return gatewayRootService().initializePanelAccess()
}

func (s *Service) initializePanelAccess() error {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	unlock, err := s.lockWebMutationContext(ctx, true)
	if err != nil {
		return err
	}
	defer unlock()
	v, err := s.gatewayCurrentAccess()
	if err != nil {
		return err
	}
	rendered, err := renderPanelAccess(v)
	if err != nil {
		return err
	}
	path := s.systemPath(panelAccessConfig)
	previous, err := gatewayRead(path, 256*1024)
	if err != nil {
		return err
	}
	if string(previous) == rendered {
		return nil
	}
	if len(previous) != 0 || v.HTTPEnabled || v.HTTPSEnabled || v.Revision != 1 {
		return errors.New("first entry is not empty with the original disabled configuration; preserve it")
	}
	mode := s.systemPath(gatewayModePath)
	if _, err = os.Lstat(mode); !errors.Is(err, os.ErrNotExist) {
		return errors.New("gateway already initialized or cannot be inspected")
	}
	main, err := gatewayRead(s.Config.NginxConf, 256*1024)
	if err != nil || strings.Count(string(main), gatewayLegacyInclude) != 1 {
		return errors.New("first website entry is not managed")
	}
	credentialsPath := s.systemPath("/etc/panel/first-login.json")
	credentials, err := gatewayRead(credentialsPath, 4096)
	if err != nil {
		return err
	}
	info, err := os.Lstat(credentialsPath)
	if err != nil || info.Mode().Perm() != 0600 {
		return errors.New("first entry credentials must remain root-private")
	}
	var record struct {
		Entry string `json:"entry"`
	}
	if json.Unmarshal(credentials, &record) != nil || record.Entry != v.HTTPEntry {
		return errors.New("first entry does not match stored credentials")
	}
	owner, err := existingFileOwner(path)
	if err != nil {
		return err
	}
	return atomicWriteWithOwner(path, []byte(rendered), 0640, owner)
}
