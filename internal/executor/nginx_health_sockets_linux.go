//go:build linux

package executor

import (
	"bufio"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

func clearStaleNginxHealthSockets() error {
	const path = "/run/panel-nginx"
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if !info.IsDir() || info.Mode().Perm()&0022 != 0 || !nginxHealthSocketOwned(info) {
		return errors.New("受管 Nginx 健康探针目录身份异常")
	}
	root, err := os.OpenRoot(path)
	if err != nil {
		return err
	}
	defer root.Close()
	visible, err := root.Stat(".")
	if err != nil || !os.SameFile(info, visible) || info.Mode() != visible.Mode() || !nginxHealthSocketOwned(visible) {
		return errors.New("受管 Nginx 健康探针目录在核对期间变化")
	}
	var problems []error
	for _, name := range []string{"statistics-log-health.sock", "analytics-ready.sock", "analytics-html-health.sock"} {
		if err := clearStaleNginxHealthSocket(root, name); err != nil {
			problems = append(problems, fmt.Errorf("%s: %w", name, err))
		}
	}
	return errors.Join(problems...)
}

func nginxHealthSocketOwned(info os.FileInfo) bool {
	owner, ok := info.Sys().(*syscall.Stat_t)
	return ok && owner.Uid == uint32(os.Geteuid())
}

func clearStaleNginxHealthSocket(root *os.Root, name string) error {
	info, err := root.Lstat(name)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || info.Mode()&os.ModeSocket == 0 || !nginxHealthSocketOwned(info) || stat.Nlink != 1 {
		return nil
	}
	path := filepath.Join(root.Name(), name)
	if registered, err := nginxHealthSocketRegistered(path); err != nil || registered {
		return err
	}
	conn, err := net.DialTimeout("unix", path, 500*time.Millisecond)
	if err == nil {
		conn.Close()
		return nil
	}
	if !errors.Is(err, syscall.ECONNREFUSED) {
		return err
	}
	// A bound but not yet listening endpoint also refuses a connection.
	if registered, err := nginxHealthSocketRegistered(path); err != nil || registered {
		return err
	}
	current, err := root.Lstat(name)
	if err != nil {
		return err
	}
	currentStat, ok := current.Sys().(*syscall.Stat_t)
	if !ok || !os.SameFile(info, current) || current.Mode() != info.Mode() ||
		!nginxHealthSocketOwned(current) || currentStat.Nlink != 1 || currentStat.Ctim != stat.Ctim {
		return errors.New("受管套接字在核对期间变化")
	}
	return root.Remove(name)
}

func nginxHealthSocketRegistered(path string) (bool, error) {
	f, err := os.Open("/proc/net/unix")
	if err != nil {
		return false, err
	}
	defer f.Close()
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) >= 8 && fields[7] == path {
			return true, nil
		}
	}
	return false, scanner.Err()
}
