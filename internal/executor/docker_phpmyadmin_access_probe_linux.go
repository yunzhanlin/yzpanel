//go:build linux

package executor

import (
	"bytes"
	"context"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"
	"local/panel/internal/core"
	"local/panel/internal/runtimecatalog"
)

func phpMyAdminDatabaseReachability(ctx context.Context, projectID, serverID string) string {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	metadata, err := loadPhpMyAdminRelay(projectID)
	if err != nil || metadata.ServerID != serverID {
		return "unavailable"
	}
	manifest, err := readMySQL(serverID)
	if err != nil || !manifest.Ready {
		return "unavailable"
	}
	release, ok := runtimecatalog.Find(manifest.Server.ReleaseID)
	if !ok || release.Family != "mysql" {
		return "unavailable"
	}
	unit := phpMyAdminRelayUnit(projectID, serverID)
	pid, err := phpMyAdminRelayPID(ctx, unit)
	if err != nil || pid <= 1 {
		return "unavailable"
	}
	address := filepath.Join(core.PhpMyAdminSocketDirectory(projectID, serverID), "mysql.sock")
	if !phpMyAdminRelayGreeting(ctx, address, pid, runtimecatalog.MySQLReportedVersion(release.Version)) {
		return "unavailable"
	}
	current, err := phpMyAdminRelayPID(ctx, unit)
	if err != nil || current != pid {
		return "unavailable"
	}
	return "reachable"
}

func phpMyAdminRelayPID(ctx context.Context, unit string) (int, error) {
	out, err := RunCommand(ctx, "/usr/bin/systemctl", "show", unit, "--property=MainPID", "--value")
	if err != nil {
		return 0, err
	}
	return strconv.Atoi(strings.TrimSpace(out))
}

func phpMyAdminRelayGreeting(ctx context.Context, path string, expectedPID int, version string) bool {
	info, err := os.Lstat(path)
	if err != nil || info.Mode().Type() != os.ModeSocket {
		return false
	}
	dialer := net.Dialer{}
	connection, err := dialer.DialContext(ctx, "unix", path)
	if err != nil {
		return false
	}
	defer connection.Close()
	unixConn := connection.(*net.UnixConn)
	raw, err := unixConn.SyscallConn()
	if err != nil {
		return false
	}
	var peer *unix.Ucred
	var lookupErr error
	err = raw.Control(func(fd uintptr) {
		peer, lookupErr = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
	})
	if err != nil || lookupErr != nil || peer == nil || int(peer.Pid) != expectedPID {
		return false
	}
	deadline, ok := ctx.Deadline()
	if !ok || connection.SetReadDeadline(deadline) != nil {
		return false
	}
	return mysqlGreetingMatches(connection, version)
}

// Inspect only the initial server packet. No account data or commands are sent.
func mysqlGreetingMatches(connection io.Reader, version string) bool {
	var header [4]byte
	if _, err := io.ReadFull(connection, header[:]); err != nil || header[3] != 0 {
		return false
	}
	length := int(header[0]) + int(header[1])<<8 + int(header[2])<<16
	if length < 32 || length > 4096 {
		return false
	}
	payload := make([]byte, length)
	if _, err := io.ReadFull(connection, payload); err != nil || payload[0] != 10 {
		return false
	}
	name, rest, ok := bytes.Cut(payload[1:], []byte{0})
	return ok && len(rest) >= 15 && string(name) == version
}
