//go:build linux

package executor

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"local/panel/internal/core"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"
)

const recoveryActivePath = "/var/lib/panel-executor/recovery-active"

type recoveryActiveReceipt struct {
	Format         string `json:"format"`
	ImportID       string `json:"import_id"`
	SnapshotSHA256 string `json:"snapshot_sha256"`
}

// A live handle may remove only the exact marker it opened. Closing or process
// death deliberately leaves the marker: systemd must keep Core closed until an
// authenticated continuation has verified and handed off the restored data.
type recoveryActiveGuard struct {
	parent, file *os.File
	raw          []byte
	identity     unix.Stat_t
}

func (g *recoveryActiveGuard) close() {
	if g.file != nil {
		g.file.Close()
	}
	if g.parent != nil {
		g.parent.Close()
	}
}

func (s *Service) armRecoveryActiveGuard(id, snapshot string) (g *recoveryActiveGuard, err error) {
	if os.Geteuid() != 0 || !core.ValidID(id) || !wafLogDigestValid(snapshot) {
		return nil, errors.New("invalid recovery startup guard")
	}
	p := s.systemPath(recoveryActivePath)
	root, err := os.OpenRoot("/")
	if err != nil {
		return nil, err
	}
	defer root.Close()
	parent, err := openRootPathNoLinks(root, strings.TrimPrefix(filepath.Dir(p), "/"), os.O_RDONLY|unix.O_DIRECTORY, 0)
	if err != nil {
		return nil, err
	}
	g = &recoveryActiveGuard{parent: parent}
	defer func() {
		if err != nil {
			g.close()
			g = nil
		}
	}()
	var st unix.Stat_t
	if err = unix.Fstat(int(parent.Fd()), &st); err != nil || st.Uid != 0 || st.Mode&0022 != 0 {
		return g, errors.New("unsafe recovery startup guard parent")
	}
	want := recoveryActiveReceipt{"panel-recovery-active-v1", id, snapshot}
	raw, _ := json.Marshal(want)
	fd, e := unix.Openat(int(parent.Fd()), filepath.Base(p), unix.O_RDWR|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0600)
	if e == nil {
		g.file = os.NewFile(uintptr(fd), "recovery startup guard")
		if _, err = g.file.Write(raw); err == nil {
			err = g.file.Sync()
		}
		if err == nil {
			err = parent.Sync()
		}
		// A torn creation is retained as a fail-closed marker.
		if err != nil {
			return g, err
		}
	} else if errors.Is(e, unix.EEXIST) {
		fd, err = unix.Openat(int(parent.Fd()), filepath.Base(p), unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
		if err != nil {
			return g, err
		}
		g.file = os.NewFile(uintptr(fd), "existing recovery startup guard")
	} else {
		return g, e
	}
	if err = unix.Fstat(int(g.file.Fd()), &g.identity); err != nil {
		return g, err
	}
	if g.identity.Mode&unix.S_IFMT != unix.S_IFREG || g.identity.Mode&07777 != 0600 || g.identity.Uid != 0 || g.identity.Nlink != 1 || g.identity.Size < 1 || g.identity.Size > 1024 {
		return g, errors.New("unsafe recovery startup marker; retained")
	}
	if _, err = g.file.Seek(0, 0); err != nil {
		return g, err
	}
	g.raw, err = io.ReadAll(io.LimitReader(g.file, 1025))
	if err != nil {
		return g, err
	}
	var have recoveryActiveReceipt
	d := json.NewDecoder(bytes.NewReader(g.raw))
	d.DisallowUnknownFields()
	if validateWAFRotationJSONShape(g.raw) != nil || d.Decode(&have) != nil || d.Decode(new(any)) != io.EOF || have != want {
		return g, errors.New("startup marker belongs to another or incomplete recovery; retained")
	}
	return g, g.unchanged()
}

func (g *recoveryActiveGuard) unchanged() error {
	var named, held unix.Stat_t
	if unix.Fstat(int(g.file.Fd()), &held) != nil || unix.Fstatat(int(g.parent.Fd()), "recovery-active", &named, unix.AT_SYMLINK_NOFOLLOW) != nil || !sameRecoveryStageSource(g.identity, held) || !sameRecoveryStageSource(held, named) {
		return errors.New("recovery startup marker changed; retained")
	}
	buf := make([]byte, len(g.raw)+1)
	n, e := g.file.ReadAt(buf, 0)
	if e != nil && e != io.EOF || n != len(g.raw) || !bytes.Equal(buf[:n], g.raw) {
		return errors.New("recovery startup marker contents changed; retained")
	}
	return nil
}

func (g *recoveryActiveGuard) clear() error {
	if err := g.unchanged(); err != nil {
		return err
	}
	if err := unix.Unlinkat(int(g.parent.Fd()), "recovery-active", 0); err != nil {
		return err
	}
	return g.parent.Sync()
}
