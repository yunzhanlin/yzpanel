//go:build linux

package executor

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"local/panel/internal/core"
	"os"
	"os/user"
	"path/filepath"
	"reflect"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

// This proof is written only AFTER logical dump/grant verification and a clean
// stop. It binds the offline physical data, not just configuration or filenames.
type recoverySQLStoppedProof struct {
	Device        uint64            `json:"device"`
	Inode         uint64            `json:"inode"`
	UID           uint32            `json:"uid"`
	GID           uint32            `json:"gid"`
	Mode          uint32            `json:"mode"`
	Entries       int               `json:"entries"`
	Bytes         int64             `json:"bytes"`
	SHA256        string            `json:"sha256"`
	Configuration *coreRecoveryFile `json:"configuration,omitempty"`
}

type recoverySQLTreeEntry struct {
	Path      string `json:"path"`
	Device    uint64 `json:"device"`
	Inode     uint64 `json:"inode"`
	Mode      uint32 `json:"mode"`
	Size      int64  `json:"size"`
	SHA256    string `json:"sha256,omitempty"`
	ChangedNS int64  `json:"changed_ns"`
}

func recoverySQLSourceStopped(v verifiedSystemBundle, unit string, fallback bool) (bool, error) {
	if v.manifest.ServiceState == nil {
		return fallback, nil
	}
	for _, s := range v.manifest.ServiceState.Services {
		if s.Unit != unit {
			continue
		}
		if !s.Present || s.ActiveState != "active" && s.ActiveState != "inactive" {
			return false, errors.New("authenticated SQL service intent is not reconstructible")
		}
		return s.ActiveState == "inactive", nil
	}
	return false, errors.New("authenticated SQL service intent is missing")
}

func recoveryMySQLSourceStopped(p recoveryMySQLPlan, s core.DatabaseServer) bool {
	if stopped, ok := p.Stopped[s.ID]; ok {
		return stopped
	}
	return s.Status == "stopped"
}

func requireRecoverySQLStopped(ctx context.Context, unit string) error {
	if !regexp.MustCompile(`^panel-(mysql|mariadb)@[a-f0-9]{32}\.service$`).MatchString(unit) {
		return errors.New("invalid stopped SQL unit")
	}
	raw, e := RunCommand(ctx, "/usr/bin/systemctl", "show", unit, "-p", "LoadState", "-p", "ActiveState", "-p", "MainPID", "-p", "ControlPID")
	fields := map[string]string{}
	for _, line := range strings.Split(raw, "\n") {
		k, v, ok := strings.Cut(line, "=")
		if ok {
			fields[k] = v
		}
	}
	if e != nil || fields["LoadState"] != "loaded" && fields["LoadState"] != "masked" || fields["ActiveState"] != "inactive" || fields["MainPID"] != "0" || fields["ControlPID"] != "0" {
		return errors.New("SQL must remain fully stopped for offline recovery verification")
	}
	return nil
}

func recoverySQLTreeProof(ctx context.Context, path string, uid, gid uint32) (recoverySQLStoppedProof, error) {
	var out recoverySQLStoppedProof
	d, e := coreRecoveryOpenDirectory(path)
	if e != nil {
		return out, e
	}
	defer d.Close()
	var before, after unix.Stat_t
	if unix.Fstat(int(d.Fd()), &before) != nil || before.Uid != uid || before.Gid != gid || before.Mode&0022 != 0 {
		return out, errors.New("offline SQL data root ownership differs")
	}
	r, e := os.OpenRoot("/proc/self/fd/" + strconv.Itoa(int(d.Fd())))
	if e != nil {
		return out, e
	}
	defer r.Close()
	items := []recoverySQLTreeEntry{}
	err := fs.WalkDir(r.FS(), ".", func(name string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if e := ctx.Err(); e != nil {
			return e
		}
		if len(items) >= 100000 || entry.Type()&os.ModeSymlink != 0 {
			return errors.New("offline SQL tree is linked or exceeds entry bounds")
		}
		f, e := openRootPathNoLinks(r, name, os.O_RDONLY|unix.O_NONBLOCK, 0)
		if e != nil {
			return e
		}
		defer f.Close()
		var a, b unix.Stat_t
		if unix.Fstat(int(f.Fd()), &a) != nil || a.Uid != uid || a.Gid != gid || a.Mode&0022 != 0 || a.Mode&unix.S_IFMT != unix.S_IFDIR && (a.Mode&unix.S_IFMT != unix.S_IFREG || a.Nlink != 1) {
			return errors.New("offline SQL tree has foreign ownership, links or file types")
		}
		item := recoverySQLTreeEntry{Path: name, Device: uint64(a.Dev), Inode: a.Ino, Mode: a.Mode, ChangedNS: a.Ctim.Sec*1e9 + a.Ctim.Nsec}
		if a.Mode&unix.S_IFMT == unix.S_IFREG {
			if a.Size < 0 || a.Size > core.RecoveryImportMax-out.Bytes {
				return errors.New("offline SQL data exceeds collection bounds")
			}
			h := sha256.New()
			n, e := io.Copy(h, &contextReader{ctx: ctx, r: io.LimitReader(f, a.Size+1)})
			if e != nil {
				return e
			}
			if n != a.Size {
				return errors.New("offline SQL file length changed")
			}
			item.Size = n
			item.SHA256 = hex.EncodeToString(h.Sum(nil))
			out.Bytes += n
		}
		if unix.Fstat(int(f.Fd()), &b) != nil || !sameRecoveryStageSource(a, b) {
			return errors.New("offline SQL data changed during hashing")
		}
		items = append(items, item)
		return nil
	})
	if err != nil {
		return out, err
	}
	if unix.Fstat(int(d.Fd()), &after) != nil || !sameRecoveryStageSource(before, after) {
		return out, errors.New("offline SQL directory changed during verification")
	}
	named, e := coreRecoveryOpenDirectory(path)
	if e != nil {
		return out, e
	}
	var st unix.Stat_t
	e = unix.Fstat(int(named.Fd()), &st)
	named.Close()
	if e != nil || !sameRecoveryStageSource(after, st) {
		return out, errors.New("offline SQL root identity changed")
	}
	sort.Slice(items, func(i, j int) bool { return items[i].Path < items[j].Path })
	raw, e := json.Marshal(items)
	if e != nil {
		return out, e
	}
	sum := sha256.Sum256(raw)
	out.Device = uint64(before.Dev)
	out.Inode = before.Ino
	out.UID = uid
	out.GID = gid
	out.Mode = before.Mode
	out.Entries = len(items)
	out.SHA256 = hex.EncodeToString(sum[:])
	return out, nil
}

func captureRecoverySQLStopped(ctx context.Context, unit, path, account string) (*recoverySQLStoppedProof, error) {
	if e := requireRecoverySQLStopped(ctx, unit); e != nil {
		return nil, e
	}
	u, e := user.Lookup(account)
	if e != nil {
		return nil, e
	}
	uid, e := strconv.ParseUint(u.Uid, 10, 32)
	if e != nil {
		return nil, e
	}
	gid, e := strconv.ParseUint(u.Gid, 10, 32)
	if e != nil {
		return nil, e
	}
	p, e := recoverySQLTreeProof(ctx, path, uint32(uid), uint32(gid))
	if e != nil {
		return nil, e
	}
	parts := regexp.MustCompile(`^panel-(mysql|mariadb)@([a-f0-9]{32})\.service$`).FindStringSubmatch(unit)
	config := mysqlConfig(parts[2])
	if parts[1] == "mariadb" {
		config = mariadbConfig(parts[2])
	}
	file, e := recoveryStoppedSQLConfigFile(filepath.Join(config, "my.cnf"))
	if e != nil {
		return nil, e
	}
	p.Configuration = &file
	if e = requireRecoverySQLStopped(ctx, unit); e != nil {
		return nil, e
	}
	return &p, nil
}

func verifyRecoverySQLStopped(ctx context.Context, unit, path, account string, want *recoverySQLStoppedProof) error {
	if want == nil || want.Entries < 1 || !wafLogDigestValid(want.SHA256) || want.Configuration == nil {
		return errors.New("original stopped SQL data proof is missing")
	}
	got, e := captureRecoverySQLStopped(ctx, unit, path, account)
	if e != nil {
		return e
	}
	if !reflect.DeepEqual(got, want) {
		return errors.New("stopped SQL data or identity changed; refusing start or overwrite")
	}
	return nil
}

func recoveryStoppedSQLConfigFile(path string) (coreRecoveryFile, error) {
	var out coreRecoveryFile
	parent, e := coreRecoveryOpenDirectory(filepath.Dir(path))
	if e != nil {
		return out, e
	}
	defer parent.Close()
	fd, e := unix.Openat(int(parent.Fd()), filepath.Base(path), unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if e != nil {
		return out, e
	}
	f := os.NewFile(uintptr(fd), "stopped-sql-config")
	defer f.Close()
	var a, b, named unix.Stat_t
	if unix.Fstat(fd, &a) != nil || a.Mode&unix.S_IFMT != unix.S_IFREG || a.Uid != 0 || a.Nlink != 1 || a.Mode&0022 != 0 || a.Size < 1 || a.Size > 256<<10 {
		return out, errors.New("stopped SQL configuration ownership, type or size differs")
	}
	h := sha256.New()
	n, e := io.Copy(h, io.LimitReader(f, a.Size+1))
	if e != nil {
		return out, e
	}
	if n != a.Size || unix.Fstat(fd, &b) != nil || unix.Fstatat(int(parent.Fd()), filepath.Base(path), &named, unix.AT_SYMLINK_NOFOLLOW) != nil || !sameRecoveryStageSource(a, b) || !sameRecoveryStageSource(b, named) {
		return out, errors.New("stopped SQL configuration changed during hashing")
	}
	return coreRecoveryFile{Device: uint64(a.Dev), Inode: a.Ino, Mode: a.Mode & 07777, UID: a.Uid, GID: a.Gid, Size: a.Size, SHA256: hex.EncodeToString(h.Sum(nil))}, nil
}
