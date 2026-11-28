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
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

func extractRecoveryWebZIP(ctx context.Context, p recoveryWebZIP, anchor *os.File, uid, gid int) error {
	return extractRecoveryWebZIPCheckpoint(ctx, p, anchor, uid, gid, nil)
}

// Anonymous temporary files make interrupted writes disappear in the kernel.
// Published complete entries can be verified and reused on a later invocation.
func extractRecoveryWebZIPCheckpoint(ctx context.Context, p recoveryWebZIP, anchor *os.File, uid, gid int, checkpoint func(string) error) error {
	root, err := os.OpenRoot("/proc/self/fd/" + strconv.Itoa(int(anchor.Fd())))
	if err != nil {
		return err
	}
	defer root.Close()
	step := func(name string) error {
		if checkpoint != nil {
			return checkpoint(name)
		}
		return nil
	}
	allowed := map[string]bool{".": true}
	dirs := []string{}
	for name := range p.Directories {
		allowed[name] = true
		if name != "." {
			dirs = append(dirs, name)
		}
	}
	for _, z := range p.Reader.File {
		allowed[strings.TrimSuffix(strings.TrimPrefix(z.Name, "public/"), "/")] = true
	}
	if err = fs.WalkDir(root.FS(), ".", func(name string, _ fs.DirEntry, e error) error {
		if e != nil {
			return e
		}
		if !allowed[name] {
			return errors.New("partial website stage contains an unknown entry")
		}
		return nil
	}); err != nil {
		return err
	}
	sort.Slice(dirs, func(i, j int) bool {
		a, b := strings.Count(dirs[i], "/"), strings.Count(dirs[j], "/")
		if a != b {
			return a < b
		}
		return dirs[i] < dirs[j]
	})
	for _, name := range dirs {
		if err = ctx.Err(); err != nil {
			return err
		}
		if err = mkdirRootPathNoLinks(root, name, 0700); err != nil && !errors.Is(err, os.ErrExist) {
			return err
		}
		f, e := openRootPathNoLinks(root, name, os.O_RDONLY|unix.O_DIRECTORY, 0)
		if e != nil {
			return e
		}
		var st unix.Stat_t
		e = unix.Fstat(int(f.Fd()), &st)
		f.Close()
		if e != nil {
			return e
		}
		initial := st.Uid == 0 && st.Mode&07777 == 0700
		complete := st.Uid == uint32(uid) && st.Gid == uint32(gid) && st.Mode&07777 == uint32(p.Directories[name].Perm())
		if !initial && !complete {
			return errors.New("partial website directory ownership differs")
		}
	}
	for _, z := range p.Reader.File {
		if err = ctx.Err(); err != nil {
			return err
		}
		if z.Mode().IsDir() {
			continue
		}
		name := strings.TrimPrefix(z.Name, "public/")
		mode := z.Mode().Perm() & 0755
		in, e := z.Open()
		if e != nil {
			return e
		}
		existing, e := openRootPathNoLinks(root, name, os.O_RDONLY, 0)
		if e == nil {
			var before, after unix.Stat_t
			e = unix.Fstat(int(existing.Fd()), &before)
			if e == nil && (before.Mode&unix.S_IFMT != unix.S_IFREG || before.Nlink != 1 || before.Uid != uint32(uid) || before.Gid != uint32(gid) || before.Mode&07777 != uint32(mode.Perm()) || before.Size != int64(z.UncompressedSize64)) {
				e = errors.New("partial website file ownership or length differs")
			}
			want, got := sha256.New(), sha256.New()
			if e == nil {
				_, e = io.Copy(want, &contextReader{ctx: ctx, r: io.LimitReader(in, int64(z.UncompressedSize64)+1)})
			}
			if e == nil {
				_, e = io.Copy(got, &contextReader{ctx: ctx, r: io.LimitReader(existing, int64(z.UncompressedSize64)+1)})
			}
			if e == nil {
				e = unix.Fstat(int(existing.Fd()), &after)
			}
			e = errors.Join(e, in.Close(), existing.Close())
			if e != nil {
				return e
			}
			if !sameRecoveryStageSource(before, after) || hex.EncodeToString(want.Sum(nil)) != hex.EncodeToString(got.Sum(nil)) {
				return errors.New("partial website content changed; preserve it")
			}
			continue
		}
		if !errors.Is(e, os.ErrNotExist) {
			in.Close()
			return e
		}
		parent, e := openRootPathNoLinks(root, filepath.Dir(name), os.O_RDONLY|unix.O_DIRECTORY, 0)
		if e != nil {
			in.Close()
			return e
		}
		fd, e := unix.Openat(int(parent.Fd()), ".", unix.O_RDWR|unix.O_TMPFILE|unix.O_CLOEXEC, 0600)
		if e != nil {
			in.Close()
			parent.Close()
			return e
		}
		out := os.NewFile(uintptr(fd), "anonymous-recovery-file")
		n, e := io.Copy(out, &contextReader{ctx: ctx, r: io.LimitReader(in, int64(z.UncompressedSize64)+1)})
		e = errors.Join(e, in.Close())
		if e == nil && n != int64(z.UncompressedSize64) {
			e = errors.New("website entry length differs")
		}
		if e == nil {
			e = out.Chown(uid, gid)
		}
		if e == nil {
			e = out.Chmod(mode)
		}
		if e == nil {
			e = out.Sync()
		}
		if e == nil {
			e = step("before-file-publication")
		}
		if e == nil {
			e = unix.Linkat(fd, "", int(parent.Fd()), filepath.Base(name), unix.AT_EMPTY_PATH)
		}
		if e == nil {
			e = parent.Sync()
		}
		if e == nil {
			e = step("after-file-publication")
		}
		e = errors.Join(e, out.Close(), parent.Close())
		if e != nil {
			return e
		}
	}
	for i := len(dirs) - 1; i >= 0; i-- {
		f, e := openRootPathNoLinks(root, dirs[i], os.O_RDONLY|unix.O_DIRECTORY, 0)
		if e != nil {
			return e
		}
		e = f.Chown(uid, gid)
		if e == nil {
			e = f.Chmod(p.Directories[dirs[i]])
		}
		if e == nil {
			e = f.Sync()
		}
		e = errors.Join(e, f.Close())
		if e != nil {
			return e
		}
	}
	if err = step("before-directory-publication"); err != nil {
		return err
	}
	if err = anchor.Chown(uid, gid); err != nil {
		return err
	}
	if err = anchor.Chmod(0750); err != nil {
		return err
	}
	return anchor.Sync()
}

type recoveryWebFileDigest struct {
	Path      string `json:"path"`
	Mode      uint32 `json:"mode"`
	Directory bool   `json:"directory"`
	Size      int64  `json:"size"`
	SHA256    string `json:"sha256,omitempty"`
}

func recoveryWebTreeDigest(ctx context.Context, root *os.Root, uid, gid uint32) (string, error) {
	list := []recoveryWebFileDigest{}
	var total int64
	err := fs.WalkDir(root.FS(), ".", func(name string, entry fs.DirEntry, e error) error {
		if e != nil {
			return e
		}
		if e = ctx.Err(); e != nil {
			return e
		}
		if len(list) > 100000 {
			return errors.New("website recovery tree has too many entries")
		}
		f, e := openRootPathNoLinks(root, name, os.O_RDONLY, 0)
		if e != nil {
			return e
		}
		defer f.Close()
		var before, after unix.Stat_t
		if e = unix.Fstat(int(f.Fd()), &before); e != nil {
			return e
		}
		directory := before.Mode&unix.S_IFMT == unix.S_IFDIR
		if !directory && before.Mode&unix.S_IFMT != unix.S_IFREG || before.Uid != uid || before.Gid != gid || before.Mode&0022 != 0 || !directory && before.Nlink != 1 {
			return errors.New("website recovery tree ownership/type differs")
		}
		item := recoveryWebFileDigest{Path: name, Mode: before.Mode & 0777, Directory: directory}
		if !directory {
			if before.Size < 0 || before.Size > 2*1024*1024*1024-total {
				return errors.New("website recovery tree length exceeds limit")
			}
			total += before.Size
			h := sha256.New()
			n, e := io.Copy(h, &contextReader{ctx: ctx, r: io.LimitReader(f, before.Size+1)})
			if e != nil {
				return e
			}
			if n != before.Size {
				return errors.New("website recovery file changed length")
			}
			item.Size = n
			item.SHA256 = hex.EncodeToString(h.Sum(nil))
		}
		if e = unix.Fstat(int(f.Fd()), &after); e != nil {
			return e
		}
		if !sameRecoveryStageSource(before, after) {
			return errors.New("website recovery tree changed during verification")
		}
		if name != "." {
			list = append(list, item)
		}
		return nil
	})
	if err != nil {
		return "", err
	}
	sort.Slice(list, func(i, j int) bool { return list[i].Path < list[j].Path })
	raw, err := json.Marshal(list)
	if err != nil {
		return "", err
	}
	h := sha256.Sum256(raw)
	return hex.EncodeToString(h[:]), nil
}

func recoveryWebNewConfig(name string, data []byte, mode os.FileMode) error {
	return recoveryWebNewConfigAt("/etc/panel", name, data, mode)
}

func recoveryWebNewConfigAt(directory, name string, data []byte, mode os.FileMode) error {
	if !regexp.MustCompile(`^etc/panel/certificates/[a-f0-9]{32}/(chain.pem|key.pem|manifest.json)$`).MatchString(name) && name != "etc/panel/nginx/active.json" {
		return errors.New("configuration is outside website recovery scope")
	}
	root, err := os.OpenRoot(directory)
	if err != nil {
		return err
	}
	defer root.Close()
	rel := strings.TrimPrefix(name, "etc/panel/")
	parts := strings.Split(filepath.Dir(rel), string(filepath.Separator))
	for i := range parts {
		parent := filepath.Join(parts[:i+1]...)
		f, e := openRootPathNoLinks(root, parent, os.O_RDONLY|unix.O_DIRECTORY, 0)
		if errors.Is(e, os.ErrNotExist) {
			if e = mkdirRootPathNoLinks(root, parent, 0700); e != nil {
				return e
			}
			f, e = openRootPathNoLinks(root, parent, os.O_RDONLY|unix.O_DIRECTORY, 0)
		}
		if e != nil {
			return e
		}
		var st unix.Stat_t
		e = unix.Fstat(int(f.Fd()), &st)
		e = errors.Join(e, f.Close())
		if e != nil {
			return e
		}
		if st.Uid != 0 || st.Mode&0022 != 0 {
			return errors.New("unsafe website configuration parent")
		}
	}
	if f, e := openRootPathNoLinks(root, rel, os.O_RDONLY, 0); e == nil {
		var before, after unix.Stat_t
		e = unix.Fstat(int(f.Fd()), &before)
		if e == nil && (before.Mode&unix.S_IFMT != unix.S_IFREG || before.Nlink != 1 || before.Uid != 0 || before.Gid != 0 || before.Mode&07777 != uint32(mode.Perm()) || before.Size != int64(len(data))) {
			e = errors.New("existing website recovery configuration ownership or length differs")
		}
		var old []byte
		if e == nil {
			old, e = io.ReadAll(io.LimitReader(f, 64*1024+1))
		}
		if e == nil {
			e = unix.Fstat(int(f.Fd()), &after)
		}
		e = errors.Join(e, f.Close())
		if e != nil {
			return e
		}
		if string(old) != string(data) || !sameRecoveryStageSource(before, after) {
			return errors.New("existing website recovery configuration differs; preserve it")
		}
		return nil
	} else if !errors.Is(e, os.ErrNotExist) {
		return e
	}
	f, err := openRootPathNoLinks(root, rel, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	_, err = f.Write(data)
	if err == nil {
		err = f.Chmod(mode)
	}
	if err == nil {
		err = f.Sync()
	}
	err = errors.Join(err, f.Close())
	if err != nil {
		return err
	}
	parent, err := openRootPathNoLinks(root, filepath.Dir(rel), os.O_RDONLY|unix.O_DIRECTORY, 0)
	if err != nil {
		return err
	}
	defer parent.Close()
	return parent.Sync()
}
