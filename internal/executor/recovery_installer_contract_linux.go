//go:build linux

package executor

import (
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"
)

const recoveryInstallerCoreDropIn = "[Unit]\nConditionPathExists=!/var/lib/panel-installer/writing\n[Service]\nEnvironmentFile=-/var/lib/panel-installer/core-staging.env\n"

// Accept only our exact additional installer barrier. Its referenced state
// must be absent before recovery, and arbitrary /etc or /run overrides remain
// forbidden. Return the effective DropInPaths value expected from systemd.
func verifyRecoveryInstallerContract(systemRoot, unit string) (string, error) {
	r, e := os.OpenRoot(systemRoot)
	if e != nil {
		return "", e
	}
	defer r.Close()
	for _, name := range []string{"writing", "core-staging.env", "website.json", "first.json"} {
		if _, e = r.Lstat("var/lib/panel-installer/" + name); e == nil || !errors.Is(e, os.ErrNotExist) {
			return "", errors.New("unfinished installer state blocks collection recovery")
		}
	}
	want := ""
	for _, base := range []string{"etc/systemd/system", "run/systemd/system"} {
		path := filepath.Join(base, unit+".d")
		d, e := openRootPathNoLinks(r, path, os.O_RDONLY|unix.O_DIRECTORY, 0)
		if errors.Is(e, os.ErrNotExist) {
			continue
		}
		if e != nil {
			return "", e
		}
		var st unix.Stat_t
		if unix.Fstat(int(d.Fd()), &st) != nil || st.Uid != 0 || st.Mode&0022 != 0 {
			d.Close()
			return "", errors.New("foreign recovery unit override directory")
		}
		entries, e := d.ReadDir(3)
		d.Close()
		if e != nil && e != io.EOF {
			return "", e
		}
		if len(entries) > 1 {
			return "", errors.New("foreign recovery unit overrides")
		}
		for _, entry := range entries {
			if base != "etc/systemd/system" || unit != "panel.service" || entry.Name() != "00-yunzhan-installer.conf" || entry.IsDir() {
				return "", errors.New("foreign Core/progress unit override blocks recovery")
			}
			name := filepath.Join(path, entry.Name())
			f, e := openRootPathNoLinks(r, name, os.O_RDONLY|unix.O_NONBLOCK, 0)
			if e != nil {
				return "", e
			}
			var before, after unix.Stat_t
			e = unix.Fstat(int(f.Fd()), &before)
			if e != nil || before.Mode&unix.S_IFMT != unix.S_IFREG || before.Uid != 0 || before.Nlink != 1 || before.Mode&0022 != 0 || before.Size != int64(len(recoveryInstallerCoreDropIn)) {
				f.Close()
				return "", errors.New("unsafe installer Core barrier")
			}
			data, e := io.ReadAll(io.LimitReader(f, int64(len(recoveryInstallerCoreDropIn))+1))
			e = errors.Join(e, unix.Fstat(int(f.Fd()), &after), f.Close())
			if e != nil || !sameRecoveryStageSource(before, after) || !bytes.Equal(data, []byte(recoveryInstallerCoreDropIn)) {
				return "", errors.New("installer Core barrier bytes changed")
			}
			want = "/" + name
		}
	}
	return want, nil
}
