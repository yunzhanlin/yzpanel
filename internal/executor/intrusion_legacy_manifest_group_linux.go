//go:build linux

package executor

import (
	"errors"
	"os"
	"os/user"
	"strconv"
	"syscall"
)

// A root:root migration/observer must retain that identity for its new protocol
// records. Older panel executors wrote this one manifest as root:panel 0640.
// Keep the shared private-file validator unchanged: only this fixed legacy
// manifest may use the installed panel group's identity across that boundary.
func (s *Service) readIntrusionManifestBackup(root *os.Root) (fileBackup, error) {
	const leaf = "intrusion-prevention.json"
	path := s.softwareManifestPath("intrusion-prevention")
	info, err := root.Lstat(leaf)
	if errors.Is(err, os.ErrNotExist) || err == nil && hardeningManifestRecordInfo(info) {
		return hardeningReadBackupLimit(root, leaf, path, true, 16<<10)
	}
	bad := errors.New("旧防入侵清单不属于固定 root:panel 私有范围")
	if err != nil {
		return fileBackup{}, err
	}
	owner, ok := info.Sys().(*syscall.Stat_t)
	if os.Geteuid() != 0 || os.Getegid() != 0 || !ok || owner.Uid != 0 || owner.Nlink != 1 || info.Mode() != 0640 || info.Size() < 1 || info.Size() > 16<<10 {
		return fileBackup{}, bad
	}
	group, err := user.LookupGroup("panel")
	if err != nil {
		return fileBackup{}, bad
	}
	gid, err := strconv.ParseUint(group.Gid, 10, 32)
	if err != nil || gid == 0 || uint64(owner.Gid) != gid {
		return fileBackup{}, bad
	}
	// The bounded reader still checks each open/read/named-file and directory
	// identity. Its general-safe-file branch is used only after the exact mode,
	// owner, fixed group and link count above have been positively established.
	file, err := hardeningReadBackupLimit(root, leaf, path, false, 16<<10)
	if err != nil {
		return fileBackup{}, err
	}
	after, err := root.Lstat(leaf)
	if err != nil || !intrusionUpgradeSame(info, after) {
		return fileBackup{}, errors.New("旧防入侵清单读取期间身份改变")
	}
	manifest, err := intrusionJournalManifest(hardeningJournalFromBackup(file))
	if err != nil {
		return fileBackup{}, err
	}
	switch manifest.Version {
	case "1.0", "1.0.0", "1.1":
		return file, nil
	default:
		return fileBackup{}, errors.New("跨主组私有读取仅支持已知旧防入侵清单")
	}
}
