//go:build linux

package executor

import (
	"errors"
	"os"

	"golang.org/x/sys/unix"

	"local/panel/internal/core"
)

type siteRestoreDirectoryID struct {
	Device uint64 `json:"device"`
	Inode  uint64 `json:"inode"`
}

type siteRestoreExchange struct {
	Original   siteRestoreDirectoryID `json:"original"`
	Staged     siteRestoreDirectoryID `json:"staged"`
	RequestSHA string                 `json:"request_sha256"`
}

func (x siteRestoreExchange) matches(request core.SiteRestoreRequest, state string) bool {
	if x.Original.Inode == 0 || x.RequestSHA != core.SiteRestoreRequestSHA(request) {
		return false
	}
	if state == "staging" {
		return x.Staged == (siteRestoreDirectoryID{})
	}
	return x.Staged.Inode != 0 && x.Original != x.Staged && x.Original.Device == x.Staged.Device
}

func siteRestoreDirectory(root *os.Root, path string) (siteRestoreDirectoryID, error) {
	f, err := openRootPathNoLinks(root, path, os.O_RDONLY|unix.O_DIRECTORY, 0)
	if errors.Is(err, os.ErrNotExist) {
		return siteRestoreDirectoryID{}, nil
	}
	if err != nil {
		return siteRestoreDirectoryID{}, err
	}
	defer f.Close()
	var st unix.Stat_t
	if err = unix.Fstat(int(f.Fd()), &st); err != nil {
		return siteRestoreDirectoryID{}, err
	}
	return siteRestoreDirectoryID{Device: uint64(st.Dev), Inode: st.Ino}, nil
}

func syncSiteRestoreDirectories(root *os.Root, directory string) error {
	for _, path := range []string{directory, filePrivate + "/site-restores", filePrivate, "."} {
		f, err := openRootPathNoLinks(root, path, os.O_RDONLY|unix.O_DIRECTORY, 0)
		if err != nil {
			return err
		}
		err = f.Sync()
		f.Close()
		if err != nil {
			return err
		}
	}
	return nil
}

func exchangeSiteRestorePair(root *os.Root, directory, candidate string) error {
	site, err := openRootPathNoLinks(root, ".", os.O_RDONLY|unix.O_DIRECTORY, 0)
	if err != nil {
		return err
	}
	defer site.Close()
	work, err := openRootPathNoLinks(root, directory, os.O_RDONLY|unix.O_DIRECTORY, 0)
	if err != nil {
		return err
	}
	defer work.Close()
	return unix.Renameat2(int(site.Fd()), "public", int(work.Fd()), candidate, unix.RENAME_EXCHANGE)
}

// The caller has already published the exact intent. Inode placement identifies
// an exchange that reached the kernel before its producer could finish.
func exchangeSiteRestoreDirectories(root *os.Root, directory, candidate, retained, unused string, original, target siteRestoreDirectoryID) error {
	readLayout := func() ([4]siteRestoreDirectoryID, error) {
		var layout [4]siteRestoreDirectoryID
		for i, path := range []string{"public", directory + "/" + candidate, directory + "/" + retained, directory + "/" + unused} {
			id, err := siteRestoreDirectory(root, path)
			if err != nil {
				return layout, err
			}
			layout[i] = id
		}
		return layout, nil
	}
	layout, err := readLayout()
	if err != nil {
		return err
	}
	exchanged := [4]siteRestoreDirectoryID{target, original}
	retainedLayout := [4]siteRestoreDirectoryID{target, {}, original}
	if layout == ([4]siteRestoreDirectoryID{original, target}) {
		if err = exchangeSiteRestorePair(root, directory, candidate); err != nil {
			return err
		}
		if err = syncSiteRestoreDirectories(root, directory); err != nil {
			return err
		}
		layout, err = readLayout()
		if err != nil {
			return err
		}
		if layout != exchanged {
			return errors.New("网站目录交换结果与原任务不一致")
		}
	}
	if layout == exchanged {
		if err = renameNoReplace(root, directory+"/"+candidate, directory+"/"+retained); err != nil {
			return err
		}
		layout, err = readLayout()
		if err != nil {
			return err
		}
	}
	if layout != retainedLayout {
		return errors.New("网站目录与原恢复记录不一致，保留现场")
	}
	return syncSiteRestoreDirectories(root, directory)
}

// Older receipts used two moves. Accept only the known layouts and seal the
// observed directories before using the exchange protocol for any rollback.
func resumeLegacySiteRestore(root *os.Root, directory, path string, request core.SiteRestoreRequest, receipt siteRestoreReceipt) (siteRestoreReceipt, error) {
	var public, staged, previous, failed siteRestoreDirectoryID
	for name, dest := range map[string]*siteRestoreDirectoryID{
		"public": &public, directory + "/new": &staged, directory + "/previous": &previous, directory + "/failed": &failed,
	} {
		id, err := siteRestoreDirectory(root, name)
		if err != nil {
			return receipt, err
		}
		*dest = id
	}
	invalid := errors.New("旧网站恢复目录状态无法安全判定")
	if receipt.Exchange != nil || failed.Inode != 0 {
		return receipt, invalid
	}
	if public.Inode == 0 && staged.Inode != 0 && previous.Inode != 0 {
		if err := renameNoReplace(root, directory+"/new", "public"); err != nil {
			return receipt, err
		}
		public, staged = staged, siteRestoreDirectoryID{}
	}
	switch {
	case public.Inode != 0 && staged.Inode != 0 && previous.Inode == 0 && receipt.State == "prepared":
		receipt.Exchange = &siteRestoreExchange{Original: public, Staged: staged, RequestSHA: core.SiteRestoreRequestSHA(request)}
	case public.Inode != 0 && staged.Inode == 0 && previous.Inode != 0:
		receipt.Exchange = &siteRestoreExchange{Original: previous, Staged: public, RequestSHA: core.SiteRestoreRequestSHA(request)}
	default:
		return receipt, invalid
	}
	if !receipt.Exchange.matches(request, "exchange_prepared") {
		return receipt, invalid
	}
	if err := syncSiteRestoreDirectories(root, directory); err != nil {
		return receipt, err
	}
	receipt.State = "exchange_prepared"
	return receipt, saveSiteRestoreReceipt(path, receipt)
}
