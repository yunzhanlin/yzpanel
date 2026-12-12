//go:build linux

package executor

import (
	"fmt"
	"io"
	"net/http"
	"os"
	"path"
	"sort"
	"time"

	"golang.org/x/sys/unix"
	"local/panel/internal/core"
)

func (s *Service) filesSyncReceiverInventory(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("receiver")
	directory, ok := core.FilesSyncInventoryPath(r.URL.RawQuery)
	if !ok || !core.ValidID(id) {
		respond(w, http.StatusBadRequest, map[string]string{"error": "接收端或目录路径无效"})
		return
	}
	record, err := s.readFilesSyncReceiver(id)
	if err != nil || !record.Prepared || s.filesSyncReceiverFolders(record.Config, false) != nil {
		respond(w, http.StatusConflict, map[string]string{"error": "接收端目录与账户无法核对"})
		return
	}
	uid, gid, err := s.verifyFilesSyncReceiverAccount(record.Config, false)
	if err != nil {
		respond(w, http.StatusConflict, map[string]string{"error": "接收端账户无法核对"})
		return
	}
	result, err := readFilesSyncInventory(s.filesSyncReceiverHome(id), id, directory, uint32(uid), uint32(gid))
	if err != nil {
		respond(w, http.StatusConflict, map[string]string{"error": "无法读取原接收端的指定目录"})
		return
	}
	respond(w, http.StatusOK, result)
}

func readFilesSyncInventory(home, id, directory string, uid, gid uint32) (core.FilesSyncInventory, error) {
	out := core.FilesSyncInventory{ReceiverID: id, Path: directory, Entries: []core.FilesSyncInventoryEntry{}}
	if !core.ValidID(id) || !core.ValidFilePath(directory, true) || directory == "." {
		return out, fmt.Errorf("invalid receiver inventory scope")
	}
	base, err := unix.Open(home, unix.O_DIRECTORY|unix.O_PATH|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return out, err
	}
	defer unix.Close(base)
	var homeStat unix.Stat_t
	if err := unix.Fstat(base, &homeStat); err != nil || homeStat.Uid != uint32(os.Geteuid()) || homeStat.Mode&0777 != 0755 {
		return out, fmt.Errorf("unverified receiver root directory")
	}
	target, err := unix.Openat2(base, path.Join("payload", directory), &unix.OpenHow{
		Flags:   unix.O_RDONLY | unix.O_DIRECTORY | unix.O_CLOEXEC,
		Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_XDEV,
	})
	if err != nil {
		return out, err
	}
	f := os.NewFile(uintptr(target), "received payload")
	defer f.Close()
	var scope unix.Stat_t
	if err := unix.Fstat(target, &scope); err != nil || scope.Uid != uid || scope.Gid != gid || scope.Dev != homeStat.Dev {
		return out, fmt.Errorf("unverified selected receiver directory")
	}
	names, err := f.Readdirnames(core.FilesSyncInventoryLimit + 1)
	if err != nil && err != io.EOF {
		return out, err
	}
	out.Truncated = len(names) > core.FilesSyncInventoryLimit
	if out.Truncated {
		names = names[:core.FilesSyncInventoryLimit]
	}
	sort.Strings(names)
	for _, name := range names {
		var stat unix.Stat_t
		if !core.ValidFilePath(path.Join(directory, name), false) ||
			unix.Fstatat(target, name, &stat, unix.AT_SYMLINK_NOFOLLOW) != nil ||
			stat.Uid != uid || stat.Dev != scope.Dev || stat.Size < 0 {
			out.Skipped++
			continue
		}
		kind := stat.Mode & unix.S_IFMT
		if kind != unix.S_IFDIR && (kind != unix.S_IFREG || stat.Nlink != 1) {
			out.Skipped++
			continue
		}
		out.Entries = append(out.Entries, core.FilesSyncInventoryEntry{
			Name: name, Directory: kind == unix.S_IFDIR, Bytes: stat.Size,
			ModifiedAt: time.Unix(stat.Mtim.Sec, stat.Mtim.Nsec).UTC(),
		})
	}
	out.ObservedAt = time.Now().UTC()
	return out, nil
}
