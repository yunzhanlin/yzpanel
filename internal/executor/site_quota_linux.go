package executor

import (
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"
	"local/panel/internal/core"
)

// Linux if_dqblk uses KiB for limits and bytes for actual usage.
type projectQuota struct {
	Hard, Soft, Used, InodeHard, InodeSoft, Inodes, BlockTime, InodeTime uint64
	Valid                                                                uint32
}

func quotaCall(fd int, cmd uintptr, id uint32, q *projectQuota) error {
	_, _, err := unix.Syscall6(unix.SYS_QUOTACTL_FD, uintptr(fd), cmd, uintptr(id), uintptr(unsafe.Pointer(q)), 0, 0)
	if err != 0 {
		return err
	}
	return nil
}

func (s *Service) siteQuotaRoutes(m *http.ServeMux) {
	for _, method := range []string{"GET", "POST"} {
		m.HandleFunc(method+" /v1/sites/{id}/quota", func(w http.ResponseWriter, r *http.Request) {
			var change *core.SiteQuotaChange
			if r.Method == "POST" {
				change = new(core.SiteQuotaChange)
				if !readJSON(w, r, change) {
					return
				}
			}
			s.mu.Lock()
			defer s.mu.Unlock()
			q, e := s.siteQuota(r.PathValue("id"), change)
			if e != nil {
				respond(w, 409, map[string]string{"error": e.Error()})
				return
			}
			respond(w, 200, q)
		})
	}
}

func (s *Service) siteQuota(id string, change *core.SiteQuotaChange) (core.SiteQuota, error) {
	var status core.SiteQuota
	if !core.ValidID(id) {
		return status, errors.New("站点编号无效")
	}
	// Only root may opt a dedicated project into management. Never trust a
	// project number from site content or use the request to select a project.
	file := filepath.Join(s.Config.StateDir, "site-projects.json")
	info, e := os.Lstat(file)
	if e != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0022 != 0 || info.Sys().(*syscall.Stat_t).Uid != 0 || info.Size() > 1<<20 {
		return status, errors.New("未配置独立磁盘项目")
	}
	raw, e := os.ReadFile(file)
	var bindings map[string]uint32
	if e != nil || json.Unmarshal(raw, &bindings) != nil || bindings[id] == 0 {
		return status, errors.New("本站未分配独立磁盘项目")
	}
	project := bindings[id]
	for other, v := range bindings {
		if v == project && other != id {
			return status, errors.New("磁盘项目被多个站点共用")
		}
	}
	root, e := s.openManagedSiteRoot(id)
	if e != nil {
		return status, e
	}
	defer root.Close()
	f, e := root.OpenFile("public", os.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW, 0)
	if e != nil {
		return status, errors.New("无法打开站点目录")
	}
	defer f.Close()
	fd := int(f.Fd())
	var fs unix.Statfs_t
	if unix.Fstatfs(fd, &fs) != nil || fs.Type != unix.EXT4_SUPER_MAGIC {
		return status, errors.New("当前仅支持 ext4 项目配额")
	}
	// Accounting alone does not guarantee that the kernel enforces limits.
	var stat unix.Statx_t
	if unix.Statx(fd, "", unix.AT_EMPTY_PATH, unix.STATX_MNT_ID, &stat) != nil || stat.Mask&unix.STATX_MNT_ID == 0 || !projectMount(stat.Mnt_id) {
		return status, errors.New("站点挂载点未启用 prjquota")
	}
	var attr struct {
		Flags, Extents, Count, Project, Cow uint32
		Pad                                 [8]byte
	}
	// FS_IOC_FSGETXATTR, FS_XFLAG_PROJINHERIT on Linux amd64 and arm64.
	if _, _, errno := unix.Syscall(unix.SYS_IOCTL, f.Fd(), 0x801c581f, uintptr(unsafe.Pointer(&attr))); errno != 0 || attr.Project != project || attr.Flags&0x200 == 0 {
		return status, errors.New("站点项目编号或继承标记不匹配")
	}
	const get, set = 0x80000702, 0x80000802 // QCMD(Q_GETQUOTA/Q_SETQUOTA, PRJQUOTA)
	var q projectQuota
	if quotaCall(fd, get, project, &q) != nil || q.Valid&3 != 3 {
		return status, errors.New("内核未启用项目配额或无法读取")
	}
	status = core.SiteQuota{Project: project, Used: q.Used, Limit: q.Hard}
	if change == nil {
		return status, nil
	}
	if !change.Valid() || change.Project != project || *change.Expected != q.Hard {
		return status, errors.New("配额已变化，请刷新核对")
	}
	if q.Soft != 0 {
		return status, errors.New("已有外部软限额，拒绝覆盖")
	}
	limit := *change.Limit * 1024
	if limit != 0 && limit*1024 < q.Used {
		return status, errors.New("配额不能低于已用空间")
	}
	if limit == q.Hard {
		return status, nil
	}
	update := projectQuota{Hard: limit, Valid: 1}
	if quotaCall(fd, set, project, &update) != nil {
		return status, errors.New("写入磁盘配额失败")
	}
	var result projectQuota
	if quotaCall(fd, get, project, &result) != nil || result.Hard != limit || result.Soft != 0 {
		return status, errors.New("配额回读不一致，请刷新核对")
	}
	status.Used = result.Used
	status.Limit = result.Hard
	return status, nil
}

func projectMount(id uint64) bool {
	raw, e := os.ReadFile("/proc/self/mountinfo")
	if e != nil {
		return false
	}
	for _, line := range strings.Split(string(raw), "\n") {
		if !strings.HasPrefix(line, strconv.FormatUint(id, 10)+" ") {
			continue
		}
		_, tail, ok := strings.Cut(line, " - ")
		fields := strings.Fields(tail)
		return ok && len(fields) == 3 && fields[0] == "ext4" && slices.Contains(strings.Split(fields[2], ","), "prjquota")
	}
	return false
}
