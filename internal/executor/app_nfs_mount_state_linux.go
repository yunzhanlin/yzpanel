//go:build linux

package executor

import (
	"errors"
	"slices"
	"strconv"
	"strings"
)

// A oneshot unit can remain active after an out-of-band unmount. Conversely,
// systemctl stop may return successfully even when ExecStop could not unmount
// a busy directory. Always inspect the kernel before claiming or forgetting it.
func nfsKernelMount(data, target string, expected nfsMount) (bool, error) {
	found := false
	for _, line := range strings.Split(data, "\n") {
		left, right, ok := strings.Cut(line, " - ")
		fields, filesystem := strings.Fields(left), strings.Fields(right)
		if len(fields) < 6 || fields[4] != target {
			continue
		}
		if found {
			return true, errors.New("NFS 目录存在叠加挂载，拒绝操作")
		}
		found = true
		if !ok || len(filesystem) < 3 || (filesystem[0] != "nfs" && filesystem[0] != "nfs4") || filesystem[1] != expected.Source {
			return true, errors.New("NFS 挂载来源或文件系统与受管清单不符，保留外部挂载")
		}
		// Linux reports the mount's VFS options separately from the
		// superblock's options. A read-only mount can share a writable
		// superblock, and a read-only superblock also blocks writes.
		mountOptions := strings.Split(fields[5], ",")
		superOptions := strings.Split(filesystem[2], ",")
		for _, required := range []string{"nosuid", "nodev", "noexec"} {
			if !slices.Contains(mountOptions, required) {
				return true, errors.New("NFS 挂载点缺少安全选项，保留原挂载和记录")
			}
		}
		mountRO, mountRW := slices.Contains(mountOptions, "ro"), slices.Contains(mountOptions, "rw")
		superRO, superRW := slices.Contains(superOptions, "ro"), slices.Contains(superOptions, "rw")
		if mountRO == mountRW || superRO == superRW {
			return true, errors.New("无法核对 NFS 挂载点或文件系统的读写模式")
		}
		if mountRO != expected.ReadOnly || !expected.ReadOnly && superRO {
			return true, errors.New("NFS 挂载点或文件系统的读写模式与受管清单不符，保留原挂载和记录")
		}
		if !slices.Contains(superOptions, "hard") || slices.Contains(superOptions, "soft") || slices.Contains(superOptions, "softerr") {
			return true, errors.New("NFS 实际挂载不是 hard 模式，保留原挂载和记录")
		}
		proto, version := "", ""
		for _, option := range superOptions {
			switch name, value, _ := strings.Cut(option, "="); name {
			case "proto":
				if proto != "" || (value != "tcp" && value != nfsClientTransport(expected.Source)) {
					return true, errors.New("NFS 实际传输协议无法核对为 TCP")
				}
				proto = value
			case "vers":
				if version != "" || value != "4.2" {
					return true, errors.New("NFS 实际协议版本无法核对为 4.2")
				}
				version = value
			}
		}
		if proto == "" || version == "" {
			return true, errors.New("NFS 实际挂载缺少协议或传输信息")
		}
		port := expected.Port
		if port == 0 {
			port = 2049
		}
		actualPort := 2049
		portSeen := false
		for _, option := range superOptions {
			if value, found := strings.CutPrefix(option, "port="); found {
				var err error
				actualPort, err = strconv.Atoi(value)
				if err != nil || portSeen || actualPort < 1 || actualPort > 65535 {
					return true, errors.New("NFS 实际端口不可验证")
				}
				portSeen = true
			}
		}
		if actualPort != port {
			return true, errors.New("NFS 实际远程端口与受管清单不符")
		}
	}
	return found, nil
}

func (s *Service) nfsMountStatus(m nfsMount) (bool, error) {
	data, err := readModuleProcFile(s.systemPath("/proc/self/mountinfo"), 1<<20)
	if err != nil {
		return false, err
	}
	return nfsKernelMount(string(data), "/srv/panel/nfs/"+m.ID, m)
}
