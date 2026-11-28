//go:build linux

package executor

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"local/panel/internal/core"
	"local/panel/internal/sshconfig"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"

	"golang.org/x/sys/unix"
)

// Start from the internally configured filesystem root and open every component
// without following links. Neither requests nor include files can supply a root.
func openSSHTrusted(root, name string, directory bool) (int, error) {
	if !filepath.IsAbs(name) || filepath.Clean(name) != name {
		return -1, errors.New("SSH 配置路径无效")
	}
	fd, err := unix.Open(root, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return -1, err
	}
	check := func(fd int, dir bool) error {
		var st unix.Stat_t
		if err := unix.Fstat(fd, &st); err != nil {
			return err
		}
		kind := uint32(unix.S_IFREG)
		if dir {
			kind = unix.S_IFDIR
		}
		if st.Uid != 0 || st.Mode&unix.S_IFMT != kind || st.Mode&0o022 != 0 || !dir && st.Nlink != 1 {
			return errors.New("SSH 配置须为 root 所有、无链接且不可由组或其他用户写入")
		}
		return nil
	}
	if err = check(fd, true); err != nil {
		unix.Close(fd)
		return -1, err
	}
	parts := strings.Split(strings.TrimPrefix(name, "/"), "/")
	if name == "/" {
		return fd, nil
	}
	for i, part := range parts {
		dir := i != len(parts)-1 || directory
		flags := unix.O_RDONLY | unix.O_NOFOLLOW | unix.O_CLOEXEC | unix.O_NONBLOCK
		if dir {
			flags |= unix.O_DIRECTORY
		}
		next, openErr := unix.Openat(fd, part, flags, 0)
		unix.Close(fd)
		if openErr != nil {
			return -1, openErr
		}
		fd = next
		if err = check(fd, dir); err != nil {
			unix.Close(fd)
			return -1, err
		}
	}
	return fd, nil
}

type sshFileIdentity struct {
	Device, Inode, Links uint64
	Mode, UID, GID       uint32
	Size                 int64
	Modified, Changed    unix.Timespec
}

func sshIdentity(fd int) (sshFileIdentity, error) {
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return sshFileIdentity{}, err
	}
	return sshFileIdentity{uint64(st.Dev), st.Ino, uint64(st.Nlink), st.Mode, st.Uid, st.Gid, st.Size, st.Mtim, st.Ctim}, nil
}

func sshConfigurationLoader(root string) sshconfig.Loader {
	return sshconfig.Loader{
		Read: func(name string) (sshconfig.File, error) {
			fd, err := openSSHTrusted(root, name, false)
			if err != nil {
				return sshconfig.File{}, err
			}
			f := os.NewFile(uintptr(fd), name)
			defer f.Close()
			before, err := sshIdentity(fd)
			if err != nil || before.Size > sshconfig.MaxFileBytes || before.UID != 0 || before.Mode&unix.S_IFMT != unix.S_IFREG || before.Mode&0o022 != 0 || before.Links != 1 {
				return sshconfig.File{}, errors.New("SSH 配置文件大小或身份不可核验")
			}
			raw, err := io.ReadAll(io.LimitReader(f, sshconfig.MaxFileBytes+1))
			if err != nil {
				return sshconfig.File{}, err
			}
			after, err := sshIdentity(fd)
			if err != nil || before != after || len(raw) > sshconfig.MaxFileBytes {
				return sshconfig.File{}, errors.New("SSH 配置读取期间发生变化")
			}
			identity, _ := json.Marshal(before)
			return sshconfig.File{Name: name, Data: raw, Identity: string(identity)}, nil
		},
		Glob: func(pattern string) ([]string, error) {
			fd, err := openSSHTrusted(root, filepath.Dir(pattern), true)
			if errors.Is(err, unix.ENOENT) {
				return nil, nil
			}
			if err != nil {
				return nil, err
			}
			f := os.NewFile(uintptr(fd), filepath.Dir(pattern))
			defer f.Close()
			entries, err := f.ReadDir(257)
			if err != nil && !errors.Is(err, io.EOF) || len(entries) > 256 {
				return nil, errors.New("SSH Include 目录无法有界读取")
			}
			var names []string
			base := filepath.Base(pattern)
			for _, entry := range entries {
				if strings.HasPrefix(entry.Name(), ".") && !strings.HasPrefix(base, ".") {
					continue
				}
				matched, err := filepath.Match(base, entry.Name())
				if err != nil {
					return nil, err
				}
				if matched {
					names = append(names, filepath.Join(filepath.Dir(pattern), entry.Name()))
				}
			}
			return names, nil
		},
	}
}

func (s *Service) sshPreviewDirectory() (string, error) {
	fd, err := openSSHTrusted("/", s.Config.StateDir, true)
	if err != nil {
		return "", err
	}
	defer unix.Close(fd)
	err = unix.Mkdirat(fd, "ssh-config-previews", 0o700)
	if err != nil && !errors.Is(err, unix.EEXIST) {
		return "", err
	}
	parent := filepath.Join(s.Config.StateDir, "ssh-config-previews")
	if err = archivePrivateDirectory(parent); err != nil {
		return "", err
	}
	return os.MkdirTemp(parent, "preview-")
}

func (s *Service) previewSSHConfiguration(ctx context.Context, in core.SSHConfigurationPreviewRequest) (core.SSHConfigurationPreview, error) {
	var result core.SSHConfigurationPreview
	settings, err := sshconfig.Normalize(in.Settings)
	if err != nil {
		return result, err
	}
	if !s.sshPreviewMu.TryLock() {
		return result, errors.New("SSH 配置校验正在进行")
	}
	defer s.sshPreviewMu.Unlock()
	loader := sshConfigurationLoader(s.Config.SystemRoot)
	snapshot, err := sshconfig.Load(loader)
	if err != nil {
		return result, err
	}
	if in.SourceRevision != "" && in.SourceRevision != snapshot.Revision() {
		return result, errors.New("SSH 配置已变化，请重新读取预览")
	}
	// Check the existing syntax first. The candidate must never conceal broken
	// source configuration by commenting out invalid managed directives.
	if _, err := s.Config.Run(ctx, "/usr/sbin/sshd", "-t"); err != nil {
		return result, errors.New("现有 SSH 配置未通过 sshd 语法校验")
	}
	dir, err := s.sshPreviewDirectory()
	if err != nil {
		return result, err
	}
	defer os.RemoveAll(dir)
	candidates, err := snapshot.Candidate(settings, dir)
	if err != nil {
		return result, err
	}
	for name, data := range candidates {
		mirror := dir + strings.TrimPrefix(name, "/etc/ssh")
		if err = os.MkdirAll(filepath.Dir(mirror), 0o700); err != nil {
			return result, err
		}
		if err = os.WriteFile(mirror, data, 0o600); err != nil {
			return result, err
		}
	}
	main := filepath.Join(dir, "sshd_config")
	if _, err := s.Config.Run(ctx, "/usr/sbin/sshd", "-t", "-f", main); err != nil {
		return result, errors.New("SSH 候选配置未通过 sshd 语法校验")
	}
	effective, err := s.Config.Run(ctx, "/usr/sbin/sshd", "-T", "-f", main)
	if err != nil {
		return result, errors.New("SSH 候选配置的有效值不可核验")
	}
	status := parseSSHD(effective)
	actual, err := sshconfig.Normalize(sshconfig.Settings{Ports: status.Ports, PasswordAuthentication: status.PasswordAuthentication, PermitRootLogin: status.PermitRootLogin, PubkeyAuthentication: status.PubkeyAuthentication, MaxAuthTries: status.MaxAuthTries})
	if err != nil || !reflect.DeepEqual(actual, settings) {
		return result, errors.New("SSH 候选配置的实际有效值与请求不一致")
	}
	after, err := sshconfig.Load(loader)
	if err != nil || after.Revision() != snapshot.Revision() {
		return result, errors.New("SSH 校验期间配置发生变化，请重新预览")
	}
	names := make([]string, 0, len(candidates))
	for name := range candidates {
		names = append(names, name)
	}
	slices.Sort(names)
	return core.SSHConfigurationPreview{Status: "validated_preview", Settings: settings, SourceRevision: snapshot.Revision(), Files: names, Warnings: []string{"仅完成配置预览；未写入系统配置、重载 SSH 或修改防火墙", "PasswordAuthentication 只控制密码认证；其他认证链与按连接策略仍须独立核验", "应用需二次认证；旧端口保留至新 SSH 登录证明核对完成，未确认会自动恢复"}, CheckedAt: core.Now()}, nil
}

func (s *Service) sshConfigurationRoutes(m *http.ServeMux) {
	s.sshChangeMutationRoutes(m)
	m.HandleFunc("GET /v1/security/ssh/change", func(w http.ResponseWriter, r *http.Request) {
		result, err := s.sshChangeStatus()
		if err != nil {
			respond(w, 503, map[string]string{"error": "SSH 变更记录不可安全读取"})
			return
		}
		respond(w, 200, result)
	})
	m.HandleFunc("POST /v1/security/ssh/preview", func(w http.ResponseWriter, r *http.Request) {
		var in core.SSHConfigurationPreviewRequest
		if !readJSON(w, r, &in) {
			return
		}
		result, err := s.previewSSHConfiguration(r.Context(), in)
		if err != nil {
			// Never return sshd stderr or raw source, which may contain private
			// AuthorizedKeysCommand arguments or environment configuration.
			respond(w, 409, map[string]string{"error": "SSH 配置预览未通过，请核对受支持配置、源文件身份及认证策略"})
			return
		}
		respond(w, 200, result)
	})
}
