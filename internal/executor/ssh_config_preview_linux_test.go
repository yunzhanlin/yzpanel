//go:build linux

package executor

import (
	"context"
	"errors"
	"local/panel/internal/core"
	"local/panel/internal/sshconfig"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

func sshPreviewFixture(t *testing.T) *Service {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("SSH ownership boundary requires isolated root runner")
	}
	const parent = "/var/lib/panel-ssh-preview-tests"
	err := os.Mkdir(parent, 0o700)
	if err != nil && !errors.Is(err, os.ErrExist) {
		t.Fatal(err)
	}
	if err := archivePrivateDirectory(parent); err != nil {
		t.Fatal(err)
	}
	base, err := os.MkdirTemp(parent, "case-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(base); os.Remove(parent) })
	s := New(Config{SystemRoot: base, StateDir: filepath.Join(base, "state")})
	for _, name := range []string{"etc", "etc/ssh", "etc/ssh/sshd_config.d", "state"} {
		if err := os.Mkdir(filepath.Join(base, name), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(s.systemPath(sshconfig.Main), []byte("Include sshd_config.d/*.conf\nPort 22\nPasswordAuthentication yes\nAuthorizedKeysCommand /private/helper PRIVATE-ARG\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return s
}

func previewSettings() sshconfig.Settings {
	return sshconfig.Settings{Ports: []int{2222}, PasswordAuthentication: "no", PermitRootLogin: "prohibit-password", PubkeyAuthentication: "yes", MaxAuthTries: 5}
}

func TestSSHPreviewRejectsUntrustedSourcePaths(t *testing.T) {
	for _, kind := range []string{"file-link", "parent-link", "hard-link", "file-writable", "parent-writable", "file-nonroot", "fifo"} {
		t.Run(kind, func(t *testing.T) {
			s := sshPreviewFixture(t)
			name := s.systemPath(sshconfig.Main)
			switch kind {
			case "file-link":
				os.Rename(name, name+".original")
				os.Symlink(name+".original", name)
			case "parent-link":
				parent := filepath.Dir(name)
				os.Rename(parent, parent+".original")
				os.Symlink(parent+".original", parent)
			case "hard-link":
				os.Link(name, name+".duplicate")
			case "file-writable":
				os.Chmod(name, 0o666)
			case "parent-writable":
				os.Chmod(filepath.Dir(name), 0o777)
			case "file-nonroot":
				os.Chown(name, 65534, 65534)
			case "fifo":
				os.Remove(name)
				if err := unix.Mkfifo(name, 0o600); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := sshconfig.Load(sshConfigurationLoader(s.Config.SystemRoot)); err == nil {
				t.Fatal("unsafe SSH profile accepted")
			}
		})
	}
}

func TestSSHPreviewValidatesPrivateMirrorAndNeverReloads(t *testing.T) {
	s := sshPreviewFixture(t)
	include := s.systemPath("/etc/ssh/sshd_config.d/10-cloud.conf")
	if err := os.WriteFile(include, []byte("Port 2200\nAcceptEnv LANG\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	before, err := sshconfig.Load(sshConfigurationLoader(s.Config.SystemRoot))
	if err != nil {
		t.Fatal(err)
	}
	var mirror string
	calls := 0
	s.Config.Run = func(_ context.Context, name string, args ...string) (string, error) {
		calls++
		if name != "/usr/sbin/sshd" || calls > 3 {
			t.Fatal("preview attempted another command", name, args)
		}
		if calls == 1 {
			if !reflect.DeepEqual(args, []string{"-t"}) {
				t.Fatal("existing source not checked", args)
			}
			return "", nil
		}
		if len(args) != 3 || args[1] != "-f" || args[0] != "-t" && args[0] != "-T" {
			t.Fatal("unexpected validation", args)
		}
		mirror = filepath.Dir(args[2])
		data, err := os.ReadFile(args[2])
		if err != nil || !strings.Contains(string(data), `Include "`+mirror+`/sshd_config.d/10-cloud.conf"`) || strings.Contains(string(data), "Include sshd_config.d/") {
			t.Fatal("preview read live includes", err, string(data))
		}
		st, _ := os.Stat(args[2])
		if st.Mode().Perm() != 0o600 {
			t.Fatal("preview source is not private")
		}
		if calls == 3 {
			return "port 2222\npasswordauthentication no\npermitrootlogin without-password\npubkeyauthentication yes\nmaxauthtries 5\n", nil
		}
		return "", nil
	}
	result, err := s.previewSSHConfiguration(context.Background(), core.SSHConfigurationPreviewRequest{Settings: previewSettings(), SourceRevision: before.Revision()})
	if err != nil || result.Status != "validated_preview" || result.SourceRevision != before.Revision() || calls != 3 {
		t.Fatal("preview validation failed", result, err, calls)
	}
	after, err := sshconfig.Load(sshConfigurationLoader(s.Config.SystemRoot))
	if err != nil || before.Revision() != after.Revision() {
		t.Fatal("preview changed live sources", err)
	}
	if _, err := os.Lstat(mirror); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("private candidate retained after preview", mirror, err)
	}
}

func TestSSHPreviewRejectsStaleSourceAndEffectiveMismatch(t *testing.T) {
	for _, failure := range []string{"stale-before", "source-during", "wrong-effective", "existing-invalid", "candidate-invalid", "busy"} {
		t.Run(failure, func(t *testing.T) {
			s := sshPreviewFixture(t)
			calls := 0
			s.Config.Run = func(_ context.Context, name string, args ...string) (string, error) {
				calls++
				if name != "/usr/sbin/sshd" || calls > 3 {
					t.Fatal("unexpected command", name, args)
				}
				if failure == "existing-invalid" || failure == "candidate-invalid" && calls == 2 {
					return "PRIVATE CONFIG OUTPUT", errors.New("PRIVATE CONFIG ERROR")
				}
				if calls == 3 {
					if failure == "source-during" {
						if err := os.WriteFile(s.systemPath("/etc/ssh/sshd_config.d/new.conf"), []byte("AcceptEnv LANG\n"), 0o600); err != nil {
							t.Fatal(err)
						}
					}
					port := "2222"
					if failure == "wrong-effective" {
						port = "22"
					}
					return "port " + port + "\npasswordauthentication no\npermitrootlogin prohibit-password\npubkeyauthentication yes\nmaxauthtries 5\n", nil
				}
				return "", nil
			}
			in := core.SSHConfigurationPreviewRequest{Settings: previewSettings()}
			if failure == "stale-before" {
				in.SourceRevision = "not-the-current-revision"
			}
			if failure == "busy" {
				s.sshPreviewMu.Lock()
				defer s.sshPreviewMu.Unlock()
			}
			_, err := s.previewSSHConfiguration(context.Background(), in)
			if err == nil || strings.Contains(err.Error(), "PRIVATE CONFIG") || (failure == "stale-before" || failure == "busy") && calls != 0 {
				t.Fatal("invalid preview passed or leaked stderr", err, calls)
			}
			entries, readErr := os.ReadDir(filepath.Join(s.Config.StateDir, "ssh-config-previews"))
			if readErr != nil && !errors.Is(readErr, os.ErrNotExist) || len(entries) != 0 {
				t.Fatal("failed preview retained candidate", readErr, entries)
			}
		})
	}
}

func TestSSHPreviewNativeOpenSSHReadOnly(t *testing.T) {
	if os.Getenv("PANEL_NATIVE_SSH_PREVIEW") != "1" {
		t.Skip("Requires explicit isolated Debian OpenSSH acceptance")
	}
	s := sshPreviewFixture(t)
	s.Config.SystemRoot = "/"
	s.Config.Run = RunCommand
	before, err := sshconfig.Load(sshConfigurationLoader("/"))
	if err != nil {
		t.Fatal(err)
	}
	status, err := s.sshStatus(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	settings := sshconfig.Settings{Ports: []int{2222, 2223}, PasswordAuthentication: status.PasswordAuthentication, PermitRootLogin: status.PermitRootLogin, PubkeyAuthentication: status.PubkeyAuthentication, MaxAuthTries: status.MaxAuthTries}
	result, err := s.previewSSHConfiguration(context.Background(), core.SSHConfigurationPreviewRequest{Settings: settings, SourceRevision: before.Revision()})
	if err != nil || result.Status != "validated_preview" || len(result.Settings.Ports) != 2 {
		t.Fatal("real sshd candidate validation failed", result, err)
	}
	after, err := sshconfig.Load(sshConfigurationLoader("/"))
	if err != nil || before.Revision() != after.Revision() {
		t.Fatal("native preview changed host SSH configuration", err)
	}
	t.Log("real sshd -t/-T validated two candidate ports; complete live source identity/bytes unchanged; no SSH reload")
}
