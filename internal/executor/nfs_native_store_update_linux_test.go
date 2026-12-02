//go:build linux

package executor

import (
	"bytes"
	"context"
	"debug/elf"
	"encoding/binary"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"local/panel/internal/core"
	"local/panel/internal/runtimecatalog"
)

// A header and dynamic library table, used only to exercise the private
// runtime's format and identity checks. The test does not execute these files.
func nfsUpdateELFFixture() []byte {
	data := make([]byte, 512)
	copy(data, []byte{0x7f, 'E', 'L', 'F', 2, 1, 1})
	order := binary.LittleEndian
	machine := map[string]elf.Machine{"amd64": elf.EM_X86_64, "arm64": elf.EM_AARCH64}[runtime.GOARCH]
	order.PutUint16(data[16:], uint16(elf.ET_DYN))
	order.PutUint16(data[18:], uint16(machine))
	order.PutUint32(data[20:], 1)
	order.PutUint64(data[40:], 64)
	order.PutUint16(data[52:], 64)
	order.PutUint16(data[58:], 64)
	order.PutUint16(data[60:], 3)
	order.PutUint32(data[132:], uint32(elf.SHT_STRTAB))
	order.PutUint64(data[152:], 256)
	order.PutUint32(data[196:], uint32(elf.SHT_DYNAMIC))
	order.PutUint64(data[216:], 384)
	order.PutUint64(data[224:], 64)
	order.PutUint32(data[232:], 1)
	order.PutUint64(data[248:], 16)
	at := 257
	for i, library := range []string{"libc.so.6", "libmount.so.1", "libtirpc.so.3"} {
		order.PutUint64(data[384+i*16:], uint64(elf.DT_NEEDED))
		order.PutUint64(data[392+i*16:], uint64(at-256))
		at += copy(data[at:], library) + 1
	}
	order.PutUint64(data[160:], uint64(at-256))
	return data
}

func seedNFSStoreUpdateFixture(t *testing.T, s *Service) {
	t.Helper()
	r := nfsRuntimeSelection{
		Format: 2, Platform: runtimecatalog.HostPlatform(), Architecture: runtime.GOARCH,
		MainLibrary: "libganesha_nfsd.so.4.3", IsolationSourceSHA: core.Hash(string(nfsRPCIsolation)),
		Files: make(map[string]string),
	}
	for i, name := range []string{"nfs-ganesha", "nfs-ganesha-vfs", "nfs-common"} {
		deps := []string{"libc6, libntirpc4.3", "libc6, nfs-ganesha", "libc6, libmount1, libtirpc3"}
		r.Packages = append(r.Packages, nfsAPTPackage{Name: name, Version: "4.3-2",
			Architecture: r.Architecture, SHA256: strings.Repeat("a", 64), Size: 4096, Depends: deps[i]})
	}
	packages, err := json.Marshal(r.Packages)
	if err != nil {
		t.Fatal(err)
	}
	r.Prefix = "apt-" + core.Hash(string(packages) + r.IsolationSourceSHA)[:16]
	root := s.systemPath(filepath.Join(appNativeRoot, "nfs-manager", r.Prefix))
	files := append(nfsServerRuntimeFiles(r.MainLibrary), "bin/mount.nfs", "licenses/nfs-common.txt")
	for _, name := range files {
		path := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
			t.Fatal(err)
		}
		mode, data := os.FileMode(0644), nfsUpdateELFFixture()
		if strings.HasPrefix(name, "licenses/") {
			data = []byte("test-only licence identity")
		}
		if name == "bin/mount.nfs" {
			mode = 0755
		}
		if err := os.WriteFile(path, data, mode); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(path, mode); err != nil {
			t.Fatal(err)
		}
		r.Files[name] = core.Hash(string(data))
	}
	dir := s.moduleDir("nfs-manager")
	if err := moduleWrite(filepath.Join(dir, "native-runtime.json"), r); err != nil {
		t.Fatal(err)
	}
	if err := moduleWrite(filepath.Join(dir, "installed.json"), map[string]any{
		"id": "nfs-manager", "version": core.NFSFixedServiceAppVersion,
		"installed_at": core.Now(), "settings": map[string]any{},
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.nfsRuntime(); err != nil {
		t.Fatalf("invalid identity fixture: %v", err)
	}
}

func TestNFSStoreUpdateCommitsNativeApplyBeforeVersionReceipt(t *testing.T) {
	for _, tc := range []struct {
		scenario         string
		state            string
		rejectCandidate  bool
		wantSuccess      bool
		restarts, probes int
	}{
		{"active", "active", false, true, 1, 1},
		{"inactive", "inactive", false, true, 0, 0},
		{"unknown", "activating", false, false, 0, 0},
		{"rollback", "active", true, false, 2, 2},
	} {
		t.Run(tc.scenario, func(t *testing.T) {
			s, config, original := nfsTransactionFixture(t)
			seedNFSStoreUpdateFixture(t, s)
			configPath := filepath.Join(s.moduleDir("nfs-manager"), "server.json")
			readVersion := func() string {
				installed, err := s.moduleInstalledRecord("nfs-manager")
				if err != nil {
					t.Fatal(err)
				}
				return installed["version"].(string)
			}
			restarts, probes := 0, 0
			s.Config.Run = func(_ context.Context, name string, args ...string) (string, error) {
				if readVersion() != core.NFSFixedServiceAppVersion {
					t.Fatal("native verification ran after the application marker changed")
				}
				if name == "nfs-rpc-null" {
					probes++
					if tc.rejectCandidate && probes == 1 {
						return "", errors.New("simulated native configuration refusal")
					}
					return "", nil
				}
				if name != "/usr/bin/systemctl" || len(args) < 2 || args[1] != nfsServerUnit {
					t.Fatalf("unexpected command: %s %v", name, args)
				}
				switch args[0] {
				case "show", "is-active":
					return tc.state, nil
				case "reset-failed":
					return "", nil
				case "restart":
					restarts++
					return "", nil
				default:
					t.Fatalf("unexpected service operation: %v", args)
					return "", nil
				}
			}
			err := s.updateSoftware(t.Context(), "nfs-manager", core.NFSNativeStoreUpdateAppVersion, func(string) {})
			if (err == nil) != tc.wantSuccess || restarts != tc.restarts || probes != tc.probes {
				t.Fatalf("update: %v; restarts/probes: %d/%d", err, restarts, probes)
			}
			expectedVersion := core.NFSFixedServiceAppVersion
			if tc.wantSuccess {
				expectedVersion = core.NFSNativeStoreUpdateAppVersion
			}
			if readVersion() != expectedVersion || s.nfsPending() {
				t.Fatal("update left an incorrect version marker or pending transaction")
			}
			want := original
			if tc.wantSuccess && tc.state == "active" {
				config.Revision++
				want, err = jsonMarshalNFSConfig(config)
				if err != nil {
					t.Fatal(err)
				}
			}
			got, err := os.ReadFile(configPath)
			if err != nil || !bytes.Equal(got, want) {
				t.Fatalf("incorrect configuration after actual update entry point: %v", err)
			}
		})
	}
}

func TestNFSKernelMountModeUpdateKeepsServerAndPendingTransaction(t *testing.T) {
	for _, pending := range []bool{false, true} {
		s, _, original := nfsTransactionFixture(t)
		seedNFSStoreUpdateFixture(t, s)
		id := "nfs-manager"
		record, err := s.moduleInstalledRecord(id)
		if err != nil {
			t.Fatal(err)
		}
		record["version"] = core.NFSNativeStoreUpdateAppVersion
		if err := moduleWrite(filepath.Join(s.moduleDir(id), "installed.json"), record); err != nil {
			t.Fatal(err)
		}
		if pending {
			if err := os.WriteFile(filepath.Join(s.moduleDir(id), "pending-server.json"), []byte("{}"), 0600); err != nil {
				t.Fatal(err)
			}
		}
		s.Config.Run = func(_ context.Context, command string, args ...string) (string, error) {
			t.Fatalf("readback-only upgrade issued a server action: %s %v", command, args)
			return "", errors.New("refused")
		}
		err = s.updateSoftware(t.Context(), id, core.NFSKernelMountModeAppVersion, func(string) {})
		if (err != nil) != pending {
			t.Fatal("pending transaction did not control the upgrade", pending, err)
		}
		wantVersion := core.NFSKernelMountModeAppVersion
		if pending {
			wantVersion = core.NFSNativeStoreUpdateAppVersion
		}
		newRecord, err := s.moduleInstalledRecord(id)
		if err != nil || newRecord["version"] != wantVersion || s.nfsPending() != pending {
			t.Fatal("server transaction or version marker changed incorrectly", newRecord, err)
		}
		got, err := os.ReadFile(filepath.Join(s.moduleDir(id), "server.json"))
		if err != nil || !bytes.Equal(got, original) {
			t.Fatal("update changed preserved NFS server configuration", err)
		}
	}
}
