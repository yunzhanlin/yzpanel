//go:build linux

package executor

import (
	"bytes"
	"context"
	"crypto/sha256"
	"debug/elf"
	"encoding/hex"
	"encoding/json"
	"io"
	"local/panel/internal/runtimecatalog"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"
)

// Compile the genuine apprentice.lo target, not a simplified C fixture. This
// proves only the exact build representation and ELF bytes, not a PHP runtime
// installation, production compiler supervision or attempt-history recovery.
func TestRuntimeMagicNativeOfficialFileinfoELF(t *testing.T) {
	if os.Getenv("PANEL_QA_RUNTIME_MAGIC_NATIVE") != "1" {
		t.Skip("explicit Debian12 native source probe under a finite cgroup required")
	}
	id := os.Getenv("PANEL_QA_RUNTIME_MAGIC_RELEASE")
	spec, ok := runtimeMagicSpecification(id)
	if !ok || os.Geteuid() != 0 || runtime.GOARCH != "amd64" {
		t.Fatal("exact native Debian12 x86_64 root source probe required")
	}
	cgroupBytes, err := os.ReadFile("/proc/self/cgroup")
	if err != nil {
		t.Fatal(err)
	}
	cgroup := strings.TrimSpace(string(cgroupBytes))
	compilerPath, scopeErr := decodeRuntimeCompilerCgroup(string(cgroupBytes))
	if scopeErr != nil {
		t.Fatal("source probe is outside its fixed QA service")
	}
	cg := filepath.Join("/sys/fs/cgroup", strings.TrimPrefix(cgroup, "0::"))
	for name, want := range map[string]string{"memory.max": "805306368\n", "memory.swap.max": "0\n", "cpu.max": "100000 100000\n"} {
		got, err := os.ReadFile(filepath.Join(cg, name))
		if err != nil || string(got) != want {
			t.Fatal("finite native probe budget changed", name, string(got), err)
		}
	}
	archive := filepath.Join("/var/lib/panel-m333-qa", "m354-"+id+".tar.gz")
	f, err := os.OpenFile(archive, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() || st.Size() < 1 || st.Size() > 64<<20 {
		f.Close()
		t.Fatal("invalid source fixture", err)
	}
	sys := st.Sys().(*syscall.Stat_t)
	if sys.Uid != 0 || sys.Gid != 0 || sys.Nlink != 1 || st.Mode().Perm() != 0600 {
		f.Close()
		t.Fatal("source fixture is not root-private")
	}
	digest := sha256.New()
	_, err = io.Copy(digest, f)
	f.Close()
	if err != nil || hex.EncodeToString(digest.Sum(nil)) != spec.archiveSHA {
		t.Fatal("official archive changed", err)
	}
	// Keep every prior probe tree. Derive this tree from the verified service
	// identity, rather than reusing or deleting the earlier M354 work directory.
	base := filepath.Join("/var/cache/panel-build", "native-source-"+strings.TrimSuffix(filepath.Base(compilerPath), ".service"))
	if err := ownedRuntimePath(base, true); err != nil {
		t.Fatal(err)
	}
	work := filepath.Join(base, "work")
	if err := os.Mkdir(work, 0755); err != nil {
		t.Fatal("inspect original probe; never replace its work", err)
	}
	if err := extractSource(archive, work); err != nil {
		t.Fatal(err)
	}
	r := runtimecatalog.Release{ID: id, Family: "php", Version: strings.TrimPrefix(id, "php-"), SHA256: spec.archiveSHA}
	source := filepath.Join(work, id)
	transforms, err := prepareRuntimePHPBuildSource(r, source)
	if err != nil || validateRuntimePHPBuildTransforms(r, transforms) != nil {
		t.Fatal("actual source preparation failed", err)
	}
	original, err := os.ReadFile(filepath.Join(source, runtimeMagicPath+".upstream-"+spec.inputSHA))
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(original)
	if hex.EncodeToString(sum[:]) != spec.inputSHA {
		t.Fatal("exact upstream file was not retained")
	}
	original = nil
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Minute)
	defer cancel()
	if _, err := RunCommand(ctx, "/usr/bin/chown", "-R", "panel-build:panel-build", work); err != nil {
		t.Fatal(err)
	}
	log := filepath.Join(base, "native-build.log")
	flags := []string{"--prefix=" + r.Prefix(), "--enable-fpm", "--disable-cgi", "--disable-phpdbg", "--without-pear", "--with-openssl", "--with-curl", "--with-zlib", "--enable-mbstring", "--enable-bcmath", "--enable-sockets", "--enable-pcntl", "--enable-exif", "--enable-ftp", "--with-mysqli=mysqlnd", "--with-pdo-mysql=mysqlnd", "--with-zip", "--enable-intl", "--enable-gd", "--with-jpeg", "--with-freetype", "--enable-fileinfo"}
	flags = append(flags, phpCompilerConfigureArgs()...)
	if err := buildCommand(ctx, source, log, source+"/configure", flags...); err != nil {
		t.Fatal("genuine PHP configure failed", err)
	}
	if err := buildCommand(ctx, source, log, "/usr/bin/make", "-j1", "ext/fileinfo/libmagic/apprentice.lo"); err != nil {
		t.Fatal("genuine fileinfo target failed", err)
	}
	objects := []map[string]any{}
	for _, leaf := range []string{"ext/fileinfo/libmagic/apprentice.o", "ext/fileinfo/libmagic/.libs/apprentice.o"} {
		path := filepath.Join(source, leaf)
		st, err := os.Lstat(path)
		if os.IsNotExist(err) {
			continue
		}
		if err != nil || !st.Mode().IsRegular() || st.Size() < int64(spec.dataBytes) || st.Size() > 32<<20 {
			t.Fatal("invalid native object", err)
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		object, err := elf.NewFile(bytes.NewReader(raw))
		if err != nil {
			t.Fatal(err)
		}
		if object.Type != elf.ET_REL || object.Machine != elf.EM_X86_64 {
			t.Fatal("wrong architecture or object format")
		}
		symbols, err := object.Symbols()
		if err != nil || len(symbols) > 10000 {
			t.Fatal("invalid symbol table", err)
		}
		found := 0
		for _, symbol := range symbols {
			if symbol.Name != "php_magic_database" {
				continue
			}
			found++
			if elf.ST_TYPE(symbol.Info) != elf.STT_OBJECT || symbol.Size != uint64(spec.dataBytes) || int(symbol.Section) >= len(object.Sections) {
				t.Fatal("array length changed or implicit NUL/padding added")
			}
			section := object.Sections[symbol.Section]
			data, err := section.Data()
			if err != nil || symbol.Value < section.Addr || symbol.Value-section.Addr > uint64(len(data)) || symbol.Size > uint64(len(data))-(symbol.Value-section.Addr) {
				t.Fatal("out of bounds ELF symbol", err)
			}
			offset := symbol.Value - section.Addr
			sum = sha256.Sum256(data[offset : offset+symbol.Size])
			if hex.EncodeToString(sum[:]) != spec.dataSHA {
				t.Fatal("compiler changed original database bytes")
			}
		}
		object.Close()
		if found != 1 {
			t.Fatal("exact fileinfo database symbol missing or duplicated")
		}
		sum = sha256.Sum256(raw)
		objects = append(objects, map[string]any{"path": leaf, "SHA256": hex.EncodeToString(sum[:]), "database_bytes": spec.dataBytes, "database_SHA256": spec.dataSHA})
	}
	if len(objects) == 0 {
		t.Fatal("no native ELF output")
	}
	logs, err := os.ReadFile(log)
	if err != nil || !strings.Contains(string(logs), " -O2 ") || strings.Contains(string(logs), " -O0 ") || strings.Contains(string(logs), " -O1 ") || !strings.Contains(string(logs), "compiler-collection-v2 member_snapshots=0 ") {
		t.Fatal("original O2 compilation not witnessed", err)
	}
	sum = sha256.Sum256(logs)
	proof, err := json.MarshalIndent(map[string]any{"passed": true, "release": id, "source_archive_SHA256": spec.archiveSHA, "transform": transforms[0], "native_objects": objects, "compiler_collection": nativeCompilerCollectionContract,
		"genuine_configure_and_apprentice_lo": true, "original_O2_and_fileinfo_preserved": true, "memory_max_bytes": 768 << 20, "memory_swap_max_bytes": 0,
		"CPU_quota": "1CPU", "log_SHA256": hex.EncodeToString(sum[:]), "runtime_installed": false, "production_supervision_protocol_passed": false, "full_P0_passed": false}, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := atomicWrite(filepath.Join(base, "ELF-proof.json"), proof, 0600); err != nil {
		t.Fatal(err)
	}
}
