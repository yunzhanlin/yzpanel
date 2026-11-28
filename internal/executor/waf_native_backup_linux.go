//go:build linux

package executor

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"

	"local/panel/internal/core"

	"golang.org/x/sys/unix"
)

const wafNativeBackupFormat = "panel-native-waf-backup-v1"
const wafNativeBackupMax = 96 << 20
const wafNativeMaterialMax = 64 << 20

type wafNativeBackupEntry struct {
	Path   string `json:"path"`
	Kind   string `json:"kind"`
	Mode   uint32 `json:"mode"`
	UID    uint32 `json:"uid"`
	GID    uint32 `json:"gid"`
	Size   int64  `json:"size"`
	SHA256 string `json:"sha256,omitempty"`
	Link   string `json:"link,omitempty"`
	Data   []byte `json:"data,omitempty"`
}

type wafNativeBackupManifest struct {
	Format        string                 `json:"format"`
	CreatedAt     string                 `json:"created_at"`
	ControlSHA256 string                 `json:"control_sha256"`
	Record        wafEngineBuildRecord   `json:"engine_record"`
	Entries       []wafNativeBackupEntry `json:"entries"`
}

type WAFNativeBackupReport struct {
	Format                string `json:"format"`
	ControlSHA256         string `json:"control_sha256"`
	EngineJobID           string `json:"engine_job_id"`
	Architecture          string `json:"architecture"`
	ArchitectureMatches   bool   `json:"architecture_matches"`
	Entries               int    `json:"entries"`
	MaterialBytes         int64  `json:"material_bytes"`
	CipherSHA256          string `json:"cipher_sha256"`
	Published             bool   `json:"published"`
	Staged                bool   `json:"staged"`
	MaterialRestored      bool   `json:"material_restored"`
	RestoredTreeSHA256    string `json:"restored_tree_sha256,omitempty"`
	EngineInstalled       bool   `json:"engine_installed"`
	SiteProtectionApplied bool   `json:"site_protection_applied"`
	WholeMachineRestored  bool   `json:"whole_machine_restored"`
}

func wafNativeBackupDigest(data []byte) string {
	v := sha256.Sum256(data)
	return hex.EncodeToString(v[:])
}

// filepath.WalkDir visits each sorted directory recursively. Component order
// differs from a flat string sort when a sibling contains '-' or '.'.
func wafNativePathBefore(a, b string) bool {
	aParts, bParts := strings.Split(a, "/"), strings.Split(b, "/")
	for i := 0; i < len(aParts) && i < len(bParts); i++ {
		if aParts[i] != bParts[i] {
			return aParts[i] < bParts[i]
		}
	}
	return len(aParts) < len(bParts)
}

// Recompute the original complete tree contract, including directories,
// relative library links, permissions and every rule/license/program byte.
func validateWAFNativeBackup(m wafNativeBackupManifest) (int64, error) {
	if m.Format != wafNativeBackupFormat || !wafLogDigestValid(m.ControlSHA256) || len(m.Entries) < 4 || len(m.Entries) > 512 {
		return 0, errors.New("invalid native WAF backup identity or entry count")
	}
	if _, err := time.Parse(time.RFC3339, m.CreatedAt); err != nil {
		return 0, err
	}
	if m.Record.Architecture != "amd64" && m.Record.Architecture != "arm64" {
		return 0, errors.New("invalid native WAF architecture")
	}
	contract := m.Record
	// Inspection may describe a foreign architecture; staging never permits it.
	contract.Architecture = runtime.GOARCH
	if err := wafBuildRecordContract(contract); err != nil {
		return 0, err
	}
	seen := map[string]wafNativeBackupEntry{}
	h := sha256.New()
	var total int64
	previous := ""
	for i, e := range m.Entries {
		if e.Path == "" || path.Clean(e.Path) != e.Path || strings.HasPrefix(e.Path, "/") || strings.ContainsAny(e.Path, "\\\x00\n\r") || e.Path == ".." || strings.HasPrefix(e.Path, "../") || i > 0 && !wafNativePathBefore(previous, e.Path) || e.UID != 0 || e.GID != 0 || e.Mode & ^uint32(0777) != 0 || e.Size < 0 || e.Size > wafNativeMaterialMax {
			return 0, errors.New("unsafe native WAF material path, owner, mode or size")
		}
		if i == 0 && (e.Path != "." || e.Kind != "directory") {
			return 0, errors.New("native WAF root directory missing")
		}
		if e.Path != "." {
			if p, ok := seen[path.Dir(e.Path)]; !ok || p.Kind != "directory" {
				return 0, errors.New("native WAF parent is missing or not a directory")
			}
		}
		mode := os.FileMode(e.Mode)
		switch e.Kind {
		case "directory":
			// The builder deliberately keeps source, rule and license directories
			// private. Preserve that restriction rather than widening permissions.
			if (e.Mode != 0755 && e.Mode != 0700) || (e.Path == "." && e.Mode != 0755) || len(e.Data) != 0 || e.Link != "" || e.SHA256 != "" {
				return 0, errors.New("invalid native WAF directory")
			}
			mode |= os.ModeDir
		case "file":
			if (e.Mode != 0600 && e.Mode != 0644 && e.Mode != 0755) || e.Link != "" || int64(len(e.Data)) != e.Size || wafNativeBackupDigest(e.Data) != e.SHA256 {
				return 0, errors.New("native WAF file content or mode differs")
			}
			total += e.Size
			if total > wafNativeMaterialMax {
				return 0, errors.New("native WAF material exceeds limit")
			}
		case "symlink":
			if e.Mode != 0777 || e.Size != int64(len(e.Link)) || len(e.Data) != 0 || e.SHA256 != "" || filepath.IsAbs(e.Link) || e.Link == "" || strings.ContainsAny(e.Link, "\\\x00\n\r") {
				return 0, errors.New("invalid native WAF relative link")
			}
			target := path.Clean(path.Join(path.Dir(e.Path), e.Link))
			if target == ".." || strings.HasPrefix(target, "../") {
				return 0, errors.New("native WAF link escapes engine")
			}
			mode |= os.ModeSymlink
		default:
			return 0, errors.New("unsupported native WAF material type")
		}
		fmt.Fprintf(h, "%q %o %d %d %d\n", e.Path, mode, e.UID, e.GID, e.Size)
		if e.Kind == "file" {
			h.Write(e.Data)
		}
		if e.Kind == "symlink" {
			fmt.Fprintf(h, "%q\n", e.Link)
		}
		seen[e.Path], previous = e, e.Path
	}
	for _, e := range m.Entries {
		if e.Kind == "symlink" {
			target, ok := seen[path.Clean(path.Join(path.Dir(e.Path), e.Link))]
			if !ok || target.Kind != "file" {
				return 0, errors.New("native WAF link is dangling, chained or cyclic")
			}
		}
	}
	if hex.EncodeToString(h.Sum(nil)) != m.Record.TreeSHA {
		return 0, errors.New("native WAF complete tree digest differs")
	}
	for name, digest := range map[string]string{"nginx/ngx_http_modsecurity_module.so": m.Record.ModuleSHA, "lib/libmodsecurity.so.3.0.17": m.Record.LibrarySHA} {
		if e, ok := seen[name]; !ok || e.Kind != "file" || e.SHA256 != digest {
			return 0, errors.New("native WAF essential program digest differs")
		}
	}
	return total, nil
}

func captureWAFNativeBackup(ctx context.Context, prefix string, record wafEngineBuildRecord, controlSHA string) (wafNativeBackupManifest, error) {
	m := wafNativeBackupManifest{Format: wafNativeBackupFormat, CreatedAt: core.Now(), ControlSHA256: controlSHA, Record: record, Entries: []wafNativeBackupEntry{}}
	root, err := os.OpenRoot(prefix)
	if err != nil {
		return m, err
	}
	defer root.Close()
	var total int64
	err = filepath.WalkDir(prefix, func(name string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		if len(m.Entries) >= 512 {
			return errors.New("native WAF source entry limit")
		}
		rel, err := filepath.Rel(prefix, name)
		if err != nil {
			return err
		}
		info, err := root.Lstat(rel)
		if err != nil {
			return err
		}
		st, ok := info.Sys().(*syscall.Stat_t)
		if !ok {
			return errors.New("native WAF source identity unavailable")
		}
		e := wafNativeBackupEntry{Path: filepath.ToSlash(rel), Mode: uint32(info.Mode().Perm()), UID: st.Uid, GID: st.Gid, Size: info.Size()}
		switch {
		case info.Mode().IsDir():
			e.Kind = "directory"
		case info.Mode()&os.ModeSymlink != 0:
			e.Kind = "symlink"
			e.Link, err = root.Readlink(rel)
		case info.Mode().IsRegular():
			e.Kind = "file"
			f, openErr := openRootPathNoLinks(root, rel, os.O_RDONLY|unix.O_NONBLOCK, 0)
			if openErr != nil {
				return openErr
			}
			opened, openErr := f.Stat()
			if openErr == nil {
				e.Data, openErr = readOpenedSystemArchiveSource(f, opened, wafNativeMaterialMax-total)
			}
			err = errors.Join(openErr, f.Close())
			if err == nil && (!os.SameFile(info, opened) || st.Nlink != 1) {
				err = errors.New("native WAF source changed or is hard linked")
			}
			e.SHA256 = wafNativeBackupDigest(e.Data)
			total += int64(len(e.Data))
		default:
			return errors.New("special native WAF material source")
		}
		if err != nil {
			return err
		}
		m.Entries = append(m.Entries, e)
		return nil
	})
	if err != nil {
		return m, err
	}
	_, err = validateWAFNativeBackup(m)
	return m, err
}

func nativeWAFReport(m wafNativeBackupManifest, size int64) WAFNativeBackupReport {
	return WAFNativeBackupReport{Format: m.Format, ControlSHA256: m.ControlSHA256, EngineJobID: m.Record.JobID, Architecture: m.Record.Architecture, ArchitectureMatches: m.Record.Architecture == runtime.GOARCH, Entries: len(m.Entries), MaterialBytes: size}
}

func ExportWAFNativeBackup(ctx context.Context, control, passFile, engineID, output string) (WAFNativeBackupReport, error) {
	var report WAFNativeBackupReport
	if os.Geteuid() != 0 || !core.ValidID(engineID) || !filepath.IsAbs(output) || filepath.Clean(output) != output || !strings.HasSuffix(output, ".pwaf") {
		return report, errors.New("native WAF export requires root, exact engine ID and new absolute .pwaf path")
	}
	v, _, password, err := loadRecoverySetSource(control, passFile)
	if err != nil {
		return report, err
	}
	return exportWAFNativeVerified(ctx, v, password, engineID, output)
}

func exportWAFNativeVerified(ctx context.Context, v verifiedSystemBundle, password, engineID, output string) (WAFNativeBackupReport, error) {
	var report WAFNativeBackupReport
	if os.Geteuid() != 0 || !core.ValidID(engineID) || !filepath.IsAbs(output) || filepath.Clean(output) != output || !strings.HasSuffix(output, ".pwaf") || validateBackupPassphrase(password) != nil {
		return report, errors.New("invalid native engine export destination or passphrase")
	}
	if v.manifest.Arch != runtime.GOARCH {
		return report, errors.New("control snapshot architecture differs from this engine")
	}
	if err := verifyWAFEngineBuildContext(ctx, engineID); err != nil {
		return report, err
	}
	record, err := readWAFBuildRecord(engineID)
	if err != nil {
		return report, err
	}
	m, err := captureWAFNativeBackup(ctx, record.Prefix, record, v.digest)
	if err != nil {
		return report, err
	}
	if err = verifyWAFEngineBuildContext(ctx, engineID); err != nil {
		return report, err
	}
	raw, err := json.Marshal(m)
	if err != nil || len(raw) > wafNativeBackupMax {
		return report, errors.New("native WAF backup encoding exceeds limit")
	}
	data, err := encryptSystemBundle(raw, password)
	if err != nil {
		return report, err
	}
	parent, err := openPrivateBackupRoot(filepath.Dir(output))
	if err != nil {
		return report, err
	}
	defer parent.Close()
	var existing unix.Stat_t
	if err = unix.Fstatat(int(parent.Fd()), filepath.Base(output), &existing, unix.AT_SYMLINK_NOFOLLOW); err == nil {
		return report, errors.New("native WAF backup destination exists; preserve it")
	} else if !errors.Is(err, unix.ENOENT) {
		return report, err
	}
	size, err := validateWAFNativeBackup(m)
	if err != nil {
		return report, err
	}
	report = nativeWAFReport(m, size)
	report.CipherSHA256 = wafNativeBackupDigest(data)
	if err = recoveryBackupPublish(ctx, parent, filepath.Base(output), bytes.NewReader(data), int64(len(data)), report.CipherSHA256, nil); err != nil {
		return report, err
	}
	report.Published = true
	return report, parent.Sync()
}

func loadWAFNativeBackup(ctx context.Context, component, control, passFile string) (wafNativeBackupManifest, WAFNativeBackupReport, []byte, error) {
	password, err := recoveryPassphraseFile(passFile)
	if err != nil {
		return wafNativeBackupManifest{}, WAFNativeBackupReport{}, nil, err
	}
	return loadWAFNativeBackupPassword(ctx, component, control, password)
}

func loadWAFNativeBackupPassword(ctx context.Context, component, control, password string) (wafNativeBackupManifest, WAFNativeBackupReport, []byte, error) {
	var m wafNativeBackupManifest
	var report WAFNativeBackupReport
	if os.Geteuid() != 0 {
		return m, report, nil, errors.New("native WAF inspection requires root")
	}
	v, _, _, err := loadRecoverySetSourcePassword(control, password)
	if err != nil {
		return m, report, nil, err
	}
	data, err := readPrivateSystemRestoreFile(component, wafNativeBackupMax)
	if err != nil {
		return m, report, nil, err
	}
	raw, err := decryptSystemBundle(data, password)
	if err != nil || len(raw) > wafNativeBackupMax {
		return m, report, nil, errors.New("native WAF component authentication failed")
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if err = d.Decode(&m); err != nil || d.Decode(new(any)) != io.EOF {
		return m, report, nil, errors.New("native WAF component format invalid")
	}
	if err = ctx.Err(); err != nil {
		return m, report, nil, err
	}
	size, err := validateWAFNativeBackup(m)
	if err != nil {
		return m, report, nil, err
	}
	if m.ControlSHA256 != v.digest || m.Record.Architecture != v.manifest.Arch {
		return m, report, nil, errors.New("native WAF component belongs to a different authenticated control snapshot")
	}
	report = nativeWAFReport(m, size)
	report.CipherSHA256 = wafNativeBackupDigest(data)
	return m, report, raw, nil
}

func InspectWAFNativeBackup(ctx context.Context, component, control, passFile string) (WAFNativeBackupReport, error) {
	_, report, _, err := loadWAFNativeBackup(ctx, component, control, passFile)
	return report, err
}

// Publish an inert authenticated component in a new root-private directory.
// No executable mode, symlink, managed engine path or Nginx service is touched.
func StageWAFNativeBackup(ctx context.Context, component, control, passFile, output string) (report WAFNativeBackupReport, err error) {
	_, report, raw, err := loadWAFNativeBackup(ctx, component, control, passFile)
	if err != nil {
		return report, err
	}
	if !report.ArchitectureMatches || !filepath.IsAbs(output) || filepath.Clean(output) != output || output == "/" {
		return report, errors.New("native WAF staging requires matching architecture and a new absolute destination")
	}
	parent, err := openPrivateBackupRoot(filepath.Dir(output))
	if err != nil {
		return report, err
	}
	defer parent.Close()
	var existing unix.Stat_t
	if err = unix.Fstatat(int(parent.Fd()), filepath.Base(output), &existing, unix.AT_SYMLINK_NOFOLLOW); err == nil {
		return report, errors.New("native WAF staging destination exists")
	} else if !errors.Is(err, unix.ENOENT) {
		return report, err
	}
	temporary := ".native-waf-stage-" + core.ID()
	if err = unix.Mkdirat(int(parent.Fd()), temporary, 0700); err != nil {
		return report, err
	}
	fd, err := unix.Openat(int(parent.Fd()), temporary, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return report, err
	}
	anchor := os.NewFile(uintptr(fd), "native WAF private stage")
	defer anchor.Close()
	var identity unix.Stat_t
	if err = unix.Fstat(fd, &identity); err != nil {
		return report, err
	}
	r, err := os.OpenRoot(fmt.Sprint("/proc/self/fd/", fd))
	if err != nil {
		return report, err
	}
	defer r.Close()
	stage := &recoverySetStage{root: r, anchor: anchor, dirs: map[string]bool{}}
	defer func() {
		if report.Staged || err == nil {
			return
		}
		cleanup := rollbackSystemRestore(r, stage.created)
		var current unix.Stat_t
		e := unix.Fstatat(int(parent.Fd()), temporary, &current, unix.AT_SYMLINK_NOFOLLOW)
		if e == nil && current.Dev == identity.Dev && current.Ino == identity.Ino {
			e = unix.Unlinkat(int(parent.Fd()), temporary, unix.AT_REMOVEDIR)
		} else if e == nil {
			e = errors.New("native WAF staging identity changed; preserve it")
		}
		err = errors.Join(err, cleanup, e)
	}()
	if err = stage.checkSpace(int64(len(raw))); err != nil {
		return report, err
	}
	if err = stage.writeBytes("native-waf.json", raw); err != nil {
		return report, err
	}
	if err = stage.syncDirectories(); err != nil {
		return report, err
	}
	if err = ctx.Err(); err != nil {
		return report, err
	}
	if err = unix.Fstatat(int(parent.Fd()), temporary, &existing, unix.AT_SYMLINK_NOFOLLOW); err != nil || existing.Dev != identity.Dev || existing.Ino != identity.Ino {
		return report, errors.New("native WAF stage replaced before publication")
	}
	if err = unix.Renameat2(int(parent.Fd()), temporary, int(parent.Fd()), filepath.Base(output), unix.RENAME_NOREPLACE); err != nil {
		return report, err
	}
	report.Staged = true
	return report, parent.Sync()
}

// Restore authenticated material into a new private offline workspace. The
// managed engine directory, build registry and site configuration stay untouched.
func RestoreWAFNativeMaterial(ctx context.Context, component, control, passFile, output string) (WAFNativeBackupReport, error) {
	return withRecoveryPassphrase(passFile, func(password string) (WAFNativeBackupReport, error) {
		return restoreWAFNativeMaterialPassword(ctx, component, control, password, output)
	})
}

func restoreWAFNativeMaterialPassword(ctx context.Context, component, control, password, output string) (report WAFNativeBackupReport, err error) {
	m, report, _, err := loadWAFNativeBackupPassword(ctx, component, control, password)
	if err != nil {
		return report, err
	}
	if !report.ArchitectureMatches || !filepath.IsAbs(output) || filepath.Clean(output) != output || output == "/" {
		return report, errors.New("native WAF material recovery requires matching architecture and a new private workspace")
	}
	parent, err := openPrivateBackupRoot(filepath.Dir(output))
	if err != nil {
		return report, err
	}
	defer parent.Close()
	var existing unix.Stat_t
	if err = unix.Fstatat(int(parent.Fd()), filepath.Base(output), &existing, unix.AT_SYMLINK_NOFOLLOW); err == nil {
		return report, errors.New("native WAF material destination exists; preserve it")
	} else if !errors.Is(err, unix.ENOENT) {
		return report, err
	}
	temporary := ".native-waf-material-" + core.ID()
	if err = unix.Mkdirat(int(parent.Fd()), temporary, 0700); err != nil {
		return report, err
	}
	fd, err := unix.Openat(int(parent.Fd()), temporary, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return report, err
	}
	anchor := os.NewFile(uintptr(fd), "native WAF material workspace")
	defer anchor.Close()
	var identity unix.Stat_t
	if err = unix.Fstat(fd, &identity); err != nil {
		return report, err
	}
	r, err := os.OpenRoot(fmt.Sprint("/proc/self/fd/", fd))
	if err != nil {
		return report, err
	}
	defer r.Close()
	stage := &recoverySetStage{root: r, anchor: anchor, dirs: map[string]bool{}}
	defer func() {
		if report.MaterialRestored || err == nil {
			return
		}
		cleanup := rollbackSystemRestore(r, stage.created)
		var current unix.Stat_t
		e := unix.Fstatat(int(parent.Fd()), temporary, &current, unix.AT_SYMLINK_NOFOLLOW)
		if e == nil && current.Dev == identity.Dev && current.Ino == identity.Ino {
			e = unix.Unlinkat(int(parent.Fd()), temporary, unix.AT_REMOVEDIR)
		} else if e == nil {
			e = errors.New("native WAF material workspace changed; preserve it")
		}
		err = errors.Join(err, cleanup, e)
	}()
	if err = stage.checkSpace(report.MaterialBytes + 128*1024); err != nil {
		return report, err
	}
	if err = mkdirRootPathNoLinks(r, "engine", 0700); err != nil {
		return report, err
	}
	if err = rememberRestoreEntry(r, "engine", true, &stage.created); err != nil {
		return report, err
	}
	stage.dirs["engine"] = true
	for _, entry := range m.Entries {
		if err = ctx.Err(); err != nil {
			return report, err
		}
		name := path.Join("engine", entry.Path)
		switch entry.Kind {
		case "directory":
			if entry.Path != "." {
				if err = mkdirRootPathNoLinks(r, name, 0700); err != nil {
					return report, err
				}
				if err = rememberRestoreEntry(r, name, true, &stage.created); err != nil {
					return report, err
				}
				stage.dirs[name] = true
			}
		case "file":
			if err = stage.writeBytes(name, entry.Data); err != nil {
				return report, err
			}
		case "symlink":
			if err = r.Symlink(entry.Link, name); err != nil {
				return report, err
			}
			// The ordinary entry recorder refuses links. Keep the link inode
			// itself for safe rollback, never the library inode it points to.
			info, e := r.Lstat(name)
			if e != nil {
				return report, e
			}
			st, ok := info.Sys().(*syscall.Stat_t)
			if !ok || info.Mode()&os.ModeSymlink == 0 || st.Uid != 0 || st.Gid != 0 {
				return report, errors.New("restored native WAF link identity differs")
			}
			stage.created = append(stage.created, restoreCreatedEntry{name, uint64(st.Dev), st.Ino, false})
			if err = ctx.Err(); err != nil {
				return report, err
			}
		}
		if entry.Kind != "symlink" {
			f, e := openRootPathNoLinks(r, name, os.O_RDONLY|unix.O_NONBLOCK, 0)
			if e != nil {
				return report, e
			}
			err = errors.Join(f.Chown(0, 0), f.Chmod(os.FileMode(entry.Mode)), f.Sync(), f.Close())
			if err != nil {
				return report, err
			}
		}
	}
	// Capture through held descriptors and revalidate the complete authenticated
	// contract before publishing any executable material outside the private temp.
	engine := fmt.Sprint("/proc/self/fd/", fd, "/engine")
	if _, err = captureWAFNativeBackup(ctx, engine, m.Record, m.ControlSHA256); err != nil {
		return report, err
	}
	data, err := json.Marshal(m.Record)
	if err != nil {
		return report, err
	}
	if err = stage.writeBytes("engine-record.json", data); err != nil {
		return report, err
	}
	if err = stage.syncDirectories(); err != nil {
		return report, err
	}
	if err = ctx.Err(); err != nil {
		return report, err
	}
	if err = unix.Fstatat(int(parent.Fd()), temporary, &existing, unix.AT_SYMLINK_NOFOLLOW); err != nil || existing.Dev != identity.Dev || existing.Ino != identity.Ino {
		return report, errors.New("native WAF material workspace replaced before publication")
	}
	if err = unix.Renameat2(int(parent.Fd()), temporary, int(parent.Fd()), filepath.Base(output), unix.RENAME_NOREPLACE); err != nil {
		return report, err
	}
	report.MaterialRestored, report.RestoredTreeSHA256 = true, m.Record.TreeSHA
	return report, parent.Sync()
}
