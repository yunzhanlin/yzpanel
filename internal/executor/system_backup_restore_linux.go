//go:build linux

package executor

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/user"
	"path"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

const systemRestorePlainMax = 128 * 1024 * 1024
const systemRestoreManifestMax = 4 * 1024 * 1024
const systemRestoreEntryMax = 16384

// This describes authenticated control metadata only. A successful inspection
// cannot imply that website files, database data or a new machine were restored.
type SystemBackupInspection struct {
	Scope                    string   `json:"scope"`
	Format                   string   `json:"format"`
	CreatedAt                string   `json:"created_at"`
	Schema                   int      `json:"schema"`
	Architecture             string   `json:"architecture"`
	ArchitectureMatches      bool     `json:"architecture_matches"`
	Files                    int      `json:"files"`
	PlainBytes               int64    `json:"plain_bytes"`
	BundleSHA256             string   `json:"bundle_sha256"`
	WholeMachineRecovery     bool     `json:"whole_machine_recovery"`
	DestinationWritten       bool     `json:"destination_written"`
	SeparateBackupsRequired  []string `json:"separate_backups_required"`
	SourceServiceIntentKnown bool     `json:"source_service_intent_known"`
	CapturedServices         int      `json:"captured_services"`
}

type verifiedSystemBundle struct {
	manifest systemBackupManifest
	files    map[string][]byte
	bytes    int64
	digest   string
}

func validSystemArchivePath(name string) bool {
	if name == "" || path.Clean(name) != name || strings.ContainsAny(name, "\\\x00") || strings.HasPrefix(name, "/") {
		return false
	}
	return name == "var/lib/panel/panel.db" || name == "var/lib/panel/credential-key" || name == "etc/nginx/nginx.conf" || strings.HasPrefix(name, "etc/panel/")
}

// Validate the entire decompressed archive before any destination is opened for
// writing. Bound both aggregate content and archive framing, not just each file.
func verifySystemBundle(data []byte, passphrase string) (verifiedSystemBundle, error) {
	var out verifiedSystemBundle
	if len(data) > systemBackupMax {
		return out, errors.New("系统备份超过 256 MiB")
	}
	plain, err := decryptSystemBundle(data, passphrase)
	if err != nil {
		return out, err
	}
	compressed := bytes.NewReader(plain)
	gz, err := gzip.NewReader(compressed)
	if err != nil {
		return out, errors.New("备份压缩层损坏")
	}
	defer gz.Close()
	gz.Multistream(false)
	decoded := &io.LimitedReader{R: gz, N: systemRestorePlainMax + systemRestoreManifestMax + systemRestoreEntryMax*1024 + 2048}
	tr := tar.NewReader(decoded)
	files := map[string][]byte{}
	modes := map[string]uint32{}
	var total int64
	for {
		header, e := tr.Next()
		if e == io.EOF {
			break
		}
		if e != nil {
			return out, errors.New("备份归档读取失败")
		}
		name := header.Name
		if name != "manifest.json" && !validSystemArchivePath(name) || header.Typeflag != tar.TypeReg || header.Mode < 0 || header.Mode & ^int64(0777) != 0 {
			return out, errors.New("备份包含不安全路径、权限或文件类型")
		}
		if _, exists := files[name]; exists {
			return out, errors.New("备份包含重复路径")
		}
		if len(files) >= systemRestoreEntryMax+1 {
			return out, errors.New("备份文件数量超限")
		}
		limit := int64(64 * 1024 * 1024)
		if name == "manifest.json" {
			limit = systemRestoreManifestMax
		}
		if header.Size < 0 || header.Size > limit {
			return out, errors.New("备份文件大小无效")
		}
		if name != "manifest.json" {
			total += header.Size
			if total > systemRestorePlainMax {
				return out, errors.New("解压后的元数据超过 128 MiB")
			}
		}
		content, e := io.ReadAll(io.LimitReader(tr, header.Size+1))
		if e != nil || int64(len(content)) != header.Size {
			return out, errors.New("备份文件读取不完整")
		}
		files[name], modes[name] = content, uint32(header.Mode)
	}
	// Consume the gzip trailer to check CRC/length. Do not ignore another tar,
	// another gzip member or arbitrary bytes after tar's end marker.
	tail, err := io.ReadAll(io.LimitReader(decoded, 1025))
	if err != nil || len(tail) > 1024 || decoded.N == 0 || compressed.Len() != 0 || len(bytes.Trim(tail, "\x00")) != 0 {
		return out, errors.New("备份压缩校验或归档结束标记无效")
	}
	raw, ok := files["manifest.json"]
	var manifest systemBackupManifest
	if !ok || json.Unmarshal(raw, &manifest) != nil {
		return out, errors.New("备份清单无效")
	}
	if err = validateSystemBackupManifest(manifest, files, modes); err != nil {
		return out, err
	}
	sum := sha256.Sum256(data)
	return verifiedSystemBundle{manifest: manifest, files: files, bytes: total, digest: hex.EncodeToString(sum[:])}, nil
}

func validateSystemBackupManifest(manifest systemBackupManifest, files map[string][]byte, modes map[string]uint32) error {
	formatBound := manifest.Format == "panel-backup-v1" && manifest.IntrusionHistory == nil || manifest.Format == "panel-backup-v2" && manifest.IntrusionHistory != nil
	if !formatBound || manifest.Schema < 1 || manifest.Arch != "amd64" && manifest.Arch != "arm64" || len(manifest.Entries) > systemRestoreEntryMax || len(files["manifest.json"]) > systemRestoreManifestMax {
		return errors.New("备份清单无效")
	}
	if _, err := time.Parse(time.RFC3339, manifest.CreatedAt); err != nil {
		return errors.New("备份创建时间无效")
	}
	if len(files) != len(manifest.Entries)+1 {
		return errors.New("备份清单与文件数量不一致")
	}
	seen := map[string]bool{}
	var total int64
	for _, entry := range manifest.Entries {
		content, present := files[entry.Path]
		sum := sha256.Sum256(content)
		if !validSystemArchivePath(entry.Path) || !present || seen[entry.Path] || entry.Size < 0 || entry.Size > 64*1024*1024 || entry.Mode & ^uint32(0777) != 0 || int64(len(content)) != entry.Size || hex.EncodeToString(sum[:]) != entry.SHA256 || modes[entry.Path] != entry.Mode {
			return errors.New("备份文件与清单不一致")
		}
		total += entry.Size
		if total > systemRestorePlainMax {
			return errors.New("元数据内容超过 128 MiB")
		}
		for parent := path.Dir(entry.Path); parent != "."; parent = path.Dir(parent) {
			if _, isFile := files[parent]; isFile {
				return errors.New("备份文件与目录路径冲突")
			}
		}
		seen[entry.Path] = true
	}
	if !seen["var/lib/panel/panel.db"] || !seen["var/lib/panel/credential-key"] || modes["var/lib/panel/credential-key"] != 0600 || modes["var/lib/panel/panel.db"]&0037 != 0 {
		return errors.New("备份缺少面板数据库或私有主密钥")
	}
	if err := validateSystemServiceCapture(manifest.ServiceState, files); err != nil {
		return err
	}
	if err := validateSystemIntrusionHistory(manifest.IntrusionHistory, files, modes); err != nil {
		return err
	}
	return nil
}

// Pin every input path component, then validate the opened inode. Neither a
// symlink/FIFO nor a swapped Lstat/ReadFile name can supply restore secrets.
func readPrivateSystemRestoreFile(name string, limit int64) ([]byte, error) {
	if !filepath.IsAbs(name) || filepath.Clean(name) != name {
		return nil, errors.New("恢复输入必须是绝对路径")
	}
	root, err := os.OpenRoot("/")
	if err != nil {
		return nil, err
	}
	defer root.Close()
	f, err := openRootPathNoLinks(root, strings.TrimPrefix(name, "/"), os.O_RDONLY, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if err = privateBackupEntry(info, false); err != nil || info.Mode().Perm() != 0600 || info.Size() < 1 || info.Size() > limit {
		return nil, errors.New("恢复输入必须是 root 所有、单链接、0600 的有界普通文件")
	}
	raw, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil || int64(len(raw)) != info.Size() || int64(len(raw)) > limit {
		return nil, errors.New("恢复输入读取不完整或大小已变化")
	}
	return raw, nil
}

func loadSystemRestoreBundle(bundle, passphraseFile string) (verifiedSystemBundle, error) {
	raw, err := readPrivateSystemRestoreFile(passphraseFile, 258)
	if err != nil {
		return verifiedSystemBundle{}, err
	}
	pass := strings.TrimRight(string(raw), "\r\n")
	return loadSystemRestoreBundlePassword(bundle, pass)
}

func loadSystemRestoreBundlePassword(bundle, password string) (verifiedSystemBundle, error) {
	if err := validateBackupPassphrase(password); err != nil {
		return verifiedSystemBundle{}, err
	}
	data, err := readPrivateSystemRestoreFile(bundle, systemBackupMax)
	if err != nil {
		return verifiedSystemBundle{}, err
	}
	return verifySystemBundle(data, password)
}

func InspectSystemBackup(bundle, passphraseFile string) (SystemBackupInspection, error) {
	v, err := loadSystemRestoreBundle(bundle, passphraseFile)
	if err != nil {
		return SystemBackupInspection{}, err
	}
	m := v.manifest
	count := 0
	if m.ServiceState != nil {
		count = len(m.ServiceState.Services)
	}
	return SystemBackupInspection{Scope: "panel-control-metadata", Format: m.Format, CreatedAt: m.CreatedAt, Schema: m.Schema, Architecture: m.Arch, ArchitectureMatches: m.Arch == runtime.GOARCH, Files: len(m.Entries), PlainBytes: v.bytes, BundleSHA256: v.digest, SeparateBackupsRequired: []string{"website_files", "database_SQL"}, SourceServiceIntentKnown: m.ServiceState != nil, CapturedServices: count}, nil
}

type restoreCreatedEntry struct {
	path       string
	dev, inode uint64
	directory  bool
}

func rememberRestoreEntry(root *os.Root, name string, directory bool, created *[]restoreCreatedEntry) error {
	f, err := openRootPathNoLinks(root, name, os.O_RDONLY, 0)
	if err != nil {
		return err
	}
	defer f.Close()
	var st unix.Stat_t
	if err = unix.Fstat(int(f.Fd()), &st); err != nil {
		return err
	}
	*created = append(*created, restoreCreatedEntry{name, uint64(st.Dev), st.Ino, directory})
	return nil
}

// Only remove inodes created by this attempt. A concurrent unrelated file or
// replacement is retained and reported, never recursively deleted.
func rollbackSystemRestore(root *os.Root, created []restoreCreatedEntry) error {
	var errs []error
	for i := len(created) - 1; i >= 0; i-- {
		entry := created[i]
		parent, err := openRootPathNoLinks(root, path.Dir(entry.path), os.O_RDONLY|unix.O_DIRECTORY, 0)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		var st unix.Stat_t
		err = unix.Fstatat(int(parent.Fd()), path.Base(entry.path), &st, unix.AT_SYMLINK_NOFOLLOW)
		if errors.Is(err, unix.ENOENT) {
			parent.Close()
			continue
		}
		if err == nil && (uint64(st.Dev) != entry.dev || st.Ino != entry.inode) {
			err = errors.New("恢复临时路径已被替换，保留现场")
		}
		if err == nil {
			flags := 0
			if entry.directory {
				flags = unix.AT_REMOVEDIR
			}
			err = unix.Unlinkat(int(parent.Fd()), path.Base(entry.path), flags)
		}
		parent.Close()
		if err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

func writeVerifiedSystemBundle(anchor *os.File, v verifiedSystemBundle, uid, gid int) (err error) {
	root, err := os.OpenRoot("/proc/self/fd/" + strconv.Itoa(int(anchor.Fd())))
	if err != nil {
		return err
	}
	defer root.Close()
	var created []restoreCreatedEntry
	defer func() {
		if err != nil {
			err = errors.Join(err, rollbackSystemRestore(root, created))
		}
	}()
	dirs := map[string]bool{}
	for _, entry := range v.manifest.Entries {
		parts := strings.Split(path.Dir(entry.Path), "/")
		for i := range parts {
			dir := strings.Join(parts[:i+1], "/")
			if dirs[dir] {
				continue
			}
			if err = mkdirRootPathNoLinks(root, dir, 0700); err != nil {
				return err
			}
			if err = rememberRestoreEntry(root, dir, true, &created); err != nil {
				return err
			}
			dirs[dir] = true
		}
		f, e := openRootPathNoLinks(root, entry.Path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		if e != nil {
			return e
		}
		var st unix.Stat_t
		if e = unix.Fstat(int(f.Fd()), &st); e == nil {
			created = append(created, restoreCreatedEntry{entry.Path, uint64(st.Dev), st.Ino, false})
		}
		if e == nil {
			_, e = f.Write(v.files[entry.Path])
		}
		if e == nil {
			e = f.Chmod(os.FileMode(entry.Mode))
		}
		if e == nil && strings.HasPrefix(entry.Path, "var/lib/panel/") {
			e = f.Chown(uid, gid)
		}
		if e == nil {
			e = f.Sync()
		}
		e = errors.Join(e, f.Close())
		if e != nil {
			return e
		}
	}
	dataDir, err := openRootPathNoLinks(root, "var/lib/panel", os.O_RDONLY|unix.O_DIRECTORY, 0)
	if err != nil {
		return err
	}
	defer dataDir.Close()
	if err = dataDir.Chown(uid, gid); err != nil {
		return err
	}
	if err = dataDir.Chmod(0750); err != nil {
		return err
	}
	return anchor.Sync()
}

func restoreVerifiedSystemBundle(v verifiedSystemBundle, destination string) error {
	anchor, err := openPrivateBackupRoot(destination)
	if err != nil {
		return fmt.Errorf("恢复目标必须是 root 所有的私有普通目录: %w", err)
	}
	defer anchor.Close()
	entries, err := anchor.ReadDir(-1)
	if err != nil || len(entries) != 0 {
		return errors.New("恢复目标必须为空")
	}
	account, err := user.Lookup("panel")
	if err != nil {
		return errors.New("恢复前必须存在 panel 系统账户")
	}
	uid, e1 := strconv.Atoi(account.Uid)
	gid, e2 := strconv.Atoi(account.Gid)
	if e1 != nil || e2 != nil || uid < 1 || gid < 1 {
		return errors.New("panel 系统账户标识无效")
	}
	return writeVerifiedSystemBundle(anchor, v, uid, gid)
}

func extractSystemBundle(bundle, passphrase, destination string) (systemBackupManifest, error) {
	data, err := readPrivateSystemRestoreFile(bundle, systemBackupMax)
	if err != nil {
		return systemBackupManifest{}, err
	}
	v, err := verifySystemBundle(data, passphrase)
	if err != nil {
		return systemBackupManifest{}, err
	}
	return v.manifest, restoreVerifiedSystemBundle(v, destination)
}

func RestoreSystemBackup(bundle, passphraseFile, destination string) error {
	v, err := loadSystemRestoreBundle(bundle, passphraseFile)
	if err != nil {
		return err
	}
	return restoreVerifiedSystemBundle(v, destination)
}
