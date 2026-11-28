//go:build linux

package executor

import (
	"archive/tar"
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"local/panel/internal/core"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"time"

	"filippo.io/age"
	"golang.org/x/sys/unix"
)

const recoverySetFormat = "panel-recovery-set-v1"
const recoverySetNativeFormat = "panel-recovery-set-v2"
const recoverySetScope = "managed-public-websites-and-registered-SQL-with-control-metadata"
const recoveryHistoryScope = "all-snapshot-registered-backup-archives-with-control-metadata"
const recoverySetPlainMax int64 = 160 * 1024 * 1024 * 1024
const recoverySetCipherMax int64 = recoverySetPlainMax + recoverySetPlainMax/50 + 16*1024*1024
const recoverySetManifestMax = 4 * 1024 * 1024

type recoverySetMember struct {
	Path    string               `json:"path"`
	Kind    string               `json:"kind"`
	Site    *core.SiteBackup     `json:"site,omitempty"`
	MySQL   *core.DatabaseBackup `json:"mysql,omitempty"`
	MariaDB *core.MariaDBBackup  `json:"mariadb,omitempty"`
	System  *core.SystemBackup   `json:"system,omitempty"`
}

type recoverySetManifest struct {
	Format                string                    `json:"format"`
	Scope                 string                    `json:"scope"`
	ID                    string                    `json:"id"`
	CreatedAt             string                    `json:"created_at"`
	Consistency           string                    `json:"consistency"`
	Snapshot              core.SystemBackup         `json:"snapshot"`
	ArchivedSitesExcluded int                       `json:"archived_sites_excluded"`
	Runtimes              []core.RecoveryRuntime    `json:"runtimes"`
	Members               []recoverySetMember       `json:"members"`
	NativeWAF             []recoveryNativeComponent `json:"native_waf,omitempty"`
}

type RecoverySetReport struct {
	ID                        string `json:"id"`
	Format                    string `json:"format"`
	Scope                     string `json:"scope"`
	Schema                    int    `json:"schema"`
	Architecture              string `json:"architecture"`
	ArchitectureMatches       bool   `json:"architecture_matches"`
	SnapshotSHA256            string `json:"snapshot_sha256"`
	Members                   int    `json:"members"`
	PlainBytes                int64  `json:"plain_bytes"`
	CipherBytes               int64  `json:"cipher_bytes"`
	CipherSHA256              string `json:"cipher_sha256"`
	Published                 bool   `json:"published"`
	RestoreDestinationWritten bool   `json:"restore_destination_written"`
	WholeMachineRestored      bool   `json:"whole_machine_restored"`
	NativeWAFComponents       int    `json:"native_waf_components"`
}

func recoverySetMembers(candidates []recoveryCandidate) ([]recoverySetMember, error) {
	if len(candidates) > recoveryPreviewLimit {
		return nil, errors.New("恢复集合资源超限")
	}
	out := make([]recoverySetMember, 0, len(candidates))
	seen := map[string]bool{}
	for _, c := range candidates {
		var member recoverySetMember
		member.Kind = c.item.Kind
		if c.system != nil && c.item.Kind != "system" {
			return nil, errors.New("recovery member has conflicting system identity")
		}
		switch c.item.Kind {
		case "site":
			if c.site == nil || !validSiteBackupIdentity(*c.site) || c.site.Format != "zip" || c.site.Files < 0 || c.site.Files > 100000 || c.site.SourceBytes < 0 || c.site.SourceBytes > 2*1024*1024*1024 || c.mysql != nil || c.maria != nil {
				return nil, errors.New("恢复集合网站备份身份无效")
			}
			member.Path = "backups/sites/" + c.site.SiteID + "/" + c.site.ID + ".zip"
			member.Site = c.site
		case "database":
			if c.mysql == nil || !validBackupIdentity(*c.mysql) || c.site != nil || c.maria != nil || c.item.RequiredVersion == "" || c.mysql.Version != c.item.RequiredVersion {
				return nil, errors.New("恢复集合 MySQL 身份或版本不一致")
			}
			member.Path = "backups/mysql/" + c.mysql.ServerID + "/" + c.mysql.ID + ".sql"
			member.MySQL = c.mysql
		case "mariadb":
			if c.maria == nil || !validMariaDBBackup(*c.maria) || c.site != nil || c.mysql != nil || c.item.RequiredVersion == "" || c.maria.Version != c.item.RequiredVersion {
				return nil, errors.New("恢复集合 MariaDB 身份或版本不一致")
			}
			member.Path = "backups/mariadb/" + c.maria.InstanceID + "/" + c.maria.ID + ".sql"
			member.MariaDB = c.maria
		case "system":
			if c.system == nil || !validRecoverySystemBackup(*c.system) || c.site != nil || c.mysql != nil || c.maria != nil {
				return nil, errors.New("invalid historical control backup identity")
			}
			member.Path = "backups/system/" + c.system.ID + ".pbackup"
			member.System = c.system
		default:
			return nil, errors.New("恢复集合成员类型无效")
		}
		if seen[member.Path] {
			return nil, errors.New("恢复集合包含重复成员")
		}
		seen[member.Path] = true
		out = append(out, member)
	}
	return out, nil
}

func recoveryMemberSizeHash(m recoverySetMember) (int64, string) {
	if m.Site != nil {
		return m.Site.Bytes, m.Site.SHA256
	}
	if m.MySQL != nil {
		return m.MySQL.Bytes, m.MySQL.SHA256
	}
	if m.MariaDB != nil {
		return m.MariaDB.Bytes, m.MariaDB.SHA256
	}
	if m.System != nil {
		return m.System.Bytes, m.System.SHA256
	}
	return -1, ""
}

func loadRecoverySetSource(bundle, passphraseFile string) (verifiedSystemBundle, []byte, string, error) {
	var empty verifiedSystemBundle
	pass, err := readPrivateSystemRestoreFile(passphraseFile, 258)
	if err != nil {
		return empty, nil, "", err
	}
	return loadRecoverySetSourcePassword(bundle, strings.TrimRight(string(pass), "\r\n"))
}

func loadRecoverySetSourcePassword(bundle, password string) (verifiedSystemBundle, []byte, string, error) {
	var empty verifiedSystemBundle
	data, err := readPrivateSystemRestoreFile(bundle, systemBackupMax)
	if err != nil {
		return empty, nil, "", err
	}
	v, err := verifySystemBundle(data, password)
	if err != nil {
		return empty, nil, "", err
	}
	return v, data, password, nil
}

func writeRecoveryTarBytes(tw *tar.Writer, name string, data []byte) error {
	if err := tw.WriteHeader(&tar.Header{Name: name, Typeflag: tar.TypeReg, Mode: 0600, Size: int64(len(data))}); err != nil {
		return err
	}
	_, err := tw.Write(data)
	return err
}

// Sources are reopened through their existing no-follow/identity verifiers.
// Hash again while copying to detect a rewrite between initial validation and
// export. Anonymous ciphertext is never published on any copy failure.
func writeRecoveryTarSource(ctx context.Context, tw *tar.Writer, m recoverySetMember, c recoveryCandidate) error {
	f, err := openRecoveryCandidate(ctx, c)
	if err != nil {
		return err
	}
	defer f.Close()
	var before, after unix.Stat_t
	if err = unix.Fstat(int(f.Fd()), &before); err != nil {
		return err
	}
	size, digest := recoveryMemberSizeHash(m)
	if err = tw.WriteHeader(&tar.Header{Name: m.Path, Typeflag: tar.TypeReg, Mode: 0600, Size: size}); err != nil {
		return err
	}
	h := sha256.New()
	buf := make([]byte, 256*1024)
	var written int64
	for written < size {
		if err = ctx.Err(); err != nil {
			return err
		}
		chunk := int64(len(buf))
		if size-written < chunk {
			chunk = size - written
		}
		n, e := io.ReadFull(f, buf[:chunk])
		if e != nil {
			return errors.New("恢复集合源读取不完整")
		}
		if _, e = tw.Write(buf[:n]); e != nil {
			return e
		}
		h.Write(buf[:n])
		written += int64(n)
	}
	var extra [1]byte
	n, e := f.Read(extra[:])
	if n != 0 || e != io.EOF {
		return errors.New("恢复集合源大小已变化")
	}
	if err = unix.Fstat(int(f.Fd()), &after); err != nil {
		return err
	}
	if before.Dev != after.Dev || before.Ino != after.Ino || before.Size != after.Size || before.Mode != after.Mode || before.Uid != after.Uid || before.Gid != after.Gid || before.Nlink != after.Nlink || before.Mtim != after.Mtim || before.Ctim != after.Ctim || hex.EncodeToString(h.Sum(nil)) != digest {
		return errors.New("恢复集合源在读取期间发生变化")
	}
	return nil
}

func streamRecoverySet(ctx context.Context, dst io.Writer, manifest recoverySetManifest, control []byte, candidates []recoveryCandidate, password string, native ...*recoveryNativeSource) error {
	raw, err := json.Marshal(manifest)
	if err != nil || len(raw) > recoverySetManifestMax {
		return errors.New("恢复集合清单超限")
	}
	if err = checkRecoverySetKDFMemory(); err != nil {
		return err
	}
	r, err := age.NewScryptRecipient(password)
	if err != nil {
		return err
	}
	// Retain age's default work factor (18); never lower it for acceptance tests.
	encrypted, err := age.Encrypt(dst, r)
	if err != nil {
		return err
	}
	gz := gzip.NewWriter(encrypted)
	tw := tar.NewWriter(gz)
	if err = writeRecoveryTarBytes(tw, "manifest.json", raw); err != nil {
		return err
	}
	if err = writeRecoveryTarBytes(tw, "control.pbackup", control); err != nil {
		return err
	}
	for i, m := range manifest.Members {
		if err = writeRecoveryTarSource(ctx, tw, m, candidates[i]); err != nil {
			return err
		}
	}
	if len(native) != len(manifest.NativeWAF) {
		return errors.New("native WAF recovery source count differs")
	}
	for i, source := range native {
		if err = source.writeTar(ctx, tw, manifest.NativeWAF[i]); err != nil {
			return err
		}
	}
	if err = ctx.Err(); err != nil {
		return err
	}
	if err = tw.Close(); err != nil {
		return err
	}
	if err = gz.Close(); err != nil {
		return err
	}
	return encrypted.Close()
}

func decodeRecoverySetManifest(raw []byte) (recoverySetManifest, error) {
	var m recoverySetManifest
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if len(raw) > recoverySetManifestMax || d.Decode(&m) != nil {
		return m, errors.New("恢复集合清单无效")
	}
	var extra any
	if d.Decode(&extra) != io.EOF || (m.Format != recoverySetFormat && m.Format != recoverySetNativeFormat) || (m.Scope != recoverySetScope && m.Scope != recoveryHistoryScope) || !core.ValidID(m.ID) || m.Consistency != "independent-artifact-times" || len(m.Members) > recoveryPreviewLimit || len(m.Runtimes) > 200 || !core.ValidSystemBackupFormat(m.Snapshot.Format) || m.Snapshot.Bytes < 1 || m.Snapshot.Bytes > systemBackupMax || m.Snapshot.ID != "" && !core.ValidID(m.Snapshot.ID) {
		return m, errors.New("恢复集合格式或范围无效")
	}
	if err := validateRecoveryNativeComponents(m); err != nil {
		return m, err
	}
	if _, err := time.Parse(time.RFC3339, m.CreatedAt); err != nil {
		return m, errors.New("恢复集合创建时间无效")
	}
	return m, nil
}

// Inspection consumes the entire authenticated age stream and gzip trailer.
// No website/SQL/control data is extracted or applied to the inspecting host.
func inspectRecoverySetStream(ctx context.Context, src io.Reader, password string) (RecoverySetReport, error) {
	return processRecoverySetStream(ctx, src, password, nil)
}

func processRecoverySetStream(ctx context.Context, src io.Reader, password string, stage *recoverySetStage) (RecoverySetReport, error) {
	var report RecoverySetReport
	if err := checkRecoverySetKDFMemory(); err != nil {
		return report, err
	}
	identity, err := age.NewScryptIdentity(password)
	if err != nil {
		return report, err
	}
	identity.SetMaxWorkFactor(18)
	plain, err := age.Decrypt(src, identity)
	if err != nil {
		return report, errors.New("恢复集合密码错误或加密头损坏")
	}
	compressed := bufio.NewReader(plain)
	gz, err := gzip.NewReader(compressed)
	if err != nil {
		return report, errors.New("恢复集合压缩层无效")
	}
	defer gz.Close()
	gz.Multistream(false)
	bounded := &io.LimitedReader{R: gz, N: recoverySetPlainMax + recoverySetManifestMax + int64(recoveryPreviewLimit+3)*1024}
	tr := tar.NewReader(bounded)
	header, err := tr.Next()
	if err != nil || header.Name != "manifest.json" || header.Typeflag != tar.TypeReg || header.Mode != 0600 || header.Size < 1 || header.Size > recoverySetManifestMax {
		return report, errors.New("恢复集合首条清单无效")
	}
	raw, err := io.ReadAll(io.LimitReader(tr, header.Size+1))
	if err != nil || int64(len(raw)) != header.Size {
		return report, errors.New("恢复集合清单读取不完整")
	}
	m, err := decodeRecoverySetManifest(raw)
	if err != nil {
		return report, err
	}
	header, err = tr.Next()
	if err != nil || header.Name != "control.pbackup" || header.Typeflag != tar.TypeReg || header.Mode != 0600 || header.Size != m.Snapshot.Bytes {
		return report, errors.New("恢复集合控制面身份无效")
	}
	control, err := io.ReadAll(io.LimitReader(tr, header.Size+1))
	if err != nil || int64(len(control)) != header.Size {
		return report, errors.New("恢复集合控制面读取不完整")
	}
	v, err := verifySystemBundle(control, password)
	if err != nil {
		return report, errors.New("恢复集合控制面认证失败")
	}
	if v.manifest.Format != m.Snapshot.Format || v.digest != m.Snapshot.SHA256 || v.manifest.Schema != m.Snapshot.Schema || v.manifest.Arch != m.Snapshot.Arch || v.manifest.CreatedAt != m.Snapshot.CreatedAt || len(v.manifest.Entries) != m.Snapshot.Files {
		return report, errors.New("恢复集合控制面与清单不一致")
	}
	inventory, candidates, err := recoveryScopeInventory(ctx, v, m.Scope)
	if err != nil {
		return report, err
	}
	expected, err := recoverySetMembers(candidates)
	if err != nil {
		return report, err
	}
	if !reflect.DeepEqual(m.Members, expected) || !reflect.DeepEqual(m.Runtimes, inventory.Runtimes) || m.ArchivedSitesExcluded != inventory.ArchivedSitesExcluded {
		return report, errors.New("恢复集合成员与认证快照不一致")
	}
	if stage != nil {
		required := int64(len(control)) + int64(len(raw))
		for _, member := range m.Members {
			size, _ := recoveryMemberSizeHash(member)
			if size < 0 || size > 4*1024*1024*1024 || size > recoverySetPlainMax-required {
				return report, errors.New("recovery staging size exceeds limits")
			}
			required += size
		}
		for _, component := range m.NativeWAF {
			if component.Bytes > recoverySetPlainMax-required {
				return report, errors.New("native WAF staging exceeds capacity")
			}
			required += component.Bytes
		}
		if err = stage.checkSpace(required); err != nil {
			return report, err
		}
		if err = stage.writeBytes("manifest.json", raw); err != nil {
			return report, err
		}
		if err = stage.writeBytes("control.pbackup", control); err != nil {
			return report, err
		}
	}
	total := int64(len(control))
	for _, member := range m.Members {
		if err = ctx.Err(); err != nil {
			return report, err
		}
		size, digest := recoveryMemberSizeHash(member)
		if size < 0 || size > 4*1024*1024*1024 || size > recoverySetPlainMax-total {
			return report, errors.New("恢复集合成员或总大小超限")
		}
		total += size
		header, err = tr.Next()
		if err != nil || header.Name != member.Path || header.Typeflag != tar.TypeReg || header.Mode != 0600 || header.Size != size {
			return report, errors.New("恢复集合成员路径、类型、权限或大小不匹配")
		}
		if err = consumeRecoverySetMember(ctx, tr, size, digest, member.Path, stage); err != nil {
			return report, err
		}
	}
	for _, component := range m.NativeWAF {
		if component.Bytes > recoverySetPlainMax-total {
			return report, errors.New("native WAF recovery set exceeds capacity")
		}
		total += component.Bytes
		header, err = tr.Next()
		if err != nil || header.Name != component.Path || header.Typeflag != tar.TypeReg || header.Mode != 0600 || header.Size != component.Bytes {
			return report, errors.New("native WAF component tar identity differs")
		}
		if err = consumeRecoveryNativeComponent(ctx, tr, component, password, v, stage); err != nil {
			return report, err
		}
	}
	if _, err = tr.Next(); err != io.EOF {
		return report, errors.New("恢复集合存在额外成员或归档损坏")
	}
	tail, err := io.ReadAll(io.LimitReader(bounded, 1025))
	if err != nil || len(tail) > 1024 || len(bytes.Trim(tail, "\x00")) != 0 || bounded.N == 0 {
		return report, errors.New("恢复集合归档结束或压缩校验无效")
	}
	if _, err = compressed.ReadByte(); err != io.EOF {
		return report, errors.New("恢复集合存在多余数据或加密认证失败")
	}
	return RecoverySetReport{ID: m.ID, Format: m.Format, Scope: m.Scope, Schema: m.Snapshot.Schema, Architecture: m.Snapshot.Arch, ArchitectureMatches: m.Snapshot.Arch == runtime.GOARCH, SnapshotSHA256: v.digest, Members: len(m.Members), PlainBytes: total, NativeWAFComponents: len(m.NativeWAF)}, nil
}

func consumeRecoverySetMember(ctx context.Context, tr io.Reader, size int64, digest, name string, stage *recoverySetStage) (err error) {
	if stage != nil && stage.collectManifest != nil {
		stage = nil
	}
	var destination *os.File
	var verify *os.File
	if stage != nil {
		if stage.verifyOnly {
			verify, err = stage.openFile(name)
		} else {
			destination, err = stage.openFile(name)
		}
		if err != nil {
			return err
		}
		if verify != nil {
			defer verify.Close()
			info, e := verify.Stat()
			if e != nil || privateBackupEntry(info, false) != nil || info.Mode().Perm() != 0600 || info.Size() != size {
				return errors.New("staged member identity invalid")
			}
		}
		if destination != nil {
			defer func() { err = errors.Join(err, destination.Close()) }()
		}
	}
	h := sha256.New()
	buf := make([]byte, 256*1024)
	var read int64
	for read < size {
		if err = ctx.Err(); err != nil {
			return err
		}
		chunk := int64(len(buf))
		if size-read < chunk {
			chunk = size - read
		}
		n, e := io.ReadFull(tr, buf[:chunk])
		if e != nil {
			return errors.New("recovery member read incomplete")
		}
		h.Write(buf[:n])
		if verify != nil {
			compared := make([]byte, n)
			if _, e = io.ReadFull(verify, compared); e != nil || !bytes.Equal(compared, buf[:n]) {
				return errors.New("staged member differs")
			}
		}
		if destination != nil {
			var writer io.Writer = destination
			if stage.resume {
				writer = recoveryResumeWriter{file: destination}
			}
			if _, err = writer.Write(buf[:n]); err != nil {
				return err
			}
		}
		read += int64(n)
	}
	if hex.EncodeToString(h.Sum(nil)) != digest {
		return errors.New("recovery member digest mismatch")
	}
	if destination != nil {
		if stage.resume {
			info, e := destination.Stat()
			if e != nil || info.Size() != size {
				return errors.New("partial member has extra bytes")
			}
		}
		return destination.Sync()
	}
	return nil
}

func ExportRecoverySet(ctx context.Context, bundle, passphraseFile, output string) (RecoverySetReport, error) {
	return exportRecoveryScope(ctx, bundle, passphraseFile, output, recoverySetScope)
}

func ExportRecoveryHistory(ctx context.Context, bundle, passphraseFile, output string) (RecoverySetReport, error) {
	return exportRecoveryScope(ctx, bundle, passphraseFile, output, recoveryHistoryScope)
}

func exportRecoveryScope(ctx context.Context, bundle, passphraseFile, output, scope string) (RecoverySetReport, error) {
	return exportRecoveryScopeWithNative(ctx, bundle, passphraseFile, output, scope, RecoveryNativeInputs{})
}

func exportRecoveryScopeWithNative(ctx context.Context, bundle, passphraseFile, output, scope string, inputs RecoveryNativeInputs) (RecoverySetReport, error) {
	var report RecoverySetReport
	if os.Geteuid() != 0 || !filepath.IsAbs(output) || filepath.Clean(output) != output || !strings.HasSuffix(output, ".prset.age") {
		return report, errors.New("恢复集合导出需 root、绝对输出路径和 .prset.age 扩展名")
	}
	v, control, password, err := loadRecoverySetSource(bundle, passphraseFile)
	if err != nil {
		return report, err
	}
	return exportRecoveryVerified(ctx, v, control, password, bundle, output, scope, inputs)
}

func exportRecoveryVerified(ctx context.Context, v verifiedSystemBundle, control []byte, password, bundle, output, scope string, inputs RecoveryNativeInputs) (RecoverySetReport, error) {
	var report RecoverySetReport
	if os.Geteuid() != 0 || !filepath.IsAbs(output) || filepath.Clean(output) != output || !strings.HasSuffix(output, ".prset.age") || validateBackupPassphrase(password) != nil {
		return report, errors.New("invalid private recovery export destination or passphrase")
	}
	native, err := openRecoveryNativeSources(ctx, inputs, password, v)
	if err != nil {
		return report, err
	}
	defer closeRecoveryNativeSources(native)
	inventory, candidates, err := recoveryScopeInventory(ctx, v, scope)
	if err != nil {
		return report, err
	}
	if scope == recoverySetScope {
		inventory, err = verifyRecoveryCandidates(ctx, inventory, candidates)
		if err != nil {
			return report, err
		}
		if inventory.Blocked != 0 {
			return report, fmt.Errorf("恢复集合有 %d 项缺失或未通过，拒绝导出", inventory.Blocked)
		}
	} else {
		for _, c := range candidates {
			f, e := openRecoveryCandidate(ctx, c)
			if e != nil {
				return report, e
			}
			if e = f.Close(); e != nil {
				return report, e
			}
		}
	}
	members, err := recoverySetMembers(candidates)
	if err != nil {
		return report, err
	}
	total := int64(len(control))
	for _, m := range members {
		size, _ := recoveryMemberSizeHash(m)
		if size < 0 || size > recoverySetPlainMax-total {
			return report, errors.New("恢复集合大小超过 160 GiB")
		}
		total += size
	}
	manifest := recoverySetManifest{Format: recoverySetFormat, Scope: scope, ID: core.ID(), CreatedAt: core.Now(), Consistency: "independent-artifact-times", Snapshot: core.SystemBackup{Format: v.manifest.Format, Bytes: int64(len(control)), SHA256: v.digest, Files: len(v.manifest.Entries), Schema: v.manifest.Schema, Arch: v.manifest.Arch, CreatedAt: v.manifest.CreatedAt}, ArchivedSitesExcluded: inventory.ArchivedSitesExcluded, Runtimes: inventory.Runtimes, Members: members}
	if len(native) != 0 {
		manifest.Format = recoverySetNativeFormat
		for _, source := range native {
			manifest.NativeWAF = append(manifest.NativeWAF, source.component)
			if source.component.Bytes > recoverySetPlainMax-total {
				return report, errors.New("native WAF output exceeds capacity")
			}
			total += source.component.Bytes
		}
	}
	name := strings.TrimSuffix(filepath.Base(bundle), ".pbackup")
	if core.ValidID(name) {
		manifest.Snapshot.ID = name
	}
	dir, err := openPrivateBackupRoot(filepath.Dir(output))
	if err != nil {
		return report, err
	}
	defer dir.Close()
	var existing unix.Stat_t
	if err = unix.Fstatat(int(dir.Fd()), filepath.Base(output), &existing, unix.AT_SYMLINK_NOFOLLOW); err == nil {
		return report, errors.New("恢复集合目标已存在，拒绝覆盖")
	} else if !errors.Is(err, unix.ENOENT) {
		return report, err
	}
	var fs unix.Statfs_t
	if err = unix.Fstatfs(int(dir.Fd()), &fs); err != nil {
		return report, err
	}
	if fs.Bsize <= 0 || fs.Bavail > uint64((1<<63-1)/fs.Bsize) || int64(fs.Bavail)*fs.Bsize < total+total/50+recoverySetManifestMax+int64(len(members)+3)*1024 {
		return report, errors.New("恢复集合输出空间不足")
	}
	fd, err := unix.Openat(int(dir.Fd()), ".", unix.O_TMPFILE|unix.O_RDWR|unix.O_CLOEXEC, 0600)
	if err != nil {
		return report, errors.New("恢复集合文件系统不支持安全匿名暂存")
	}
	f := os.NewFile(uintptr(fd), "encrypted recovery set")
	defer f.Close()
	h := sha256.New()
	counter := &countingWriter{Writer: io.MultiWriter(f, h)}
	if err = streamRecoverySet(ctx, counter, manifest, control, candidates, password, native...); err != nil {
		return report, err
	}
	if counter.N > recoverySetCipherMax {
		return report, errors.New("恢复集合密文大小超限")
	}
	if err = f.Sync(); err != nil {
		return report, err
	}
	if _, err = f.Seek(0, io.SeekStart); err != nil {
		return report, err
	}
	report, err = inspectRecoverySetStream(ctx, f, password)
	if err != nil {
		return report, err
	}
	report.CipherBytes, report.CipherSHA256 = counter.N, hex.EncodeToString(h.Sum(nil))
	if err = ctx.Err(); err != nil {
		return report, err
	}
	if err = unix.Linkat(fd, "", int(dir.Fd()), filepath.Base(output), unix.AT_EMPTY_PATH); err != nil {
		return report, errors.New("恢复集合发布失败，目标可能已存在；原文件保持")
	}
	report.Published = true
	if err = dir.Sync(); err != nil {
		return report, errors.New("恢复集合已发布，但目录同步失败；请核对同一路径，勿重做导出")
	}
	return report, nil
}

func InspectRecoverySet(ctx context.Context, bundle, passphraseFile string) (RecoverySetReport, error) {
	var empty RecoverySetReport
	if os.Geteuid() != 0 {
		return empty, errors.New("恢复集合检查需 root")
	}
	pass, err := readPrivateSystemRestoreFile(passphraseFile, 258)
	if err != nil {
		return empty, err
	}
	password := strings.TrimRight(string(pass), "\r\n")
	return inspectRecoverySetPassword(ctx, bundle, password)
}

func inspectRecoverySetPassword(ctx context.Context, bundle, password string) (RecoverySetReport, error) {
	var empty RecoverySetReport
	if os.Geteuid() != 0 {
		return empty, errors.New("recovery inspection requires root")
	}
	err := validateBackupPassphrase(password)
	if err != nil {
		return empty, err
	}
	if !filepath.IsAbs(bundle) || filepath.Clean(bundle) != bundle {
		return empty, errors.New("恢复集合输入路径无效")
	}
	root, err := os.OpenRoot("/")
	if err != nil {
		return empty, err
	}
	defer root.Close()
	f, err := openRootPathNoLinks(root, strings.TrimPrefix(bundle, "/"), os.O_RDONLY, 0)
	if err != nil {
		return empty, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || privateBackupEntry(info, false) != nil || info.Mode().Perm() != 0600 || info.Size() < 1 || info.Size() > recoverySetCipherMax {
		return empty, errors.New("恢复集合必须是 root 单链接0600有界普通文件")
	}
	h := sha256.New()
	counter := &countingReader{reader: io.TeeReader(io.LimitReader(f, info.Size()+1), h)}
	report, err := inspectRecoverySetStream(ctx, counter, password)
	if err != nil {
		return empty, err
	}
	if counter.n != info.Size() {
		return empty, errors.New("恢复集合读取大小不完整或已变化")
	}
	report.CipherBytes, report.CipherSHA256 = counter.n, hex.EncodeToString(h.Sum(nil))
	return report, nil
}

type countingReader struct {
	reader io.Reader
	n      int64
}

func (r *countingReader) Read(p []byte) (int, error) {
	n, err := r.reader.Read(p)
	r.n += int64(n)
	return n, err
}
