//go:build linux

package executor

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"local/panel/internal/core"
	"mime"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/crypto/scrypt"
)

const systemBackupDir = "/var/backups/panel/system"
const systemBackupMagic = "PNLBKP01"
const systemBackupMax = 256 * 1024 * 1024

type systemBackupEntry struct {
	Path   string `json:"path"`
	Mode   uint32 `json:"mode"`
	Size   int64  `json:"size"`
	SHA256 string `json:"sha256"`
}
type systemBackupManifest struct {
	Format           string                  `json:"format"`
	CreatedAt        string                  `json:"created_at"`
	Schema           int                     `json:"schema"`
	Arch             string                  `json:"arch"`
	Entries          []systemBackupEntry     `json:"entries"`
	ServiceState     *systemServiceCapture   `json:"service_state,omitempty"`
	IntrusionHistory *systemIntrusionHistory `json:"intrusion_history,omitempty"`
}
type systemSource struct{ archive, path string }

func validateBackupPassphrase(value string) error {
	if len(value) < 12 || len(value) > 256 {
		return errors.New("备份密码应为 12–256 个字符")
	}
	return nil
}
func encryptSystemBundle(plain []byte, passphrase string) ([]byte, error) {
	if e := validateBackupPassphrase(passphrase); e != nil {
		return nil, e
	}
	salt := make([]byte, 16)
	if _, e := rand.Read(salt); e != nil {
		return nil, e
	}
	key, e := scrypt.Key([]byte(passphrase), salt, 32768, 8, 1, 32)
	if e != nil {
		return nil, e
	}
	block, e := aes.NewCipher(key)
	if e != nil {
		return nil, e
	}
	a, e := cipher.NewGCM(block)
	if e != nil {
		return nil, e
	}
	nonce := make([]byte, a.NonceSize())
	if _, e = rand.Read(nonce); e != nil {
		return nil, e
	}
	header := append([]byte(systemBackupMagic), salt...)
	header = append(header, nonce...)
	return append(header, a.Seal(nil, nonce, plain, header)...), nil
}
func decryptSystemBundle(data []byte, passphrase string) ([]byte, error) {
	if e := validateBackupPassphrase(passphrase); e != nil {
		return nil, e
	}
	if len(data) < 8+16+12+16 || string(data[:8]) != systemBackupMagic {
		return nil, errors.New("不是受支持的面板备份")
	}
	salt, nonce := data[8:24], data[24:36]
	key, e := scrypt.Key([]byte(passphrase), salt, 32768, 8, 1, 32)
	if e != nil {
		return nil, e
	}
	block, e := aes.NewCipher(key)
	if e != nil {
		return nil, e
	}
	a, e := cipher.NewGCM(block)
	if e != nil {
		return nil, e
	}
	plain, e := a.Open(nil, nonce, data[36:], data[:36])
	if e != nil {
		return nil, errors.New("备份密码错误或归档已经损坏")
	}
	return plain, nil
}

func collectSystemSources(dbSnapshot string) ([]systemSource, error) {
	out := []systemSource{{"var/lib/panel/panel.db", dbSnapshot}, {"var/lib/panel/credential-key", "/var/lib/panel/credential-key"}}
	// Native WAF activation lives outside /etc/panel. Capture this exact main
	// file through the same pinned-inode reader as all other metadata. A fresh
	// installation without Nginx may omit it; every other lookup error aborts.
	if _, err := os.Lstat("/etc/nginx/nginx.conf"); err == nil {
		out = append(out, systemSource{"etc/nginx/nginx.conf", "/etc/nginx/nginx.conf"})
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	roots := []struct{ archive, path string }{{"etc/panel", "/etc/panel"}}
	for _, root := range roots {
		visited := 0
		e := filepath.WalkDir(root.path, func(path string, d fs.DirEntry, e error) error {
			if e != nil {
				return e
			}
			visited++
			if visited > systemRestoreEntryMax*4 {
				return errors.New("元数据目录扫描数量超过上限")
			}
			info, e := d.Info()
			if e != nil {
				return e
			}
			if info.Mode()&os.ModeSymlink != 0 {
				return fmt.Errorf("系统备份拒绝符号链接: %s", path)
			}
			if d.IsDir() {
				st, ok := info.Sys().(*syscall.Stat_t)
				if !ok || st.Uid != 0 || info.Mode().Perm()&0022 != 0 {
					return errors.New("元数据目录属主或写权限异常")
				}
				return nil
			}
			if path == root.path {
				return errors.New("元数据根路径不是普通目录")
			}
			if !info.Mode().IsRegular() {
				return fmt.Errorf("系统备份拒绝特殊文件: %s", path)
			}
			rel, e := filepath.Rel(root.path, path)
			if e != nil {
				return e
			}
			if len(out) >= systemRestoreEntryMax {
				return errors.New("元数据文件数量超过上限")
			}
			out = append(out, systemSource{filepath.ToSlash(filepath.Join(root.archive, rel)), path})
			return nil
		})
		if e != nil {
			return nil, e
		}
	}
	return out, nil
}

func makeSystemArchive(sources []systemSource, schema int, captures ...func([]systemServiceSpec) (systemServiceObservation, error)) ([]byte, systemBackupManifest, error) {
	return makeSystemArchiveWithIntrusionHistory(sources, schema, nil, captures...)
}

func makeSystemArchiveWithIntrusionHistory(sources []systemSource, schema int, history *systemIntrusionHistory, captures ...func([]systemServiceSpec) (systemServiceObservation, error)) ([]byte, systemBackupManifest, error) {
	manifest := systemBackupManifest{Format: "panel-backup-v1", CreatedAt: core.Now(), Schema: schema, Arch: runtime.GOARCH, Entries: []systemBackupEntry{}}
	manifest.IntrusionHistory = history
	if history != nil {
		manifest.Format = "panel-backup-v2"
	}
	if e := validateSystemSourcePaths(sources); e != nil {
		return nil, manifest, e
	}
	contents := make([][]byte, 0, len(sources))
	identities := make([]os.FileInfo, 0, len(sources))
	files, modes := map[string][]byte{}, map[string]uint32{}
	var total int64
	var observation systemServiceObservation
	for _, source := range sources {
		file, info, e := openSystemArchiveSource(source)
		if e != nil {
			return nil, manifest, e
		}
		data, e := readOpenedSystemArchiveSource(file, info, systemRestorePlainMax-total)
		e = errors.Join(e, file.Close())
		if e != nil {
			return nil, manifest, e
		}
		total += int64(len(data))
		sum := sha256.Sum256(data)
		manifest.Entries = append(manifest.Entries, systemBackupEntry{Path: source.archive, Mode: uint32(info.Mode().Perm()), Size: int64(len(data)), SHA256: hex.EncodeToString(sum[:])})
		contents = append(contents, data)
		identities = append(identities, info)
		files[source.archive], modes[source.archive] = data, uint32(info.Mode().Perm())
	}
	if len(captures) > 1 {
		return nil, manifest, errors.New("ambiguous service snapshot collector")
	}
	if len(captures) == 1 {
		specs, err := systemServiceSpecs(files)
		if err != nil {
			return nil, manifest, err
		}
		observation, err = captures[0](specs)
		if err != nil {
			return nil, manifest, err
		}
		manifest.ServiceState = &observation.Capture
		if err = validateSystemServiceCapture(manifest.ServiceState, files); err != nil {
			return nil, manifest, err
		}
	}
	var compressed bytes.Buffer
	gz := gzip.NewWriter(&compressed)
	tw := tar.NewWriter(gz)
	raw, e := json.Marshal(manifest)
	if e != nil || len(raw) > systemRestoreManifestMax {
		return nil, manifest, errors.New("元数据归档清单超过上限")
	}
	files["manifest.json"], modes["manifest.json"] = raw, 0600
	if e = validateSystemBackupManifest(manifest, files, modes); e != nil {
		return nil, manifest, e
	}
	if e := tw.WriteHeader(&tar.Header{Name: "manifest.json", Mode: 0600, Size: int64(len(raw)), ModTime: time.Unix(0, 0)}); e != nil {
		return nil, manifest, e
	}
	if _, e := tw.Write(raw); e != nil {
		return nil, manifest, e
	}
	for i, entry := range manifest.Entries {
		if e := tw.WriteHeader(&tar.Header{Name: entry.Path, Mode: int64(entry.Mode), Size: entry.Size, ModTime: time.Unix(0, 0)}); e != nil {
			return nil, manifest, e
		}
		if _, e := tw.Write(contents[i]); e != nil {
			return nil, manifest, e
		}
	}
	if e := tw.Close(); e != nil {
		return nil, manifest, e
	}
	if e := gz.Close(); e != nil {
		return nil, manifest, e
	}
	if len(captures) == 1 {
		specs, err := systemServiceSpecs(files)
		if err != nil {
			return nil, manifest, err
		}
		second, err := captures[0](specs)
		if err != nil {
			return nil, manifest, err
		}
		if err = stableSystemServiceCapture(observation, second); err != nil {
			return nil, manifest, err
		}
		// The observed services must still correspond to these exact config
		// bytes and inodes, not a stale configuration read earlier in capture.
		for n, source := range sources {
			f, info, err := openSystemArchiveSource(source)
			if err != nil {
				return nil, manifest, err
			}
			data, err := readOpenedSystemArchiveSource(f, info, systemRestorePlainMax)
			err = errors.Join(err, f.Close())
			if err != nil {
				return nil, manifest, err
			}
			a, aok := identities[n].Sys().(*syscall.Stat_t)
			b, bok := info.Sys().(*syscall.Stat_t)
			if !aok || !bok || !bytes.Equal(data, contents[n]) || a.Dev != b.Dev || a.Ino != b.Ino || a.Mode != b.Mode || a.Uid != b.Uid || a.Gid != b.Gid || a.Nlink != b.Nlink || a.Mtim != b.Mtim || a.Ctim != b.Ctim {
				return nil, manifest, errors.New("configuration changed during service snapshot; no backup published")
			}
		}
	}
	return compressed.Bytes(), manifest, nil
}

func (s *Service) createSystemBackup(ctx context.Context, in core.SystemBackupCreateRequest) (core.SystemBackup, error) {
	var result core.SystemBackup
	if !core.ValidID(in.ID) {
		return result, errors.New("系统备份标识无效")
	}
	if e := validateBackupPassphrase(in.Passphrase); e != nil {
		return result, e
	}
	lease, e := installedExecutorLease()
	if e != nil {
		return result, e
	}
	defer lease.Close()
	maintenance, e := s.backupRestoreMaintenanceLease("", "")
	if e != nil {
		return result, e
	}
	defer maintenance.Close()
	if e := os.MkdirAll(systemBackupDir, 0700); e != nil {
		return result, e
	}
	tmp, e := os.CreateTemp("/var/lib/panel-executor", "panel-db-snapshot-*.db")
	if e != nil {
		return result, e
	}
	snapshot := tmp.Name()
	tmp.Close()
	os.Remove(snapshot)
	defer os.Remove(snapshot)
	command := fmt.Sprintf(".backup '%s'", strings.ReplaceAll(snapshot, "'", "''"))
	if _, e = s.Config.Run(ctx, "/usr/bin/sqlite3", "/var/lib/panel/panel.db", command); e != nil {
		return result, fmt.Errorf("创建 SQLite 一致快照失败: %w", e)
	}
	out, e := s.Config.Run(ctx, "/usr/bin/sqlite3", snapshot, "SELECT max(version) FROM schema_migrations; PRAGMA integrity_check;")
	if e != nil {
		return result, e
	}
	lines := strings.Fields(out)
	if len(lines) < 2 || lines[len(lines)-1] != "ok" {
		return result, errors.New("SQLite 快照完整性检查失败")
	}
	schema, e := strconv.Atoi(lines[0])
	if e != nil {
		return result, e
	}
	sources, e := collectSystemSources(snapshot)
	if e != nil {
		return result, e
	}
	history, e := s.captureSystemIntrusionHistory(ctx)
	if e != nil {
		return result, e
	}
	sources, e = appendSystemIntrusionHistorySources(sources, history)
	if e != nil {
		return result, e
	}
	plain, manifest, e := makeSystemArchiveWithIntrusionHistory(sources, schema, history.History, func(specs []systemServiceSpec) (systemServiceObservation, error) {
		return captureSystemServices(ctx, s.Config.Run, specs)
	})
	if e != nil {
		return result, e
	}
	encrypted, e := encryptSystemBundle(plain, in.Passphrase)
	if e != nil {
		return result, e
	}
	// Include absent directories and empty private roots in the final paired
	// observation, not merely files that happened to exist on the first walk.
	afterHistory, e := s.captureSystemIntrusionHistory(ctx)
	if e != nil || !sameSystemIntrusionHistory(history, afterHistory) {
		return result, errors.Join(errors.New("防入侵历史在备份期间改变，未发布归档"), e)
	}
	dest := filepath.Join(systemBackupDir, in.ID+".pbackup")
	if e = atomicWrite(dest, encrypted, 0600); e != nil {
		return result, e
	}
	sum := sha256.Sum256(encrypted)
	return core.SystemBackup{ID: in.ID, Format: manifest.Format, Bytes: int64(len(encrypted)), SHA256: hex.EncodeToString(sum[:]), Files: len(manifest.Entries), Schema: schema, Arch: manifest.Arch, CreatedAt: manifest.CreatedAt}, nil
}

func openSystemBackup(id string, size int64, digest string) (*os.File, error) {
	return openSystemBackupAt(systemBackupDir, id, size, digest)
}

func openSystemBackupAt(base, id string, size int64, digest string) (*os.File, error) {
	if !filepath.IsAbs(base) || filepath.Clean(base) != base {
		return nil, errors.New("系统备份目录无效")
	}
	if !core.ValidID(id) || size < 1 || size > systemBackupMax || len(digest) != 64 {
		return nil, errors.New("系统备份参数无效")
	}
	if _, e := hex.DecodeString(digest); e != nil {
		return nil, errors.New("系统备份摘要无效")
	}
	root, e := os.OpenRoot("/")
	if e != nil {
		return nil, e
	}
	defer root.Close()
	file, e := openRootPathNoLinks(root, strings.TrimPrefix(filepath.Join(base, id+".pbackup"), "/"), os.O_RDONLY, 0)
	if e != nil {
		return nil, e
	}
	info, e := file.Stat()
	if e == nil {
		e = privateBackupEntry(info, false)
	}
	if e != nil || info.Size() != size {
		file.Close()
		return nil, errors.New("系统备份权限、类型或大小异常")
	}
	h := sha256.New()
	if n, er := io.Copy(h, io.LimitReader(file, size+1)); er != nil || n != size {
		file.Close()
		return nil, errors.New("系统备份读取期间大小变化或读取失败")
	}
	after, e := file.Stat()
	if e != nil || after.Size() != size || hex.EncodeToString(h.Sum(nil)) != digest {
		file.Close()
		return nil, errors.New("系统备份摘要不匹配")
	}
	_, e = file.Seek(0, io.SeekStart)
	if e != nil {
		file.Close()
	}
	return file, e
}

func (s *Service) systemBackupRoutes(m *http.ServeMux) {
	m.HandleFunc("POST /v1/system-backups/recovery-preview", func(w http.ResponseWriter, r *http.Request) {
		var in core.SystemRecoveryPreviewRequest
		if !readJSON(w, r, &in) {
			return
		}
		result, err := previewSystemRecovery(r.Context(), in)
		if err != nil {
			respond(w, 409, map[string]string{"error": err.Error()})
			return
		}
		respond(w, 200, result)
	})
	m.HandleFunc("POST /v1/system-backups/create", func(w http.ResponseWriter, r *http.Request) {
		var in core.SystemBackupCreateRequest
		if !readJSON(w, r, &in) {
			return
		}
		result, e := s.createSystemBackup(r.Context(), in)
		if e != nil {
			respond(w, 409, map[string]string{"error": e.Error()})
			return
		}
		respond(w, 201, result)
	})
	m.HandleFunc("GET /v1/system-backups/{id}/download", func(w http.ResponseWriter, r *http.Request) {
		size, e := strconv.ParseInt(r.URL.Query().Get("bytes"), 10, 64)
		if e != nil {
			respond(w, 400, map[string]string{"error": "备份大小无效"})
			return
		}
		file, e := openSystemBackup(r.PathValue("id"), size, r.URL.Query().Get("sha256"))
		if e != nil {
			respond(w, 409, map[string]string{"error": e.Error()})
			return
		}
		defer file.Close()
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Content-Length", strconv.FormatInt(size, 10))
		w.Header().Set("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{"filename": "panel-system-" + r.PathValue("id")[:8] + ".pbackup"}))
		http.ServeContent(w, r, "", time.Time{}, file)
	})
}
