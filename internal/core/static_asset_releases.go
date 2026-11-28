package core

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

const maxPanelAssetBytes = 8 << 20
const maxPanelAssetReleases = 32

var assetReleaseVersion = regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+([.-][a-z0-9]+)*$`)
var retainedAssetName = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.-]{0,160}-[A-Za-z0-9_-]{8,64}\.(js|css|woff2)$`)
var assetDigest = regexp.MustCompile(`^[0-9a-f]{64}$`)

type retainedPanelAsset struct {
	dir, name, sha, gzipSHA string
}
type retainedPanelAssets map[string][]retainedPanelAsset

// Only a managed releases/VERSION/web layout opts into compatibility lookup.
// Index bounded, read-only manifests at startup, rather than scanning releases
// for every public request. Assets are opened and hashed again before serving.
func indexRetainedPanelAssets(web string) retainedPanelAssets {
	out := retainedPanelAssets{}
	real, err := filepath.EvalSymlinks(web)
	if err != nil || filepath.Base(real) != "web" {
		return out
	}
	release := filepath.Dir(real)
	parent := filepath.Dir(release)
	if !assetReleaseVersion.MatchString(filepath.Base(release)) || filepath.Base(parent) != "releases" {
		return out
	}
	entries, err := os.ReadDir(parent)
	if err != nil || len(entries) > 1024 {
		return out
	}
	infos := []os.FileInfo{}
	for _, entry := range entries {
		if entry.IsDir() && assetReleaseVersion.MatchString(entry.Name()) {
			info, err := entry.Info()
			if err == nil && info.Mode()&os.ModeSymlink == 0 && info.Mode().Perm()&0022 == 0 {
				infos = append(infos, info)
			}
		}
	}
	sort.Slice(infos, func(i, j int) bool {
		if infos[i].ModTime().Equal(infos[j].ModTime()) {
			return infos[i].Name() > infos[j].Name()
		}
		return infos[i].ModTime().After(infos[j].ModTime())
	})
	if len(infos) > maxPanelAssetReleases {
		infos = infos[:maxPanelAssetReleases]
	}
	for _, info := range infos {
		dir := filepath.Join(parent, info.Name())
		sums, err := retainedAssetManifest(dir, info.Name())
		if err != nil {
			continue
		}
		for name, digest := range sums {
			if !strings.HasPrefix(name, "web/assets/") {
				continue
			}
			file := strings.TrimPrefix(name, "web/assets/")
			if !retainedAssetName.MatchString(file) {
				continue
			}
			out[file] = append(out[file], retainedPanelAsset{dir: dir, name: name, sha: digest, gzipSHA: sums[name+".gz"]})
		}
	}
	return out
}

func readImmutableAssetFile(root *os.Root, name string, limit int64) ([]byte, error) {
	file, err := openOrdinaryPanelAsset(root, name, true)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	b, err := io.ReadAll(io.LimitReader(file, limit+1))
	if err == nil && int64(len(b)) > limit {
		err = errors.New("asset metadata exceeds limit")
	}
	return b, err
}

func retainedAssetManifest(dir, version string) (map[string]string, error) {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	b, err := readImmutableAssetFile(root, "SHA256SUMS", 128<<10)
	if err != nil {
		return nil, err
	}
	sums := map[string]string{}
	for _, line := range strings.Split(strings.TrimSpace(string(b)), "\n") {
		parts := strings.Fields(line)
		if len(parts) != 2 || !assetDigest.MatchString(parts[0]) || sums[parts[1]] != "" {
			return nil, errors.New("invalid asset manifest")
		}
		sums[parts[1]] = parts[0]
	}
	release, err := readImmutableAssetFile(root, "RELEASE", 1024)
	if err != nil {
		return nil, err
	}
	digest := sha256.Sum256(release)
	if sums["RELEASE"] != hex.EncodeToString(digest[:]) {
		return nil, errors.New("release metadata checksum mismatch")
	}
	for _, arch := range []string{"amd64", "arm64"} {
		if string(release) == fmt.Sprintf("PANEL_FORMAT=1\nPANEL_VERSION=%s\nPANEL_OS=linux\nPANEL_ARCH=%s\n", version, arch) {
			return sums, nil
		}
	}
	return nil, errors.New("release identity mismatch")
}

func openOrdinaryPanelAsset(root *os.Root, name string, immutable bool) (*os.File, error) {
	// Reject directory/file symlinks as well as escapes. os.Root keeps the open
	// confined even if an ancestor is concurrently replaced after these checks.
	parts := strings.Split(filepath.ToSlash(name), "/")
	for i := range parts {
		part := filepath.Join(parts[:i+1]...)
		info, err := root.Lstat(part)
		if err != nil {
			return nil, err
		}
		if info.Mode()&os.ModeSymlink != 0 || (immutable && info.Mode().Perm()&0022 != 0) {
			return nil, errors.New("unsafe asset path")
		}
	}
	file, err := root.Open(name)
	if err != nil {
		return nil, err
	}
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() > maxPanelAssetBytes {
		file.Close()
		return nil, errors.New("invalid asset file")
	}
	return file, nil
}

func (a retainedPanelAsset) open(compressed bool) (*os.File, error) {
	name, digest := a.name, a.sha
	if compressed {
		name, digest = name+".gz", a.gzipSHA
	}
	if digest == "" {
		return nil, os.ErrNotExist
	}
	info, err := os.Lstat(a.dir)
	if err != nil {
		return nil, err
	}
	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 || info.Mode().Perm()&0022 != 0 {
		return nil, errors.New("unsafe release directory")
	}
	root, err := os.OpenRoot(a.dir)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	file, err := openOrdinaryPanelAsset(root, name, true)
	if err != nil {
		return nil, err
	}
	h := sha256.New()
	n, err := io.Copy(h, io.LimitReader(file, maxPanelAssetBytes+1))
	if err != nil || n > maxPanelAssetBytes || hex.EncodeToString(h.Sum(nil)) != digest {
		file.Close()
		return nil, errors.New("retained asset checksum mismatch")
	}
	if _, err := file.Seek(0, io.SeekStart); err != nil {
		file.Close()
		return nil, err
	}
	return file, nil
}
