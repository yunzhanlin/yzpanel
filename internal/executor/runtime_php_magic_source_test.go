package executor

import (
	"archive/tar"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"os"
	"path/filepath"
	"testing"
)

// This is source verification, not a PHP installation or native-compiler test.
// Actual fileinfo ELF bytes are checked separately on the Debian12 target.
func TestRuntimeMagicPinnedOfficialArchiveOutput(t *testing.T) {
	dir := os.Getenv("PANEL_QA_RUNTIME_MAGIC_SOURCE_DIR")
	if dir == "" {
		t.Skip("explicit independently verified official archives required")
	}
	if !filepath.IsAbs(dir) {
		t.Fatal("source fixture directory must be absolute")
	}
	for _, id := range []string{"php-8.2.35", "php-8.3.36"} {
		t.Run(id, func(t *testing.T) {
			spec, _ := runtimeMagicSpecification(id)
			path := filepath.Join(dir, id+".tar.gz")
			st, err := os.Lstat(path)
			if err != nil || !st.Mode().IsRegular() || st.Size() < 1 || st.Size() > 64<<20 {
				t.Fatal("source archive missing, linked or excessive", err)
			}
			f, err := os.Open(path)
			if err != nil {
				t.Fatal(err)
			}
			defer f.Close()
			sum := sha256.New()
			if _, err = io.Copy(sum, f); err != nil || hex.EncodeToString(sum.Sum(nil)) != spec.archiveSHA {
				t.Fatal("archive differs from independently verified official metadata", err)
			}
			if _, err = f.Seek(0, io.SeekStart); err != nil {
				t.Fatal(err)
			}
			z, err := gzip.NewReader(f)
			if err != nil {
				t.Fatal(err)
			}
			defer z.Close()
			tr := tar.NewReader(z)
			var raw []byte
			for {
				h, err := tr.Next()
				if err == io.EOF {
					break
				}
				if err != nil {
					t.Fatal(err)
				}
				if h.Name != id+"/"+runtimeMagicPath {
					continue
				}
				if raw != nil || h.Typeflag != tar.TypeReg || h.Size != int64(spec.rawBytes) {
					t.Fatal("official member identity changed")
				}
				raw, err = io.ReadAll(io.LimitReader(tr, int64(spec.rawBytes)+1))
				if err != nil || len(raw) != spec.rawBytes {
					t.Fatal("source read failed", err)
				}
			}
			digest := sha256.Sum256(raw)
			if hex.EncodeToString(digest[:]) != spec.inputSHA {
				t.Fatal("official generated source hash mismatch")
			}
			out, dataSHA, err := runtimeMagicStringSource(raw, spec.dataBytes, spec.nonString)
			if err != nil || dataSHA != spec.dataSHA {
				t.Fatal("official decoded payload changed", err)
			}
			digest = sha256.Sum256(out)
			if hex.EncodeToString(digest[:]) != spec.outputSHA {
				t.Fatal("canonical output differs from independent Python witness")
			}
			decoded := runtimeMagicDecodeTestOutput(t, out, spec.dataBytes, spec.nonString)
			digest = sha256.Sum256(decoded)
			if hex.EncodeToString(digest[:]) != spec.dataSHA {
				t.Fatal("independent output decoder found changed payload")
			}
			t.Logf("archive/input/output/payload SHA256 verified; exact one-dimensional size=%d; no runtime installed", len(decoded))
		})
	}
}
