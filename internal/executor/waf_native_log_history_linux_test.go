//go:build linux

package executor

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"filippo.io/age"
)

func nativeHistoryFixture(t *testing.T) (verifiedSystemBundle, wafNativeLogManifest, map[string][]byte) {
	t.Helper()
	v, engine, _ := nativePolicySourceFixture(t, "block")
	line := func(rule string) []byte {
		return []byte("2026/10/14 00:00:00 [warn] 123#123: yunzhan_waf_body rule=" + rule + " phase=2 severity=2 disruptive=1 site=" + strings.Repeat("1", 32) + "\n")
	}
	files := map[string][]byte{"current.log": line("941100"), "archives/" + strings.Repeat("1", 32) + ".log": line("942100")}
	archive := wafBodyLogArchive{ID: strings.Repeat("1", 32), CapturedAt: "2026-10-14T00:00:00Z", Bytes: int64(len(files["archives/"+strings.Repeat("1", 32)+".log"])), SHA256: wafNativeBackupDigest(files["archives/"+strings.Repeat("1", 32)+".log"]), State: "completed"}
	index, _ := json.Marshal(archive)
	m := wafNativeLogManifest{Format: wafNativeLogFormat, CreatedAt: "2026-10-14T01:00:00Z", ControlSHA256: v.digest, PolicySHA256: wafNativeBackupDigest(v.files["etc/panel/security-apps/nginx-waf.json"]), EngineJobID: engine.JobID, Revision: 17, Members: []wafNativeLogMember{{Path: "current.log", Bytes: int64(len(files["current.log"])), SHA256: wafNativeBackupDigest(files["current.log"])}, {Path: "archives/" + archive.ID + ".log", Bytes: archive.Bytes, SHA256: archive.SHA256, Archive: &archive, Index: index}}}
	return v, m, files
}

func TestNativeLogManifestRequiresExactAuthenticatedIdentity(t *testing.T) {
	for _, kind := range []string{"valid", "control", "policy", "engine", "revision", "time", "empty", "extra", "current-path", "current-index", "archive-path", "archive-state", "archive-size", "archive-hash", "duplicate", "index-null", "index-extra", "index-state", "overflow", "unknown", "duplicate-key"} {
		t.Run(kind, func(t *testing.T) {
			v, m, _ := nativeHistoryFixture(t)
			switch kind {
			case "control":
				m.ControlSHA256 = strings.Repeat("b", 64)
			case "policy":
				m.PolicySHA256 = strings.Repeat("b", 64)
			case "engine":
				m.EngineJobID = strings.Repeat("b", 32)
			case "revision":
				m.Revision++
			case "time":
				m.CreatedAt = "wrong"
			case "empty":
				m.Members = nil
			case "extra":
				m.Members = append(m.Members, m.Members[1])
			case "current-path":
				m.Members[0].Path = "../current.log"
			case "current-index":
				m.Members[0].Index = []byte("x")
			case "archive-path":
				m.Members[1].Path = "archives/../../etc/shadow"
			case "archive-state":
				m.Members[1].Archive.State = "prepared"
			case "archive-size":
				m.Members[1].Bytes++
			case "archive-hash":
				m.Members[1].SHA256 = strings.Repeat("b", 64)
			case "duplicate":
				m.Members = append(m.Members, m.Members[1])
			case "index-null":
				m.Members[1].Index = []byte("null")
			case "index-extra":
				m.Members[1].Index = append(m.Members[1].Index, []byte("{}")...)
			case "index-state":
				m.Members[1].Index = bytes.ReplaceAll(m.Members[1].Index, []byte("completed"), []byte("prepared"))
			case "overflow":
				m.Members[0].Bytes = wafBodyLogLimit + 1
			}
			raw, _ := json.Marshal(m)
			if kind == "unknown" {
				raw = append([]byte(`{"unexpected":true,`), raw[1:]...)
			}
			if kind == "duplicate-key" {
				raw = append([]byte(`{"revision":17,`), raw[1:]...)
			}
			_, r, err := decodeWAFNativeLogManifest(raw, v)
			if kind == "valid" {
				if err != nil || r.Archives != 1 || r.HistoryRestored || r.TargetCurrentLogReplaced || r.WholeMachineRestored {
					t.Fatal(r, err)
				}
			} else if err == nil {
				t.Fatal("invalid history accepted")
			}
		})
	}
}

func nativeHistoryCipher(t *testing.T, m wafNativeLogManifest, files map[string][]byte, kind string) []byte {
	t.Helper()
	var out bytes.Buffer
	r, err := age.NewScryptRecipient(restoreTestPass)
	if err != nil {
		t.Fatal(err)
	}
	encrypted, err := age.Encrypt(&out, r)
	if err != nil {
		t.Fatal(err)
	}
	gz := gzip.NewWriter(encrypted)
	tw := tar.NewWriter(gz)
	raw, _ := json.Marshal(m)
	if err = writeRecoveryTarBytes(tw, "manifest.json", raw); err != nil {
		t.Fatal(err)
	}
	for i, entry := range m.Members {
		name := entry.Path
		mode := int64(0600)
		flag := byte(tar.TypeReg)
		data := files[entry.Path]
		if i == 1 {
			switch kind {
			case "path":
				name = "../outside"
			case "mode":
				mode = 0644
			case "link":
				flag = tar.TypeSymlink
				data = nil
			case "data":
				data = bytes.Repeat([]byte{'x'}, len(data))
			}
		}
		if err = tw.WriteHeader(&tar.Header{Name: name, Mode: mode, Typeflag: flag, Size: int64(len(data)), Linkname: "outside"}); err != nil {
			t.Fatal(err)
		}
		if _, err = tw.Write(data); err != nil {
			t.Fatal(err)
		}
	}
	if kind == "extra" {
		if err = writeRecoveryTarBytes(tw, "extra", []byte("x")); err != nil {
			t.Fatal(err)
		}
	}
	if err = tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err = gz.Close(); err != nil {
		t.Fatal(err)
	}
	if kind == "trailer" {
		if _, err = encrypted.Write([]byte("extra compressed data")); err != nil {
			t.Fatal(err)
		}
	}
	if err = encrypted.Close(); err != nil {
		t.Fatal(err)
	}
	data := out.Bytes()
	if kind == "truncated" {
		data = data[:len(data)-1]
	}
	return data
}

func TestNativeLogStreamAuthenticatesEveryByteBeforeSuccess(t *testing.T) {
	for _, kind := range []string{"valid", "path", "mode", "link", "data", "extra", "trailer", "truncated", "wrong-password"} {
		t.Run(kind, func(t *testing.T) {
			v, m, files := nativeHistoryFixture(t)
			data := nativeHistoryCipher(t, m, files, kind)
			password := restoreTestPass
			if kind == "wrong-password" {
				password += "wrong"
			}
			r, err := processNativeLogStream(context.Background(), bytes.NewReader(data), password, v, nil)
			if kind == "valid" {
				if err != nil || r.PlainBytes != int64(len(files["current.log"])+len(files[m.Members[1].Path])) {
					t.Fatal(r, err)
				}
			} else if err == nil {
				t.Fatal("invalid authenticated stream accepted")
			}
		})
	}
}

func TestNativeLogSnapshotRejectsChangedOpenedFile(t *testing.T) {
	for _, kind := range []string{"valid", "append", "truncate", "same-size", "mode", "cancelled"} {
		t.Run(kind, func(t *testing.T) {
			p := filepath.Join(t.TempDir(), "source.log")
			data := []byte("metadata\n")
			if err := os.WriteFile(p, data, 0600); err != nil {
				t.Fatal(err)
			}
			f, err := os.Open(p)
			if err != nil {
				t.Fatal(err)
			}
			defer f.Close()
			entry := wafNativeLogMember{Bytes: int64(len(data)), SHA256: wafNativeBackupDigest(data)}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			switch kind {
			case "append":
				err = os.WriteFile(p, append(data, 'x'), 0600)
			case "truncate":
				err = os.Truncate(p, 1)
			case "same-size":
				err = os.WriteFile(p, bytes.Repeat([]byte{'x'}, len(data)), 0600)
			case "mode":
				err = os.Chmod(p, 0644)
			case "cancelled":
				cancel()
			}
			if err != nil {
				t.Fatal(err)
			}
			err = nativeLogCopy(ctx, f, io.Discard, entry)
			if kind == "valid" {
				if err != nil {
					t.Fatal(err)
				}
			} else if kind == "mode" {
				if err == nil {
					t.Fatal("source mode drift accepted")
				}
			} else if err == nil {
				t.Fatal("source change accepted")
			}
		})
	}
}
