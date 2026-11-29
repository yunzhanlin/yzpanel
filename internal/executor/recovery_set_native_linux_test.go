//go:build linux

package executor

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"testing"

	"local/panel/internal/core"
)

func recoveryNativeFixture(t *testing.T) (string, string, string, RecoveryNativeInputs) {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("root native recovery set")
	}
	original := siteBackups
	siteBackups = filepath.Join(privateFixtureDir(t), "source")
	t.Cleanup(func() { siteBackups = original })
	input, pass, output, _, control := recoverySetTestFiles(t)
	base, err := verifySystemBundle(control, restoreTestPass)
	if err != nil {
		t.Fatal(err)
	}
	v, logs, files := nativeHistoryFixture(t)
	m := base.manifest
	for name, data := range v.files {
		base.files[name] = data
		mode := uint32(0600)
		if name != "etc/panel/security-apps/nginx-waf.json" {
			mode = 0640
		}
		m.Entries = append(m.Entries, systemBackupEntry{Path: name, Mode: mode, Size: int64(len(data)), SHA256: wafNativeBackupDigest(data)})
	}
	sort.Slice(m.Entries, func(i, j int) bool { return m.Entries[i].Path < m.Entries[j].Path })
	control = restoreFixtureCipher(t, m, base.files, "", nil, false)
	v, err = verifySystemBundle(control, restoreTestPass)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(input, control, 0600); err != nil {
		t.Fatal(err)
	}
	engine, _ := nativeBackupFixture(t)
	engine.ControlSHA256 = v.digest
	engine.Record.JobID = logs.EngineJobID
	engine.Record.Prefix = "/opt/panel/app-modules/nginx-waf/engines/" + logs.EngineJobID
	engine.Record.Architecture = v.manifest.Arch
	raw, _ := json.Marshal(engine)
	engineCipher, err := encryptSystemBundle(raw, restoreTestPass)
	if err != nil {
		t.Fatal(err)
	}
	logs.ControlSHA256 = v.digest
	logs.PolicySHA256 = wafNativeBackupDigest(v.files["etc/panel/security-apps/nginx-waf.json"])
	logCipher := nativeHistoryCipher(t, logs, files, "valid")
	inputs := RecoveryNativeInputs{Engine: filepath.Join(filepath.Dir(input), "engine.pwaf"), Logs: filepath.Join(filepath.Dir(input), "history.pwaflogs.age")}
	for name, data := range map[string][]byte{inputs.Engine: engineCipher, inputs.Logs: logCipher} {
		if err = os.WriteFile(name, data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	return input, pass, output, inputs
}

func TestRecoveryNativeSetPortableOpaqueComponents(t *testing.T) {
	input, pass, output, inputs := recoveryNativeFixture(t)
	r, err := ExportRecoverySetWithNative(context.Background(), input, pass, output, inputs)
	if err != nil || !r.Published || r.Format != recoverySetNativeFormat || r.NativeWAFComponents != 2 || r.WholeMachineRestored {
		t.Fatal(r, err)
	}
	if got, err := InspectRecoverySet(context.Background(), output, pass); err != nil || got.CipherSHA256 != r.CipherSHA256 || got.NativeWAFComponents != 2 {
		t.Fatal(got, err)
	}
	wantEngine, _ := os.ReadFile(inputs.Engine)
	wantLogs, _ := os.ReadFile(inputs.Logs)
	// Portable inspection/staging has no source engine, log or ZIP filesystem.
	for _, path := range []string{inputs.Engine, inputs.Logs, siteBackups} {
		if err = os.RemoveAll(path); err != nil {
			t.Fatal(err)
		}
	}
	stage := filepath.Join(privateFixtureDir(t), "stage")
	s, err := StageRecoverySet(context.Background(), output, pass, stage)
	if err != nil || !s.StagingPublished || s.StagedFiles != s.Members+4 || s.NativeWAFComponents != 2 || s.WholeMachineRestored {
		t.Fatal(s, err)
	}
	for name, want := range map[string][]byte{"native-waf/engine.pwaf": wantEngine, "native-waf/history.pwaflogs.age": wantLogs} {
		got, err := os.ReadFile(filepath.Join(stage, name))
		if err != nil || !bytes.Equal(got, want) {
			t.Fatal("original encrypted component changed", name, err)
		}
	}
	if _, _, err := loadRecoveryArchiveInputs(context.Background(), stage, pass); err != nil {
		t.Fatal("staged components not usable by existing recovery input loader", err)
	}
	manifestPath := filepath.Join(stage, "manifest.json")
	manifestBytes, _ := os.ReadFile(manifestPath)
	var manifest recoverySetManifest
	if err = json.Unmarshal(manifestBytes, &manifest); err != nil {
		t.Fatal(err)
	}
	manifest.Format, manifest.NativeWAF = recoverySetFormat, nil
	downgraded, _ := json.Marshal(manifest)
	os.WriteFile(manifestPath, downgraded, 0600)
	if _, _, err := loadRecoveryArchiveInputs(context.Background(), stage, pass); err == nil {
		t.Fatal("v1 downgrade hid native components")
	}
	os.WriteFile(manifestPath, manifestBytes, 0600)
	unknown := filepath.Join(stage, "native-waf/unknown")
	os.WriteFile(unknown, []byte("unexpected"), 0600)
	if _, _, err := loadRecoveryArchiveInputs(context.Background(), stage, pass); err == nil {
		t.Fatal("unknown native staged entry accepted")
	}
	os.Remove(unknown)
	if _, err := StageRecoverySet(context.Background(), output, pass, stage); err == nil {
		t.Fatal("published staging overwritten")
	}
	logPath := filepath.Join(stage, "native-waf/history.pwaflogs.age")
	damaged := append([]byte(nil), wantLogs...)
	damaged[len(damaged)-1] ^= 1
	os.WriteFile(logPath, damaged, 0600)
	if _, _, err := loadRecoveryArchiveInputs(context.Background(), stage, pass); err == nil {
		t.Fatal("staged nested component corruption accepted")
	}
	os.WriteFile(logPath, wantLogs, 0600)
	var declared recoverySetManifest
	json.Unmarshal(manifestBytes, &declared)
	declared.NativeWAF[1].SHA256 = core.Hash("different declared digest")
	changed, _ := json.Marshal(declared)
	os.WriteFile(manifestPath, changed, 0600)
	if _, _, err := loadRecoveryArchiveInputs(context.Background(), stage, pass); err == nil {
		t.Fatal("staged manifest digest change accepted")
	}
}

func TestRecoveryNativeSetClosedManifestAndBothRequired(t *testing.T) {
	components := []recoveryNativeComponent{{Kind: "engine", Path: "native-waf/engine.pwaf", Bytes: 1, SHA256: core.Hash("engine"), EngineJobID: core.ID()}, {Kind: "logs", Path: "native-waf/history.pwaflogs.age", Bytes: 1, SHA256: core.Hash("logs")}}
	components[1].EngineJobID = components[0].EngineJobID
	for _, kind := range []string{"valid", "v1", "empty", "only-engine", "swapped", "path", "hash", "size", "engine"} {
		t.Run(kind, func(t *testing.T) {
			m := recoverySetManifest{Format: recoverySetNativeFormat, NativeWAF: append([]recoveryNativeComponent(nil), components...)}
			switch kind {
			case "v1":
				m.Format = recoverySetFormat
			case "empty":
				m.NativeWAF = nil
			case "only-engine":
				m.NativeWAF = m.NativeWAF[:1]
			case "swapped":
				m.NativeWAF[0], m.NativeWAF[1] = m.NativeWAF[1], m.NativeWAF[0]
			case "path":
				m.NativeWAF[1].Path = "../history"
			case "hash":
				m.NativeWAF[1].SHA256 = "wrong"
			case "size":
				m.NativeWAF[1].Bytes = wafNativeLogCipherMax + 1
			case "engine":
				m.NativeWAF[1].EngineJobID = core.ID()
			}
			err := validateRecoveryNativeComponents(m)
			if (kind == "valid") != (err == nil) {
				t.Fatal(kind, err)
			}
		})
	}
	input, pass, output, inputs := recoveryNativeFixture(t)
	if _, err := ExportRecoverySetWithNative(context.Background(), input, pass, output, RecoveryNativeInputs{Engine: inputs.Engine}); err == nil {
		t.Fatal("partial native set accepted")
	}
	if _, err := os.Stat(output); !os.IsNotExist(err) {
		t.Fatal("partial set published", err)
	}
	if err := os.Chmod(inputs.Logs, 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := ExportRecoverySetWithNative(context.Background(), input, pass, output, inputs); err == nil {
		t.Fatal("public component accepted")
	}
	if _, err := os.Stat(output); !os.IsNotExist(err) {
		t.Fatal("invalid set published", err)
	}
}

func TestRecoveryNativePinnedInputRejectsPathReplacement(t *testing.T) {
	input, pass, _, inputs := recoveryNativeFixture(t)
	v, _, password, err := loadRecoverySetSource(input, pass)
	if err != nil {
		t.Fatal(err)
	}
	sources, err := openRecoveryNativeSources(context.Background(), inputs, password, v)
	if err != nil {
		t.Fatal(err)
	}
	defer closeRecoveryNativeSources(sources)
	data, _ := os.ReadFile(inputs.Logs)
	if err = os.Rename(inputs.Logs, inputs.Logs+".original"); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(inputs.Logs, data, 0600); err != nil {
		t.Fatal(err)
	}
	if err = sources[1].unchanged(); err == nil {
		t.Fatal("same bytes from a different named inode accepted")
	}
}
