//go:build linux

package executor

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

const recoveryEvidenceRoot = "/var/lib/panel-recovery-evidence"

// A derived receipt repeats source paths/digests and adds a short reason to
// each accepted entry. The original source manifest remains capped at 4 MiB.
// Allow at most 128 bytes of derived overhead per original entry plus the
// fixed receipt header and one generated provenance-index descriptor. This
// does not change source file/count/plaintext limits or any runtime budget.
const recoveryEvidenceManifestMax = systemRestoreManifestMax + systemRestoreEntryMax*128 + 4096
const recoveryEvidenceReasonMax = 96

type RecoveryEvidenceReport struct {
	SnapshotSHA256           string `json:"snapshot_sha256"`
	ManifestFile             string `json:"manifest_file"`
	Files                    int    `json:"files"`
	EvidencePreserved        bool   `json:"evidence_preserved"`
	LiveConfigurationApplied bool   `json:"live_configuration_applied"`
	WholeMachineRestored     bool   `json:"whole_machine_restored"`
}
type recoveryEvidenceEntry struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
	Bytes  int    `json:"bytes"`
	Reason string `json:"reason"`
}
type recoveryEvidenceManifest struct {
	Format         string                  `json:"format"`
	Scope          string                  `json:"scope"`
	SnapshotSHA256 string                  `json:"snapshot_sha256"`
	Entries        []recoveryEvidenceEntry `json:"entries"`
}

func marshalRecoveryEvidenceManifest(m recoveryEvidenceManifest) ([]byte, error) {
	if len(m.Entries) > systemRestoreEntryMax+1 {
		return nil, errors.New("historical manifest entry count exceeds bound")
	}
	for _, entry := range m.Entries {
		if len(entry.Reason) > recoveryEvidenceReasonMax {
			return nil, errors.New("historical evidence reason exceeds bound")
		}
		// Reasons are internal ASCII codes. Escaped/control/unicode expansion
		// must not invalidate the derived per-entry overhead bound.
		for _, c := range entry.Reason {
			if c < 0x20 || c > 0x7e || c == '"' || c == '\\' {
				return nil, errors.New("historical evidence reason is not canonical")
			}
		}
	}
	raw, err := json.Marshal(m)
	if err != nil || len(raw) > recoveryEvidenceManifestMax {
		return nil, errors.New("historical manifest exceeds derived bound")
	}
	return raw, nil
}

func buildRecoveryEvidencePlan(ctx context.Context, v verifiedSystemBundle) (map[string][]byte, recoveryEvidenceManifest, error) {
	files := map[string][]byte{}
	m := recoveryEvidenceManifest{Format: "panel-recovery-evidence-v1", Scope: "inert-source-machine-history-not-executable-recovery", SnapshotSHA256: v.digest, Entries: []recoveryEvidenceEntry{}}
	if v.manifest.ServiceState == nil {
		return files, m, errors.New("historical service intent is unknown")
	}
	// Validate the complete inert alias set before selecting any evidence.
	modes := map[string]uint32{}
	for _, e := range v.manifest.Entries {
		modes[e.Path] = e.Mode
	}
	if err := validateSystemIntrusionHistory(v.manifest.IntrusionHistory, v.files, modes); err != nil {
		return files, m, err
	}
	db, err := openRecoverySnapshot(ctx, v.files["var/lib/panel/panel.db"])
	if err != nil {
		return files, m, err
	}
	defer db.Close()
	rows, err := db.QueryContext(ctx, "SELECT id,status FROM sites ORDER BY id LIMIT 1001")
	if err != nil {
		return files, m, err
	}
	archived := map[string]bool{}
	for rows.Next() {
		var id, state string
		if err = rows.Scan(&id, &state); err != nil {
			break
		}
		archived[id] = state == "archived"
	}
	err = errors.Join(err, rows.Err(), rows.Close())
	if err != nil {
		return files, m, err
	}
	inactive := map[string]bool{}
	for _, s := range v.manifest.ServiceState.Services {
		if s.Kind == "php" {
			inactive[s.ResourceID] = s.ActiveState == "inactive" && s.SubState == "dead" && (s.Startup == "disabled" || s.Startup == "masked" || s.Startup == "static")
		}
	}
	ids := `[a-f0-9]{32}`
	waf := regexp.MustCompile(`^etc/panel/security-apps/waf-backups/` + ids + `/(manifest\.json|index\.json|[0-9]{3}\.conf)$`)
	apache := regexp.MustCompile(`^etc/panel/apache/\.archive-transactions/` + ids + `/exchange\.conf$`)
	site := regexp.MustCompile(`^etc/panel/sites-archive/(` + ids + `)\.conf$`)
	bind := regexp.MustCompile(`^etc/panel/php-sites/bindings/(` + ids + `)\.json$`)
	restore := regexp.MustCompile(`^etc/panel/php-sites/restore-bindings/` + ids + `\.json$`)
	names := make([]string, 0, len(v.files))
	for name := range v.files {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		reason := ""
		switch {
		case strings.HasPrefix(name, systemIntrusionHistoryPrefix):
			reason = "source-intrusion-history-inert-only"
		case name == "etc/panel/.first-login.lock":
			reason = "source-lock-placeholder"
		case waf.MatchString(name):
			reason = "prior-waf-configuration-backup"
		case apache.MatchString(name):
			reason = "source-apache-archive-exchange-evidence"
		case restore.MatchString(name):
			reason = "source-restore-binding-evidence"
		case site.MatchString(name):
			if !archived[site.FindStringSubmatch(name)[1]] {
				return files, m, errors.New("historical site configuration is not archived in snapshot")
			}
			reason = "archived-site-configuration-only"
		case bind.MatchString(name):
			id := bind.FindStringSubmatch(name)[1]
			if _, known := archived[id]; !known {
				// Unknown/foreign source bytes remain forensic evidence only.
				// No resource, identity or executable binding is inferred.
				reason = "unmanaged-source-binding-evidence-only"
			} else if archived[id] {
				reason = "archived-site-php-binding"
			}
		case strings.HasPrefix(name, "etc/panel/php-sites/"):
			parts := strings.Split(name, "/")
			if len(parts) == 5 && (parts[4] == "fpm.conf" || parts[4] == "pool.json") && inactive[parts[3]] {
				reason = "inactive-source-php-pool"
			}
		}
		if reason == "" {
			continue
		}
		data := v.files[name]
		limit := 1024 * 1024
		if reason == "source-intrusion-history-inert-only" {
			limit = 64 * 1024 * 1024
		}
		if len(data) > limit {
			return files, m, errors.New("historical evidence file exceeds limit")
		}
		sum := sha256.Sum256(data)
		files[name] = data
		m.Entries = append(m.Entries, recoveryEvidenceEntry{Path: name, SHA256: hex.EncodeToString(sum[:]), Bytes: len(data), Reason: reason})
	}
	if v.manifest.IntrusionHistory != nil {
		// Preserve empty-directory/origin pins as inert JSON beside the bytes,
		// never as recreated live directories or new-machine authorization.
		raw, e := json.Marshal(v.manifest.IntrusionHistory)
		if e != nil || len(raw) > systemRestoreManifestMax {
			return files, m, errors.New("历史来源清单超限")
		}
		name := systemIntrusionHistoryPrefix + "source-index.json"
		if _, exists := files[name]; exists {
			return files, m, errors.New("历史来源索引名称冲突")
		}
		files[name] = raw
		m.Entries = append(m.Entries, recoveryEvidenceEntry{Path: name, SHA256: hardeningJournalDigest(raw), Bytes: len(raw), Reason: "source-intrusion-origin-inert-only"})
	}
	_, err = marshalRecoveryEvidenceManifest(m)
	return files, m, err
}

func publishRecoveryEvidence(ctx context.Context, base string, files map[string][]byte, m recoveryEvidenceManifest) error {
	raw, err := marshalRecoveryEvidenceManifest(m)
	if err != nil {
		return err
	}
	anchor, err := openPrivateBackupRoot(base)
	if err != nil {
		return err
	}
	defer anchor.Close()
	r, err := os.OpenRoot("/proc/self/fd/" + strconv.Itoa(int(anchor.Fd())))
	if err != nil {
		return err
	}
	defer r.Close()
	items := make(map[string][]byte, len(files)+1)
	for name, data := range files {
		if !validSystemArchivePath(name) || !strings.HasPrefix(name, "etc/panel/") {
			return errors.New("evidence destination outside metadata scope")
		}
		items[name] = data
	}
	sumManifest := sha256.Sum256(raw)
	items["manifest-"+hex.EncodeToString(sumManifest[:])+".json"] = raw
	names := make([]string, 0, len(items))
	for name := range items {
		names = append(names, name)
	}
	sort.Strings(names)
	// Preflight all already present leaves before publishing any file.
	for _, name := range names {
		f, e := openRootPathNoLinks(r, name, os.O_RDONLY|unix.O_NONBLOCK, 0)
		if errors.Is(e, os.ErrNotExist) {
			continue
		}
		if e != nil {
			return e
		}
		var st unix.Stat_t
		e = unix.Fstat(int(f.Fd()), &st)
		f.Close()
		if e != nil {
			return e
		}
		if st.Mode&unix.S_IFMT != unix.S_IFREG || st.Uid != 0 || st.Gid != 0 || st.Nlink != 1 || st.Mode&07777 != 0600 {
			return errors.New("unsafe existing evidence leaf")
		}
		parent, e := openRootPathNoLinks(r, filepath.Dir(name), os.O_RDONLY|unix.O_DIRECTORY, 0)
		if e != nil {
			return e
		}
		sum := sha256.Sum256(items[name])
		_, e = recoveryBackupExisting(ctx, parent, filepath.Base(name), int64(len(items[name])), hex.EncodeToString(sum[:]))
		parent.Close()
		if e != nil {
			return e
		}
	}
	for _, name := range names {
		parts := strings.Split(filepath.Dir(name), "/")
		if filepath.Dir(name) != "." {
			for i := range parts {
				dir := strings.Join(parts[:i+1], "/")
				f, e := openRootPathNoLinks(r, dir, os.O_RDONLY|unix.O_DIRECTORY, 0)
				if errors.Is(e, os.ErrNotExist) {
					if e = mkdirRootPathNoLinks(r, dir, 0700); e != nil {
						return e
					}
					f, e = openRootPathNoLinks(r, dir, os.O_RDONLY|unix.O_DIRECTORY, 0)
				}
				if e != nil {
					return e
				}
				st, e := f.Stat()
				f.Close()
				if e != nil || privateBackupEntry(st, true) != nil {
					return errors.New("unsafe evidence parent")
				}
			}
		}
		parent, e := openRootPathNoLinks(r, filepath.Dir(name), os.O_RDONLY|unix.O_DIRECTORY, 0)
		if e != nil {
			return e
		}
		sum := sha256.Sum256(items[name])
		e = recoveryBackupPublish(ctx, parent, filepath.Base(name), bytes.NewReader(items[name]), int64(len(items[name])), hex.EncodeToString(sum[:]), nil)
		e = errors.Join(e, parent.Close())
		if e != nil {
			return e
		}
	}
	return anchor.Sync()
}

func RetainRecoveryEvidence(ctx context.Context, bundle, passFile, coreWork string) (RecoveryEvidenceReport, error) {
	return withRecoveryPassphrase(passFile, func(password string) (RecoveryEvidenceReport, error) {
		return retainRecoveryEvidencePassword(ctx, bundle, password, coreWork)
	})
}

func retainRecoveryEvidencePassword(ctx context.Context, bundle, password, coreWork string) (RecoveryEvidenceReport, error) {
	var out RecoveryEvidenceReport
	v, err := loadRecoveryServicesPassword(ctx, bundle, password, coreWork)
	if err != nil {
		return out, err
	}
	files, m, err := buildRecoveryEvidencePlan(ctx, v)
	if err != nil {
		return out, err
	}
	r, err := os.OpenRoot("/")
	if err != nil {
		return out, err
	}
	defer r.Close()
	parent, err := openRootPathNoLinks(r, "var/lib", os.O_RDONLY|unix.O_DIRECTORY, 0)
	if err != nil {
		return out, err
	}
	defer parent.Close()
	err = unix.Mkdirat(int(parent.Fd()), "panel-recovery-evidence", 0700)
	if err != nil && !errors.Is(err, unix.EEXIST) {
		return out, err
	}
	root, err := openPrivateBackupRoot(recoveryEvidenceRoot)
	if err != nil {
		return out, err
	}
	defer root.Close()
	if len(v.digest) != 64 {
		return out, errors.New("invalid evidence source digest")
	}
	err = unix.Mkdirat(int(root.Fd()), v.digest, 0700)
	if err != nil && !errors.Is(err, unix.EEXIST) {
		return out, err
	}
	if err = root.Sync(); err != nil {
		return out, err
	}
	base := filepath.Join(recoveryEvidenceRoot, v.digest)
	if err = publishRecoveryEvidence(ctx, base, files, m); err != nil {
		return out, err
	}
	out.SnapshotSHA256 = v.digest
	raw, err := marshalRecoveryEvidenceManifest(m)
	if err != nil {
		return out, err
	}
	sum := sha256.Sum256(raw)
	out.ManifestFile = "manifest-" + hex.EncodeToString(sum[:]) + ".json"
	out.Files = len(files)
	out.EvidencePreserved = true
	return out, nil
}
