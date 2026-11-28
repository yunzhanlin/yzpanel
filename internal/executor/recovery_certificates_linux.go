//go:build linux

package executor

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"local/panel/internal/core"
	"os"
	"os/user"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

type RecoveryCertificatesReport struct {
	SnapshotSHA256             string `json:"snapshot_sha256"`
	Certificates               int    `json:"certificates"`
	Files                      int    `json:"files"`
	FilesVerified              bool   `json:"files_verified"`
	SourceServiceIntentApplied bool   `json:"source_service_intent_applied"`
	WholeMachineRestored       bool   `json:"whole_machine_restored"`
}

type recoveryCertificatePlan map[string]map[string][]byte

func buildRecoveryCertificatePlan(ctx context.Context, v verifiedSystemBundle) (recoveryCertificatePlan, error) {
	plan := recoveryCertificatePlan{}
	db, err := openRecoverySnapshot(ctx, v.files["var/lib/panel/panel.db"])
	if err != nil {
		return plan, err
	}
	defer db.Close()
	rows, err := db.QueryContext(ctx, "SELECT id,metadata FROM certificates ORDER BY id LIMIT 1001")
	if err != nil {
		return plan, err
	}
	type row struct{ id, metadata string }
	stored := []row{}
	for rows.Next() {
		var r row
		if err = rows.Scan(&r.id, &r.metadata); err != nil {
			break
		}
		stored = append(stored, r)
	}
	err = errors.Join(err, rows.Err(), rows.Close())
	if err != nil {
		return plan, err
	}
	if len(stored) > 1000 {
		return plan, errors.New("too many recovery certificates")
	}
	for _, r := range stored {
		var saved core.Certificate
		if json.Unmarshal([]byte(r.metadata), &saved) != nil || saved.ID != r.id || !core.ValidID(r.id) {
			return plan, errors.New("invalid snapshot certificate registration")
		}
		material, e := core.SnapshotCertificateMaterial(db, v.files["var/lib/panel/credential-key"], r.id)
		if e != nil {
			return plan, errors.New("snapshot certificate key cannot be authenticated")
		}
		at, e := time.Parse(time.RFC3339, saved.CreatedAt)
		if e != nil {
			return plan, e
		}
		// Retain historical material at its original valid registration time.
		// Current validity is checked separately before any TLS activation.
		parsed, e := core.ParseCertificate(material.CertificatePEM, material.PrivateKeyPEM, at)
		if e != nil || parsed.Fingerprint != saved.Fingerprint || parsed.ChainSHA != saved.ChainSHA {
			return plan, errors.New("snapshot certificate material differs from registration")
		}
		parsed.ID, parsed.Name, parsed.CreatedAt = r.id, saved.Name, saved.CreatedAt
		metadata, e := json.Marshal(parsed)
		if e != nil {
			return plan, e
		}
		files := map[string][]byte{"chain.pem": []byte(material.CertificatePEM), "key.pem": []byte(material.PrivateKeyPEM), "manifest.json": metadata}
		base := "etc/panel/certificates/" + r.id + "/"
		count := 0
		for name := range files {
			if _, ok := v.files[base+name]; ok {
				count++
			}
		}
		if count != 0 && count != 3 {
			return plan, errors.New("partial certificate files in authenticated snapshot")
		}
		if count == 3 {
			var disk core.Certificate
			if !bytes.Equal(v.files[base+"chain.pem"], files["chain.pem"]) || !bytes.Equal(v.files[base+"key.pem"], files["key.pem"]) || json.Unmarshal(v.files[base+"manifest.json"], &disk) != nil || disk.ID != r.id || disk.Fingerprint != saved.Fingerprint || disk.ChainSHA != saved.ChainSHA {
				return plan, errors.New("snapshot certificate files differ from registered credentials")
			}
			for name := range files {
				files[name] = v.files[base+name]
			}
		}
		plan[r.id] = files
	}
	for name := range v.files {
		if strings.HasPrefix(name, "etc/panel/certificates/") {
			parts := strings.Split(name, "/")
			if len(parts) != 5 || plan[parts[3]] == nil || plan[parts[3]][parts[4]] == nil {
				return plan, errors.New("unregistered certificate file in snapshot")
			}
		}
	}
	return plan, nil
}

func recoveryCertificateExisting(ctx context.Context, dir *os.File, name string, data []byte) (bool, error) {
	fd, err := unix.Openat(int(dir.Fd()), name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	f := os.NewFile(uintptr(fd), name)
	defer f.Close()
	var before, after unix.Stat_t
	if err = unix.Fstat(int(f.Fd()), &before); err != nil {
		return false, err
	}
	mode := before.Mode & 07777
	if before.Mode&unix.S_IFMT != unix.S_IFREG || before.Uid != 0 || before.Nlink != 1 || (mode != 0600 && (name != "chain.pem" || mode != 0644)) || before.Gid != 0 || before.Size != int64(len(data)) {
		return false, errors.New("certificate destination ownership or size differs")
	}
	raw, err := io.ReadAll(&contextReader{ctx: ctx, r: io.LimitReader(f, int64(len(data))+1)})
	if err != nil {
		return false, err
	}
	if err = unix.Fstat(int(f.Fd()), &after); err != nil {
		return false, err
	}
	if !bytes.Equal(raw, data) || !sameRecoveryStageSource(before, after) {
		return false, errors.New("certificate destination changed; preserve it")
	}
	return true, nil
}

// All restored files are Root 0600, including public chains. This is accepted
// by the ordinary certificate reader and keeps partial recovery private.
func publishRecoveryCertificates(ctx context.Context, base string, plan recoveryCertificatePlan) (int, error) {
	root, err := openPrivateBackupRoot(base)
	if err != nil {
		return 0, err
	}
	defer root.Close()
	ids := make([]string, 0, len(plan))
	for id := range plan {
		if !core.ValidID(id) {
			return 0, errors.New("invalid certificate recovery identity")
		}
		if len(plan[id]) != 3 {
			return 0, errors.New("incomplete certificate recovery plan")
		}
		for _, name := range []string{"chain.pem", "key.pem", "manifest.json"} {
			if len(plan[id][name]) == 0 || len(plan[id][name]) > 32768 {
				return 0, errors.New("invalid certificate recovery file size")
			}
		}
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		dir, e := openPrivateBackupChild(root, id)
		if errors.Is(e, os.ErrNotExist) {
			continue
		}
		if e != nil {
			return 0, e
		}
		e = preflightRecoveryCertificate(ctx, dir, plan[id])
		e = errors.Join(e, dir.Close())
		if e != nil {
			return 0, e
		}
	}
	n := 0
	for _, id := range ids {
		dir, e := createPrivateBackupDirectory(base, id)
		if e != nil {
			return n, e
		}
		for _, name := range []string{"chain.pem", "key.pem", "manifest.json"} {
			data := plan[id][name]
			var exists bool
			exists, e = recoveryCertificateExisting(ctx, dir, name, data)
			if e != nil {
				break
			}
			if exists {
				n++
				continue
			}
			sum := sha256.Sum256(data)
			e = recoveryBackupPublish(ctx, dir, name, bytes.NewReader(data), int64(len(data)), hex.EncodeToString(sum[:]), nil)
			if e != nil {
				break
			}
			n++
		}
		e = errors.Join(e, dir.Close())
		if e != nil {
			return n, e
		}
	}
	return n, nil
}

func preflightRecoveryCertificate(ctx context.Context, dir *os.File, files map[string][]byte) error {
	entries, err := dir.ReadDir(-1)
	if err != nil {
		return err
	}
	for _, entry := range entries {
		if files[entry.Name()] == nil {
			return errors.New("unknown file in certificate recovery destination")
		}
	}
	for _, name := range []string{"chain.pem", "key.pem", "manifest.json"} {
		if len(files[name]) == 0 || len(files[name]) > 32768 {
			return errors.New("invalid recovery certificate file")
		}
		if _, err = recoveryCertificateExisting(ctx, dir, name, files[name]); err != nil {
			return err
		}
	}
	return nil
}

func RestoreRecoveryCertificates(ctx context.Context, bundle, passFile, coreWork string) (RecoveryCertificatesReport, error) {
	return withRecoveryPassphrase(passFile, func(password string) (RecoveryCertificatesReport, error) {
		return restoreRecoveryCertificatesPassword(ctx, bundle, password, coreWork)
	})
}

func restoreRecoveryCertificatesPassword(ctx context.Context, bundle, password, coreWork string) (RecoveryCertificatesReport, error) {
	var report RecoveryCertificatesReport
	// Same authenticated Core transaction as the other configuration stages.
	v, err := loadRecoveryServicesPassword(ctx, bundle, password, coreWork)
	if err != nil {
		return report, err
	}
	active, err := RunCommand(ctx, "/usr/bin/systemctl", "show", "panel.service", "-p", "ActiveState", "--value")
	if err != nil || strings.TrimSpace(active) != "inactive" {
		return report, errors.New("stop Core before recovering certificate material")
	}
	plan, err := buildRecoveryCertificatePlan(ctx, v)
	if err != nil {
		return report, err
	}
	a, err := user.Lookup("panel")
	if err != nil {
		return report, err
	}
	uid, err := strconv.Atoi(a.Uid)
	if err != nil || uid < 1 {
		return report, errors.New("invalid Core owner")
	}
	if err = verifyRecoveryCertificateKey(v.files["var/lib/panel/credential-key"], uint32(uid)); err != nil {
		return report, err
	}
	live, err := readRecoveryTargetSQLite(ctx, "/var/lib/panel", uint32(uid))
	if err != nil {
		return report, err
	}
	liveBundle := v
	liveBundle.files = make(map[string][]byte, len(v.files))
	for k, b := range v.files {
		liveBundle.files[k] = b
	}
	liveBundle.files["var/lib/panel/panel.db"] = live
	livePlan, err := buildRecoveryCertificatePlan(ctx, liveBundle)
	if err != nil {
		return report, err
	}
	x, _ := json.Marshal(plan)
	y, _ := json.Marshal(livePlan)
	if !bytes.Equal(x, y) {
		return report, errors.New("live certificate registration changed after Core recovery")
	}
	parent, err := openPrivateBackupRoot(filepath.Dir(certificateRoot))
	if err != nil {
		// /etc/panel has normal read-only public traversal permissions.
		r, e := os.OpenRoot("/")
		if e != nil {
			return report, e
		}
		parent, e = openRootPathNoLinks(r, "etc/panel", os.O_RDONLY|unix.O_DIRECTORY, 0)
		r.Close()
		if e != nil {
			return report, e
		}
		var st unix.Stat_t
		e = unix.Fstat(int(parent.Fd()), &st)
		if e != nil || st.Uid != 0 || st.Mode&0022 != 0 {
			parent.Close()
			return report, errors.New("unsafe certificate parent")
		}
	}
	err = unix.Mkdirat(int(parent.Fd()), "certificates", 0700)
	if errors.Is(err, unix.EEXIST) {
		err = nil
	}
	err = errors.Join(err, parent.Sync(), parent.Close())
	if err != nil {
		return report, err
	}
	report.SnapshotSHA256 = v.digest
	report.Certificates = len(plan)
	report.Files, err = publishRecoveryCertificates(ctx, certificateRoot, plan)
	if err != nil {
		return report, err
	}
	report.FilesVerified = true
	return report, nil
}

func verifyRecoveryCertificateKey(want []byte, owner uint32) error {
	r, err := os.OpenRoot("/")
	if err != nil {
		return err
	}
	defer r.Close()
	f, err := openRootPathNoLinks(r, "var/lib/panel/credential-key", os.O_RDONLY|unix.O_NONBLOCK, 0)
	if err != nil {
		return err
	}
	defer f.Close()
	var before, after unix.Stat_t
	if err = unix.Fstat(int(f.Fd()), &before); err != nil {
		return err
	}
	if before.Mode&unix.S_IFMT != unix.S_IFREG || before.Uid != owner || before.Nlink != 1 || before.Mode&07777 != 0600 || before.Size != 32 {
		return errors.New("live certificate credential key identity differs")
	}
	b, err := io.ReadAll(io.LimitReader(f, 33))
	if err != nil {
		return err
	}
	if err = unix.Fstat(int(f.Fd()), &after); err != nil {
		return err
	}
	if !sameRecoveryStageSource(before, after) || !bytes.Equal(b, want) {
		return errors.New("live credential key changed after Core recovery")
	}
	return nil
}
