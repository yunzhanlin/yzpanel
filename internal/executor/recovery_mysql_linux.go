//go:build linux

package executor

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"local/panel/internal/core"
	"os"
	"os/user"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

type RecoveryMySQLReport struct {
	SetID                  string `json:"set_id"`
	SnapshotSHA256         string `json:"snapshot_sha256"`
	Phase                  string `json:"phase"`
	Servers                int    `json:"servers"`
	Databases              int    `json:"databases"`
	Accounts               int    `json:"accounts"`
	QuarantinedDatabases   int    `json:"quarantined_databases"`
	MySQLReconstructed     bool   `json:"mysql_reconstructed"`
	ControlMetadataApplied bool   `json:"control_metadata_applied"`
	WholeMachineRestored   bool   `json:"whole_machine_restored"`
}

type recoveryMySQLServerState struct {
	Phase        string                   `json:"phase"`
	ConfigDevice uint64                   `json:"config_device"`
	ConfigInode  uint64                   `json:"config_inode"`
	StoppedData  *recoverySQLStoppedProof `json:"stopped_data,omitempty"`
}
type recoveryMySQLDatabaseState struct {
	Phase      string `json:"phase"`
	DumpDigest string `json:"dump_digest"`
}
type recoveryMySQLJournal struct {
	Report    RecoveryMySQLReport                   `json:"report"`
	Stage     string                                `json:"staging_directory"`
	Servers   map[string]recoveryMySQLServerState   `json:"servers"`
	Databases map[string]recoveryMySQLDatabaseState `json:"databases"`
	UpdatedAt string                                `json:"updated_at"`
}

// Reauthenticate the control and every member. A previously published staging
// directory is not sufficient evidence after an operator may have changed it.
func loadRecoveryMySQLInputs(ctx context.Context, stage, passFile string) (verifiedSystemBundle, recoverySetManifest, recoveryMySQLPlan, error) {
	password, err := recoveryPassphraseFile(passFile)
	if err != nil {
		return verifiedSystemBundle{}, recoverySetManifest{}, recoveryMySQLPlan{}, err
	}
	return loadRecoveryMySQLInputsPassword(ctx, stage, password)
}

func loadRecoveryMySQLInputsPassword(ctx context.Context, stage, password string) (verifiedSystemBundle, recoverySetManifest, recoveryMySQLPlan, error) {
	v, m, err := loadRecoveryArchiveInputsPassword(ctx, stage, password)
	var p recoveryMySQLPlan
	if err != nil {
		return v, m, p, err
	}
	if m.Scope != recoverySetScope {
		return v, m, p, errors.New("history supplement cannot reconstruct running business components")
	}
	p, err = buildRecoveryMySQLPlan(ctx, v, m)
	return v, m, p, err
}

func loadRecoveryArchiveInputs(ctx context.Context, stage, passFile string) (verifiedSystemBundle, recoverySetManifest, error) {
	pass, err := readPrivateSystemRestoreFile(passFile, 258)
	if err != nil {
		return verifiedSystemBundle{}, recoverySetManifest{}, err
	}
	return loadRecoveryArchiveInputsPassword(ctx, stage, strings.TrimRight(string(pass), "\r\n"))
}

func loadRecoveryArchiveInputsPassword(ctx context.Context, stage, password string) (verifiedSystemBundle, recoverySetManifest, error) {
	var v verifiedSystemBundle
	var m recoverySetManifest
	anchor, err := openPrivateBackupRoot(stage)
	if err != nil {
		return v, m, err
	}
	defer anchor.Close()
	raw, err := readPrivateSystemRestoreFile(filepath.Join(stage, "manifest.json"), recoverySetManifestMax)
	if err != nil {
		return v, m, err
	}
	m, err = decodeRecoverySetManifest(raw)
	if err != nil {
		return v, m, err
	}
	v, err = loadSystemRestoreBundlePassword(filepath.Join(stage, "control.pbackup"), password)
	if err != nil {
		return v, m, err
	}
	if v.manifest.Format != m.Snapshot.Format || v.digest != m.Snapshot.SHA256 || v.manifest.Schema != m.Snapshot.Schema || v.manifest.Arch != m.Snapshot.Arch || len(v.manifest.Entries) != m.Snapshot.Files || v.manifest.CreatedAt != m.Snapshot.CreatedAt {
		return v, m, errors.New("staged control identity does not match recovery set")
	}
	inventory, candidates, err := recoveryScopeInventory(ctx, v, m.Scope)
	if err != nil {
		return v, m, err
	}
	expected, err := recoverySetMembers(candidates)
	if err != nil || !reflect.DeepEqual(expected, m.Members) || !reflect.DeepEqual(inventory.Runtimes, m.Runtimes) || inventory.ArchivedSitesExcluded != m.ArchivedSitesExcluded {
		return v, m, errors.New("staged manifest does not match authenticated snapshot")
	}
	for _, member := range m.Members {
		f, e := openRecoveryStagedMember(ctx, stage, member)
		if e != nil {
			return v, m, e
		}
		f.Close()
	}
	if err = verifyRecoveryStagedNativePassword(ctx, stage, password, m, v); err != nil {
		return v, m, err
	}
	return v, m, nil
}

func openRecoveryStagedMember(ctx context.Context, stage string, m recoverySetMember) (*os.File, error) {
	root, err := os.OpenRoot(stage)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	f, err := openRootPathNoLinks(root, m.Path, os.O_RDONLY, 0)
	if err != nil {
		return nil, err
	}
	good := false
	defer func() {
		if !good {
			f.Close()
		}
	}()
	st, err := f.Stat()
	size, digest := recoveryMemberSizeHash(m)
	if err != nil || privateBackupEntry(st, false) != nil || st.Mode().Perm() != 0600 || st.Size() != size {
		return nil, errors.New("staged recovery member ownership or size mismatch")
	}
	var before, after unix.Stat_t
	if err = unix.Fstat(int(f.Fd()), &before); err != nil {
		return nil, err
	}
	h := sha256.New()
	n, err := io.Copy(h, &contextReader{ctx: ctx, r: io.LimitReader(f, size+1)})
	if err != nil {
		return nil, err
	}
	if err = unix.Fstat(int(f.Fd()), &after); err != nil {
		return nil, err
	}
	if n != size || hex.EncodeToString(h.Sum(nil)) != digest || !sameRecoveryStageSource(before, after) {
		return nil, errors.New("staged recovery member changed or failed SHA-256")
	}
	if _, err = f.Seek(0, io.SeekStart); err != nil {
		return nil, err
	}
	good = true
	return f, nil
}

func requirePristineRecoveryMySQL(ctx context.Context) error {
	active, err := RunCommand(ctx, "/usr/bin/systemctl", "show", "panel.service", "-p", "ActiveState", "--value")
	if err != nil || strings.TrimSpace(active) != "inactive" {
		return errors.New("stop panel.service before reconstructing SQL; the runtime installation units may continue independently")
	}
	account, err := user.Lookup("panel")
	if err != nil {
		return err
	}
	uid, err := strconv.Atoi(account.Uid)
	if err != nil {
		return err
	}
	raw, err := readRecoveryTargetSQLite(ctx, "/var/lib/panel", uint32(uid))
	if err != nil {
		return err
	}
	db, err := openRecoverySnapshot(ctx, raw)
	if err != nil {
		return err
	}
	defer db.Close()
	var integrity string
	if err = db.QueryRowContext(ctx, "PRAGMA integrity_check").Scan(&integrity); err != nil || integrity != "ok" {
		return errors.New("target control database integrity failed")
	}
	for _, table := range []string{"sites", "mysql_servers", "mysql_databases", "mysql_accounts"} {
		var n int
		if err = db.QueryRowContext(ctx, "SELECT count(*) FROM "+table).Scan(&n); err != nil || n != 0 {
			return errors.New("SQL reconstruction requires a new installation without business resources")
		}
	}
	return nil
}

func recoveryMySQLWriteCredential(path string, c mysqlCredential) error {
	if old, err := readPrivateSystemRestoreFile(path, 4096); err == nil {
		var actual mysqlCredential
		if json.Unmarshal(old, &actual) != nil || actual != c {
			return errors.New("existing reconstruction credential differs; preserving it")
		}
		return nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	b, err := json.Marshal(c)
	if err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0600)
	if err != nil {
		return err
	}
	_, err = f.Write(b)
	if err == nil {
		err = f.Sync()
	}
	return errors.Join(err, f.Close())
}

func recoveryMySQLActualDump(ctx context.Context, s core.DatabaseServer, d core.Database) (string, error) {
	r, w := io.Pipe()
	done := make(chan error, 1)
	go func() {
		err := mysqlCommand(ctx, s, "mysqldump", []string{"--single-transaction", "--routines", "--triggers", "--events", "--set-gtid-purged=OFF", "--no-tablespaces", "--column-statistics=0", d.Name}, nil, w)
		w.CloseWithError(err)
		done <- err
	}()
	digest, err := recoveryMySQLDumpDigest(r)
	r.CloseWithError(err)
	return digest, errors.Join(err, <-done)
}

func recoveryMySQLAccountDatabases(p recoveryMySQLPlan, a core.DatabaseAccount) []core.Database {
	out := []core.Database{}
	for _, id := range a.DatabaseIDs {
		for _, d := range p.Databases {
			if d.ID == id {
				out = append(out, d)
				break
			}
		}
	}
	return out
}

func recoveryMySQLApplyAccess(ctx context.Context, p recoveryMySQLPlan, s core.DatabaseServer, restricted bool) error {
	for _, d := range p.Databases {
		if d.ServerID != s.ID {
			continue
		}
		a := databaseScopedIdentity(d)
		if restricted {
			a.Status = "quarantined"
			a.Enabled = false
		}
		if err := applyMySQLAccount(ctx, s, a, []core.Database{d}, p.Credentials["database/"+d.ID], true, false); err != nil {
			return err
		}
		if !restricted {
			if err := verifyMySQLAccountGrants(ctx, s, a, []core.Database{d}, d.Status == "quarantined"); err != nil {
				return err
			}
		}
	}
	for _, desired := range p.Accounts {
		if desired.ServerID != s.ID {
			continue
		}
		a := desired
		if restricted {
			a.Status = "quarantined"
			a.Enabled = false
		}
		if err := applyMySQLAccount(ctx, s, a, recoveryMySQLAccountDatabases(p, a), p.Credentials["account/"+a.ID], true, false); err != nil {
			return err
		}
		if !restricted {
			if err := verifyMySQLAccountGrants(ctx, s, a, recoveryMySQLAccountDatabases(p, a), !a.Enabled); err != nil {
				return err
			}
		}
	}
	return nil
}

// This is the MySQL phase of whole-machine recovery. It deliberately leaves
// Core metadata and websites unapplied. The report must never claim otherwise.
func RestoreRecoveryMySQL(ctx context.Context, stage, passFile, work string) (RecoveryMySQLReport, error) {
	return withRecoveryPassphrase(passFile, func(password string) (RecoveryMySQLReport, error) {
		return restoreRecoveryMySQLPassword(ctx, stage, password, work)
	})
}

func restoreRecoveryMySQLPassword(ctx context.Context, stage, password, work string) (report RecoveryMySQLReport, ret error) {
	if os.Geteuid() != 0 {
		return report, errors.New("MySQL reconstruction requires root")
	}
	_, m, p, err := loadRecoveryMySQLInputsPassword(ctx, stage, password)
	if err != nil {
		return report, err
	}
	if err = requirePristineRecoveryMySQL(ctx); err != nil {
		return report, err
	}
	if len(p.Servers) == 0 {
		return report, errors.New("recovery set contains no MySQL instances")
	}
	for _, s := range p.Servers {
		if _, err = LoadRuntime(s.ReleaseID); err != nil {
			return report, err
		}
	}
	anchor, err := openPrivateBackupRoot(work)
	if err != nil {
		return report, err
	}
	defer anchor.Close()
	root, err := os.OpenRoot(work)
	if err != nil {
		return report, err
	}
	defer root.Close()
	lock, err := openRootPathNoLinks(root, "restore.lock", os.O_RDWR|os.O_CREATE, 0600)
	if err != nil {
		return report, err
	}
	defer lock.Close()
	st, err := lock.Stat()
	if err != nil || privateBackupEntry(st, false) != nil {
		return report, errors.New("invalid recovery lock")
	}
	if err = unix.Flock(int(lock.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		return report, errors.New("the same recovery workspace is already in use")
	}
	defer unix.Flock(int(lock.Fd()), unix.LOCK_UN)
	journalPath := filepath.Join(work, "mysql-reconstruction.json")
	j := recoveryMySQLJournal{Report: RecoveryMySQLReport{SetID: m.ID, SnapshotSHA256: m.Snapshot.SHA256, Phase: "prepared", Servers: len(p.Servers), Databases: len(p.Databases), Accounts: len(p.Accounts)}, Stage: stage, Servers: map[string]recoveryMySQLServerState{}, Databases: map[string]recoveryMySQLDatabaseState{}}
	for _, d := range p.Databases {
		if d.Status == "quarantined" {
			j.Report.QuarantinedDatabases++
		}
	}
	if raw, e := readPrivateSystemRestoreFile(journalPath, 1024*1024); e == nil {
		if json.Unmarshal(raw, &j) != nil || j.Report.SetID != m.ID || j.Report.SnapshotSHA256 != m.Snapshot.SHA256 || j.Stage != stage || j.Servers == nil || j.Databases == nil {
			return report, errors.New("existing reconstruction journal belongs to other inputs")
		}
	} else if !errors.Is(e, os.ErrNotExist) {
		return report, e
	}
	finishedBefore := j.Report.MySQLReconstructed
	if finishedBefore {
		return verifyCompletedRecoveryMySQL(ctx, stage, p, j)
	}
	save := func() error {
		j.UpdatedAt = core.Now()
		err := writeJSON(journalPath, j)
		if err == nil {
			err = anchor.Sync()
		}
		return err
	}
	if err = save(); err != nil {
		return report, err
	}
	defer func() {
		if ret != nil && !finishedBefore {
			// Never remove partial data. Revoke application access before leaving
			// an unfinished restore, then stop only its reserved new instances.
			cleanup, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
			defer cancel()
			for _, s := range p.Servers {
				if state := j.Servers[s.ID]; state.ConfigInode != 0 {
					_ = recoveryMySQLApplyAccess(cleanup, p, s, true)
					_, _ = RunCommand(cleanup, "/usr/bin/systemctl", "disable", "--now", mysqlUnit(s.ID))
				}
			}
			j.Report.Phase = "needs_attention"
			_ = save()
		}
		report = j.Report
	}()
	for _, s := range p.Servers {
		state := j.Servers[s.ID]
		cfg := mysqlConfig(s.ID)
		if state.Phase == "" {
			for _, name := range []string{cfg, mysqlDir(s.ID)} {
				if _, e := os.Lstat(name); !errors.Is(e, os.ErrNotExist) {
					return report, errors.New("target instance configuration or data already exists; refusing to adopt it")
				}
			}
			state.Phase = "reserved"
			j.Servers[s.ID] = state
			if err = save(); err != nil {
				return report, err
			}
			if err = os.MkdirAll(mysqlRoot, 0755); err != nil {
				return report, err
			}
			if err = ownedRuntimePath(mysqlRoot, true); err != nil {
				return report, err
			}
			if err = os.Mkdir(cfg, 0700); err != nil {
				return report, err
			}
			var identity unix.Stat_t
			if err = unix.Lstat(cfg, &identity); err != nil {
				return report, err
			}
			state.ConfigDevice = uint64(identity.Dev)
			state.ConfigInode = identity.Ino
			j.Servers[s.ID] = state
			if err = save(); err != nil {
				return report, err
			}
		}
		var identity unix.Stat_t
		if err = unix.Lstat(cfg, &identity); err != nil || identity.Mode&unix.S_IFMT != unix.S_IFDIR || identity.Uid != 0 || uint64(identity.Dev) != state.ConfigDevice || identity.Ino != state.ConfigInode || identity.Mode&0022 != 0 {
			return report, errors.New("reserved reconstruction directory identity changed; preserving data")
		}
		if err = recoveryMySQLWriteCredential(cfg+"/root.json", p.Credentials["server/"+s.ID]); err != nil {
			return report, err
		}
		if err = prepareMySQL(ctx, s, func(string) {}); err != nil {
			return report, err
		}
		state.Phase = "initialized"
		j.Servers[s.ID] = state
		if err = save(); err != nil {
			return report, err
		}
		if err = os.MkdirAll(cfg+"/databases", 0700); err != nil {
			return report, err
		}
		if r, e := importRoot(cfg + "/databases"); e != nil {
			return report, e
		} else {
			r.Close()
		}
		for _, d := range p.Databases {
			if d.ServerID != s.ID {
				continue
			}
			path := cfg + "/databases/" + d.ID + ".json"
			if prior, e := readOwnedDatabase(s, d.ID); e == nil {
				if !sameLifecycleDatabase(prior, d) {
					return report, errors.New("reserved database manifest changed; refusing to reset it")
				}
			} else if !errors.Is(e, os.ErrNotExist) {
				return report, e
			} else {
				count, e := mysqlQuery(ctx, s, "SELECT COUNT(*) FROM information_schema.SCHEMATA WHERE SCHEMA_NAME='"+d.Name+"';\n")
				if e != nil || count != "0" {
					return report, errors.New("unowned same-name database exists; refusing to overwrite")
				}
				if err = writeJSON(path, d); err != nil {
					return report, err
				}
			}
			if err = recoveryMySQLWriteCredential(cfg+"/databases/"+d.ID+".credential.json", p.Credentials["database/"+d.ID]); err != nil {
				return report, err
			}
			charset, collation := "utf8mb4", "utf8mb4_0900_ai_ci"
			if b := p.Backups[d.ID].MySQL; b != nil && b.Provenance != nil {
				charset, collation = b.Provenance.CharacterSet, b.Provenance.Collation
			}
			if _, err = mysqlQuery(ctx, s, "CREATE DATABASE IF NOT EXISTS `"+d.Name+"` CHARACTER SET "+charset+" COLLATE "+collation+";\n"); err != nil {
				return report, err
			}
		}
		for _, a := range p.Accounts {
			if a.ServerID != s.ID {
				continue
			}
			dir := mysqlAccountDir(s.ID, a.ID)
			if err = os.MkdirAll(dir, 0700); err != nil {
				return report, err
			}
			if r, e := importRoot(dir); e != nil {
				return report, e
			} else {
				r.Close()
			}
			if err = recoveryMySQLWriteCredential(filepath.Join(dir, p.AccountManifests[a.ID].CredentialRef), p.Credentials["account/"+a.ID]); err != nil {
				return report, err
			}
			want := p.AccountManifests[a.ID]
			if old, e := readMySQLAccount(s.ID, a.ID); e == nil {
				if !reflect.DeepEqual(old, want) {
					return report, errors.New("existing reconstructed account manifest changed")
				}
			} else if !errors.Is(e, os.ErrNotExist) {
				return report, e
			} else if err = writeJSON(dir+"/manifest.json", want); err != nil {
				return report, err
			}
		}
		if !finishedBefore {
			if err = recoveryMySQLApplyAccess(ctx, p, s, true); err != nil {
				return report, err
			}
		}
		for _, d := range p.Databases {
			if d.ServerID != s.ID {
				continue
			}
			member := p.Backups[d.ID]
			f, e := openRecoveryStagedMember(ctx, stage, member)
			if e != nil {
				return report, e
			}
			expected, e := recoveryMySQLDumpDigest(&contextReader{ctx: ctx, r: f})
			if e != nil {
				f.Close()
				return report, e
			}
			dstate := j.Databases[d.ID]
			if dstate.Phase == "verified" || finishedBefore {
				f.Close()
				actual, e := recoveryMySQLActualDump(ctx, s, d)
				if e != nil || actual != expected || dstate.DumpDigest != expected {
					return report, errors.New("previously verified database data changed; refusing replay overwrite")
				}
				continue
			}
			dstate.Phase = "importing"
			dstate.DumpDigest = expected
			j.Databases[d.ID] = dstate
			if err = save(); err != nil {
				f.Close()
				return report, err
			}
			charset, collation, e := mysqlRestoreSchemaOptions(ctx, s, d, *member.MySQL)
			if e != nil {
				f.Close()
				return report, e
			}
			if _, err = mysqlQuery(ctx, s, "DROP DATABASE `"+d.Name+"`; CREATE DATABASE `"+d.Name+"` CHARACTER SET "+charset+" COLLATE "+collation+";\n"); err != nil {
				f.Close()
				return report, err
			}
			if _, err = f.Seek(0, io.SeekStart); err != nil {
				f.Close()
				return report, err
			}
			err = mysqlCommand(ctx, s, "mysql", []string{"--binary-mode", "--local-infile=0", "--skip-reconnect", "--default-character-set=utf8mb4", "--database=" + d.Name}, &contextReader{ctx: ctx, r: f}, io.Discard)
			f.Close()
			if err != nil {
				return report, err
			}
			actual, e := recoveryMySQLActualDump(ctx, s, d)
			if e != nil {
				return report, e
			}
			if actual != expected {
				return report, errors.New("restored database dump differs from authenticated backup")
			}
			dstate.Phase = "verified"
			j.Databases[d.ID] = dstate
			if err = save(); err != nil {
				return report, err
			}
		}
		if err = recoveryMySQLApplyAccess(ctx, p, s, false); err != nil {
			return report, err
		}
		state.Phase = "verified"
		j.Servers[s.ID] = state
		if err = save(); err != nil {
			return report, err
		}
	}
	for _, s := range p.Servers {
		if recoveryMySQLSourceStopped(p, s) {
			if _, err = RunCommand(ctx, "/usr/bin/systemctl", "disable", "--now", mysqlUnit(s.ID)); err != nil {
				return report, err
			}
			// Temporarily disable boot activation until the final service-intent
			// transaction independently restores enabled/stopped or disabled/stopped.
			proof, e := captureRecoverySQLStopped(ctx, mysqlUnit(s.ID), mysqlDir(s.ID)+"/data", mysqlUser(s.ID))
			if e != nil {
				return report, e
			}
			state := j.Servers[s.ID]
			state.StoppedData = proof
			j.Servers[s.ID] = state
			if err = save(); err != nil {
				return report, err
			}
		}
	}
	j.Report.Phase = "mysql_complete"
	j.Report.MySQLReconstructed = true
	if err = save(); err != nil {
		return report, err
	}
	return j.Report, nil
}

// A delivered phase is verification-only. In particular, replay must not
// rewrite credentials, unlock quarantined accounts or reimport changed data.
func verifyCompletedRecoveryMySQL(ctx context.Context, stage string, p recoveryMySQLPlan, j recoveryMySQLJournal) (RecoveryMySQLReport, error) {
	if j.Report.Phase != "mysql_complete" || j.Report.WholeMachineRestored || j.Report.ControlMetadataApplied || j.Report.Servers != len(p.Servers) || j.Report.Databases != len(p.Databases) || j.Report.Accounts != len(p.Accounts) {
		return j.Report, errors.New("completed MySQL phase report does not match inputs")
	}
	for _, s := range p.Servers {
		stopped := recoveryMySQLSourceStopped(p, s)
		state := j.Servers[s.ID]
		var identity unix.Stat_t
		if err := unix.Lstat(mysqlConfig(s.ID), &identity); err != nil || identity.Uid != 0 || identity.Mode&unix.S_IFMT != unix.S_IFDIR || identity.Mode&0022 != 0 || uint64(identity.Dev) != state.ConfigDevice || identity.Ino != state.ConfigInode || state.Phase != "verified" {
			return j.Report, errors.New("completed instance directory identity changed")
		}
		instanceRaw, err := readPrivateSystemRestoreFile(mysqlConfig(s.ID)+"/instance.json", 16384)
		var instance mysqlManifest
		if err != nil || json.Unmarshal(instanceRaw, &instance) != nil || !instance.Ready || instance.Server.ID != s.ID || instance.Server.Name != s.Name || instance.Server.ReleaseID != s.ReleaseID || instance.Server.Port != s.Port || instance.Server.CreatedAt != s.CreatedAt {
			return j.Report, errors.New("completed instance metadata changed")
		}
		if stopped {
			if e := verifyRecoverySQLStopped(ctx, mysqlUnit(s.ID), mysqlDir(s.ID)+"/data", mysqlUser(s.ID), state.StoppedData); e != nil {
				return j.Report, e
			}
		} else if err := waitMySQL(ctx, s); err != nil {
			return j.Report, err
		}
		raw, err := readPrivateSystemRestoreFile(mysqlConfig(s.ID)+"/root.json", 4096)
		var cred mysqlCredential
		if err != nil || json.Unmarshal(raw, &cred) != nil || !validMySQLCredential(cred, "root") || cred != p.Credentials["server/"+s.ID] {
			return j.Report, errors.New("completed instance credential changed")
		}
		for _, d := range p.Databases {
			if d.ServerID != s.ID {
				continue
			}
			actual, err := readLifecycleDatabase(s, d.ID)
			if err != nil || !sameLifecycleDatabase(actual, d) {
				return j.Report, errors.New("completed database metadata changed")
			}
			cred, err := readDatabaseLifecycleCredential(s, d)
			if err != nil || cred != p.Credentials["database/"+d.ID] {
				return j.Report, errors.New("completed database credential changed")
			}
			if !stopped {
				err = verifyMySQLAccountGrants(ctx, s, databaseScopedIdentity(d), []core.Database{d}, d.Status == "quarantined")
			}
			if err != nil {
				return j.Report, err
			}
			f, err := openRecoveryStagedMember(ctx, stage, p.Backups[d.ID])
			if err != nil {
				return j.Report, err
			}
			want, err := recoveryMySQLDumpDigest(f)
			f.Close()
			if err != nil {
				return j.Report, err
			}
			if j.Databases[d.ID].DumpDigest != want || j.Databases[d.ID].Phase != "verified" {
				return j.Report, errors.New("completed database content changed; refusing overwrite")
			}
			if !stopped {
				got, e := recoveryMySQLActualDump(ctx, s, d)
				if e != nil || got != want {
					return j.Report, errors.New("completed database content changed; refusing overwrite")
				}
			}
		}
		for _, a := range p.Accounts {
			if a.ServerID != s.ID {
				continue
			}
			owned, err := readMySQLAccount(s.ID, a.ID)
			if err != nil || !reflect.DeepEqual(owned, p.AccountManifests[a.ID]) {
				return j.Report, errors.New("completed account manifest changed")
			}
			cred, err := readMySQLAccountCredential(s.ID, a.ID, a.Username)
			if err != nil || cred != p.Credentials["account/"+a.ID] {
				return j.Report, errors.New("completed account credential changed")
			}
			if !stopped {
				err = verifyMySQLAccountGrants(ctx, s, a, recoveryMySQLAccountDatabases(p, a), !a.Enabled)
			}
			if err != nil {
				return j.Report, err
			}
		}
	}
	return j.Report, nil
}

// Kept separate from recovery so no SQL or credentials enter ordinary logs.
func recoveryMySQLProgressSummary(r RecoveryMySQLReport) string {
	return fmt.Sprintf("MySQL reconstruction: %d instances, %d databases, %d accounts; phase=%s", r.Servers, r.Databases, r.Accounts, r.Phase)
}
