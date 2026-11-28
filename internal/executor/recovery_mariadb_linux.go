//go:build linux

package executor

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"local/panel/internal/core"
	"local/panel/internal/runtimecatalog"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

type RecoveryMariaDBReport struct {
	SetID                    string `json:"set_id"`
	SnapshotSHA256           string `json:"snapshot_sha256"`
	Phase                    string `json:"phase"`
	Instances                int    `json:"instances"`
	Databases                int    `json:"databases"`
	MariaDBReconstructed     bool   `json:"mariadb_reconstructed"`
	StartupPolicy            string `json:"startup_policy"`
	SourceServiceIntentKnown bool   `json:"source_service_intent_known"`
	ControlMetadataApplied   bool   `json:"control_metadata_applied"`
	WholeMachineRestored     bool   `json:"whole_machine_restored"`
	SourceTLSIdentities      int    `json:"source_tls_identities"`
}
type recoveryMariaDBJournal struct {
	Report    RecoveryMariaDBReport                 `json:"report"`
	Stage     string                                `json:"staging_directory"`
	Instances map[string]recoveryMySQLServerState   `json:"instances"`
	Databases map[string]recoveryMySQLDatabaseState `json:"databases"`
	UpdatedAt string                                `json:"updated_at"`
}

func recoveryMariaDBDump(ctx context.Context, i core.MariaDBInstance, d core.MariaDBDatabase) (string, error) {
	r, w := io.Pipe()
	done := make(chan error, 1)
	go func() {
		release, _ := runtimecatalog.Find(i.ReleaseID)
		cmd := exec.CommandContext(ctx, release.Prefix()+"/bin/mariadb-dump", "--no-defaults", "--socket=/run/panel-mariadb-"+i.ID+"/mariadb.sock", "--user=root", "--single-transaction", "--routines", "--triggers", "--events", "--hex-blob", d.Name)
		cmd.Env = mariadbEnv(release)
		cmd.Stdout = w
		stderr := &boundedBuffer{max: 4096}
		cmd.Stderr = stderr
		cmd.WaitDelay = 2 * time.Second
		err := cmd.Run()
		if err != nil {
			err = mariaDBManagementError(stderr.String())
		}
		w.CloseWithError(err)
		done <- err
	}()
	digest, err := recoveryMySQLDumpDigest(r)
	r.CloseWithError(err)
	return digest, errors.Join(err, <-done)
}

// Reuse the normal fixed MariaDB configuration and initialization service but
// retain interrupted data. The journal reserves cfg before any service starts.
func prepareRecoveryMariaDB(ctx context.Context, i core.MariaDBInstance, tlsIdentity []byte) error {
	release, _ := runtimecatalog.Find(i.ReleaseID)
	cfg, data := mariadbConfig(i.ID), mariadbData(i.ID)
	u, err := user.Lookup("panel-mariadb")
	if err != nil {
		return err
	}
	uid, err := strconv.Atoi(u.Uid)
	if err != nil {
		return err
	}
	gid, err := strconv.Atoi(u.Gid)
	if err != nil {
		return err
	}
	if err = os.Chown(cfg, 0, gid); err != nil {
		return err
	}
	if err = os.Chmod(cfg, 0750); err != nil {
		return err
	}
	if err = os.MkdirAll(data, 0700); err != nil {
		return err
	}
	if err = ordinary(data, true); err != nil {
		return err
	}
	if err = os.Chown(data, uid, gid); err != nil {
		return err
	}
	configuration := fmt.Sprintf("[mariadbd]\nbasedir=%s\ndatadir=%s\nsocket=/run/panel-mariadb-%s/mariadb.sock\npid-file=/run/panel-mariadb-%s/mariadb.pid\nport=%d\nbind-address=127.0.0.1\nskip-name-resolve\nlocal-infile=0\nmax-connections=100\ninnodb-buffer-pool-size=%dM\nperformance-schema=OFF\nskip-log-bin\ncharacter-set-server=utf8mb4\ncollation-server=utf8mb4_unicode_ci\nplugin-dir=%s/lib/plugin\n", release.Prefix(), data, i.ID, i.ID, i.Port, i.MemoryMB, release.Prefix())
	if err = atomicWrite(cfg+"/my.cnf", []byte(configuration), 0640); err != nil {
		return err
	}
	if err = os.Chown(cfg+"/my.cnf", 0, gid); err != nil {
		return err
	}
	if _, err = mariaDBTLSArgsAtIdentity(cfg, i.ID, gid, true, tlsIdentity); err != nil {
		return err
	}
	raw, _ := json.Marshal(i)
	if err = atomicWrite(cfg+"/instance.json", raw, 0640); err != nil {
		return err
	}
	if err = os.Chown(cfg+"/instance.json", 0, gid); err != nil {
		return err
	}
	if _, e := os.Lstat(data + "/mysql"); errors.Is(e, os.ErrNotExist) {
		entries, e := os.ReadDir(data)
		if e != nil {
			return e
		}
		if len(entries) != 0 {
			return errors.New("MariaDB initialization is incomplete; partial data preserved for inspection")
		}
		if _, err = RunCommandWithTimeout(ctx, 3*time.Minute, "/usr/bin/systemctl", "start", mariadbInitUnit(i.ID)); err != nil {
			return err
		}
	} else if e != nil {
		return e
	}
	if _, err = RunCommand(ctx, "/usr/bin/systemctl", "enable", "--now", mariadbUnit(i.ID)); err != nil {
		return err
	}
	return mariadbPing(ctx, i)
}

func recoveryMariaDBAccess(ctx context.Context, i core.MariaDBInstance, m mariaDBDatabaseManifest, locked bool) error {
	d := m.Database
	for _, host := range []string{"localhost", "127.0.0.1"} {
		account := "'" + d.Username + "'@'" + host + "'"
		lock := "ACCOUNT UNLOCK"
		if locked {
			lock = "ACCOUNT LOCK"
		}
		query := "CREATE USER IF NOT EXISTS " + account + " IDENTIFIED VIA mysql_native_password USING PASSWORD('" + m.Password + "') ACCOUNT LOCK; ALTER USER " + account + " IDENTIFIED VIA mysql_native_password USING PASSWORD('" + m.Password + "') " + lock + "; REVOKE ALL PRIVILEGES, GRANT OPTION FROM " + account + ";"
		if !locked {
			query += " GRANT ALL PRIVILEGES ON `" + mariaDBLiteralGrant(d.Name) + "`.* TO " + account + ";"
		}
		if _, err := mariaDBSQL(ctx, i, query); err != nil {
			return err
		}
	}
	if locked {
		n, err := mariaDBSQL(ctx, i, "SELECT COUNT(*) FROM mysql.global_priv WHERE User='"+d.Username+"' AND COALESCE(JSON_VALUE(Priv,'$.account_locked'),0)=1;")
		if err != nil || n != "2" {
			return errors.New("MariaDB application accounts not locked")
		}
		return nil
	}
	if err := ensureMariaDBImportGrants(ctx, i, m); err != nil {
		return err
	}
	c, err := newMariaDBImportClient(i, m)
	if err != nil {
		return err
	}
	defer c.file.Close()
	return c.run(ctx, strings.NewReader("SELECT DATABASE();\n"))
}

func recoveryMariaDBImport(ctx context.Context, i core.MariaDBInstance, database string, input io.Reader) error {
	r, _ := runtimecatalog.Find(i.ReleaseID)
	cmd := exec.CommandContext(ctx, r.Prefix()+"/bin/mariadb", "--no-defaults", "--socket=/run/panel-mariadb-"+i.ID+"/mariadb.sock", "--user=root", "--binary-mode", "--sandbox", "--local-infile=0", "--skip-reconnect", "--database="+database)
	cmd.Env = mariadbEnv(r)
	cmd.Stdin = input
	cmd.Stdout = io.Discard
	stderr := &boundedBuffer{max: 4096}
	cmd.Stderr = stderr
	cmd.WaitDelay = 2 * time.Second
	if err := cmd.Run(); err != nil {
		return mariaDBManagementError(stderr.String())
	}
	return nil
}

func verifyRecoveryMariaDBAccess(ctx context.Context, i core.MariaDBInstance, m mariaDBDatabaseManifest) error {
	d := m.Database
	rows, err := mariaDBSQL(ctx, i, "SELECT Host,IF(COALESCE(JSON_VALUE(Priv,'$.account_locked'),0),1,0),IF(JSON_VALUE(Priv,'$.plugin')='mysql_native_password' AND JSON_VALUE(Priv,'$.authentication_string')=PASSWORD('"+m.Password+"') AND JSON_EXTRACT(Priv,'$.auth_or') IS NULL,1,0) FROM mysql.global_priv WHERE User='"+d.Username+"' ORDER BY Host;")
	if err != nil || rows != "127.0.0.1\t0\t1\nlocalhost\t0\t1" {
		return errors.New("MariaDB original credential, hosts or lock state changed")
	}
	n, err := mariaDBSQL(ctx, i, "SELECT (SELECT COUNT(*) FROM mysql.roles_mapping WHERE User='"+d.Username+"')+(SELECT COUNT(*) FROM mysql.proxies_priv WHERE User='"+d.Username+"')+(SELECT COUNT(*) FROM mysql.global_priv WHERE User='PUBLIC');")
	if err != nil || n != "0" {
		return errors.New("MariaDB restored account has extra roles or proxy grants")
	}
	for _, host := range []string{"localhost", "127.0.0.1"} {
		raw, e := mariaDBImportGrantsQuery(ctx, i, "'"+d.Username+"'@'"+host+"'")
		if e != nil {
			return e
		}
		old, e := validateMariaDBImportGrants(raw, d, host)
		if e != nil || old {
			return errors.New("MariaDB restored account grants changed; refusing modification on replay")
		}
	}
	return nil
}

func verifyCompletedRecoveryMariaDB(ctx context.Context, stage string, p recoveryMariaDBPlan, j recoveryMariaDBJournal) error {
	if j.Report.Phase != "mariadb_complete" || !j.Report.MariaDBReconstructed || j.Report.ControlMetadataApplied || j.Report.WholeMachineRestored || j.Report.Instances != len(p.Instances) || j.Report.Databases != len(p.Databases) || j.Report.SourceTLSIdentities != len(p.TLSIdentities) {
		return errors.New("completed MariaDB phase report does not match inputs")
	}
	for _, i := range p.Instances {
		state := j.Instances[i.ID]
		var st unix.Stat_t
		if err := unix.Lstat(mariadbConfig(i.ID), &st); err != nil || st.Uid != 0 || st.Mode&unix.S_IFMT != unix.S_IFDIR || st.Mode&0022 != 0 || uint64(st.Dev) != state.ConfigDevice || st.Ino != state.ConfigInode || state.Phase != "verified" {
			return errors.New("completed MariaDB instance directory identity changed")
		}
		actual, err := readMariaDB(i.ID)
		if err != nil || !reflect.DeepEqual(actual, i) {
			return errors.New("completed MariaDB instance metadata changed")
		}
		if source := p.TLSIdentities[i.ID]; source != nil {
			u, e := user.Lookup("panel-mariadb")
			if e != nil {
				return e
			}
			gid, e := strconv.Atoi(u.Gid)
			if e != nil {
				return e
			}
			if _, e = mariaDBTLSArgsAtIdentity(mariadbConfig(i.ID), i.ID, gid, false, source); e != nil {
				return e
			}
		}
		stopped := p.Stopped[i.ID]
		if stopped {
			if e := verifyRecoverySQLStopped(ctx, mariadbUnit(i.ID), mariadbData(i.ID), "panel-mariadb", state.StoppedData); e != nil {
				return e
			}
		} else if err = mariadbPing(ctx, i); err != nil {
			return err
		}
		for _, m := range p.Databases {
			if m.Database.InstanceID != i.ID {
				continue
			}
			d := m.Database
			owned, err := readMariaDBDatabase(i.ID, d.ID)
			if err != nil || !reflect.DeepEqual(owned, m) {
				return errors.New("completed MariaDB database metadata or credential changed")
			}
			if !stopped {
				err = verifyRecoveryMariaDBAccess(ctx, i, m)
			}
			if err != nil {
				return err
			}
			f, err := openRecoveryStagedMember(ctx, stage, p.Backups[d.ID])
			if err != nil {
				return err
			}
			want, err := recoveryMySQLDumpDigest(f)
			f.Close()
			if err != nil {
				return err
			}
			if j.Databases[d.ID].Phase != "verified" || j.Databases[d.ID].DumpDigest != want {
				return errors.New("completed MariaDB data changed; refusing overwrite")
			}
			if !stopped {
				got, e := recoveryMariaDBDump(ctx, i, d)
				if e != nil || got != want {
					return errors.New("completed MariaDB data changed; refusing overwrite")
				}
			}
		}
	}
	return nil
}

func RestoreRecoveryMariaDB(ctx context.Context, stage, passFile, work string) (RecoveryMariaDBReport, error) {
	return withRecoveryPassphrase(passFile, func(password string) (RecoveryMariaDBReport, error) {
		return restoreRecoveryMariaDBPassword(ctx, stage, password, work)
	})
}

func restoreRecoveryMariaDBPassword(ctx context.Context, stage, password, work string) (report RecoveryMariaDBReport, ret error) {
	if os.Geteuid() != 0 {
		return report, errors.New("MariaDB reconstruction requires root")
	}
	v, m, _, err := loadRecoveryMySQLInputsPassword(ctx, stage, password)
	if err != nil {
		return report, err
	}
	p, err := buildRecoveryMariaDBPlan(v, m)
	if err != nil {
		return report, err
	}
	if err = requirePristineRecoveryMySQL(ctx); err != nil {
		return report, err
	}
	if len(p.Instances) == 0 {
		return report, errors.New("recovery set has no MariaDB instances")
	}
	for _, i := range p.Instances {
		if _, err = LoadRuntime(i.ReleaseID); err != nil {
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
	lock, err := openRootPathNoLinks(root, "restore.lock", os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return report, err
	}
	defer lock.Close()
	info, err := lock.Stat()
	if err != nil || privateBackupEntry(info, false) != nil {
		return report, errors.New("invalid MariaDB reconstruction lock")
	}
	if err = unix.Flock(int(lock.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		return report, errors.New("MariaDB reconstruction workspace is in use")
	}
	defer unix.Flock(int(lock.Fd()), unix.LOCK_UN)
	path := filepath.Join(work, "mariadb-reconstruction.json")
	j := recoveryMariaDBJournal{Report: RecoveryMariaDBReport{SetID: m.ID, SnapshotSHA256: m.Snapshot.SHA256, Phase: "prepared", Instances: len(p.Instances), Databases: len(p.Databases), SourceTLSIdentities: len(p.TLSIdentities), StartupPolicy: "start-for-component-verification", SourceServiceIntentKnown: v.manifest.ServiceState != nil}, Stage: stage, Instances: map[string]recoveryMySQLServerState{}, Databases: map[string]recoveryMySQLDatabaseState{}}
	if raw, e := readPrivateSystemRestoreFile(path, 1024*1024); e == nil {
		if json.Unmarshal(raw, &j) != nil || j.Report.SetID != m.ID || j.Report.SnapshotSHA256 != m.Snapshot.SHA256 || j.Stage != stage || j.Instances == nil || j.Databases == nil {
			return report, errors.New("MariaDB reconstruction journal belongs to other inputs")
		}
	} else if !errors.Is(e, os.ErrNotExist) {
		return report, e
	}
	if j.Report.MariaDBReconstructed {
		return j.Report, verifyCompletedRecoveryMariaDB(ctx, stage, p, j)
	}
	save := func() error {
		j.UpdatedAt = core.Now()
		err := writeJSON(path, j)
		if err == nil {
			err = anchor.Sync()
		}
		return err
	}
	if err = save(); err != nil {
		return report, err
	}
	defer func() {
		if ret != nil {
			cleanup, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
			defer cancel()
			for _, i := range p.Instances {
				if j.Instances[i.ID].ConfigInode != 0 {
					for _, m := range p.Databases {
						if m.Database.InstanceID == i.ID {
							_ = recoveryMariaDBAccess(cleanup, i, m, true)
						}
					}
					_, _ = RunCommand(cleanup, "/usr/bin/systemctl", "disable", "--now", mariadbUnit(i.ID))
				}
			}
			j.Report.Phase = "needs_attention"
			_ = save()
		}
		report = j.Report
	}()
	for _, i := range p.Instances {
		state := j.Instances[i.ID]
		cfg := mariadbConfig(i.ID)
		if state.Phase == "" {
			for _, name := range []string{cfg, mariadbData(i.ID)} {
				if _, e := os.Lstat(name); !errors.Is(e, os.ErrNotExist) {
					return report, errors.New("MariaDB target configuration or data exists; refusing adoption")
				}
			}
			state.Phase = "reserved"
			j.Instances[i.ID] = state
			if err = save(); err != nil {
				return report, err
			}
			if err = os.MkdirAll(mariadbRoot, 0755); err != nil {
				return report, err
			}
			if err = ownedRuntimePath(mariadbRoot, true); err != nil {
				return report, err
			}
			if err = os.Mkdir(cfg, 0700); err != nil {
				return report, err
			}
			var st unix.Stat_t
			if err = unix.Lstat(cfg, &st); err != nil {
				return report, err
			}
			state.ConfigDevice = uint64(st.Dev)
			state.ConfigInode = st.Ino
			j.Instances[i.ID] = state
			if err = save(); err != nil {
				return report, err
			}
		}
		var st unix.Stat_t
		if err = unix.Lstat(cfg, &st); err != nil || st.Mode&unix.S_IFMT != unix.S_IFDIR || st.Uid != 0 || uint64(st.Dev) != state.ConfigDevice || st.Ino != state.ConfigInode || st.Mode&0022 != 0 {
			return report, errors.New("reserved MariaDB directory identity changed")
		}
		if err = prepareRecoveryMariaDB(ctx, i, p.TLSIdentities[i.ID]); err != nil {
			return report, err
		}
		state.Phase = "initialized"
		j.Instances[i.ID] = state
		if err = save(); err != nil {
			return report, err
		}
		dir := mariaDBDatabasesDir(i.ID)
		if err = os.MkdirAll(dir, 0700); err != nil {
			return report, err
		}
		if r, e := importRoot(dir); e != nil {
			return report, e
		} else {
			r.Close()
		}
		for _, m := range p.Databases {
			if m.Database.InstanceID != i.ID {
				continue
			}
			d := m.Database
			if old, e := readMariaDBDatabase(i.ID, d.ID); e == nil {
				if !reflect.DeepEqual(old, m) {
					return report, errors.New("reserved MariaDB database identity changed")
				}
			} else if !errors.Is(e, os.ErrNotExist) {
				return report, e
			} else {
				n, e := mariaDBSQL(ctx, i, "SELECT COUNT(*) FROM information_schema.SCHEMATA WHERE SCHEMA_NAME='"+d.Name+"';")
				if e != nil || n != "0" {
					return report, errors.New("unowned same-name MariaDB database exists")
				}
				if err = writeJSON(dir+"/"+d.ID+".json", m); err != nil {
					return report, err
				}
			}
			if _, err = mariaDBSQL(ctx, i, "CREATE DATABASE IF NOT EXISTS `"+d.Name+"` CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;"); err != nil {
				return report, err
			}
			if err = recoveryMariaDBAccess(ctx, i, m, true); err != nil {
				return report, err
			}
		}
		for _, m := range p.Databases {
			if m.Database.InstanceID != i.ID {
				continue
			}
			d := m.Database
			f, e := openRecoveryStagedMember(ctx, stage, p.Backups[d.ID])
			if e != nil {
				return report, e
			}
			want, e := recoveryMySQLDumpDigest(f)
			if e != nil {
				f.Close()
				return report, e
			}
			ds := j.Databases[d.ID]
			if ds.Phase == "verified" {
				f.Close()
				got, e := recoveryMariaDBDump(ctx, i, d)
				if e != nil || got != want || ds.DumpDigest != want {
					return report, errors.New("verified MariaDB data changed; refusing overwrite")
				}
				continue
			}
			ds.Phase = "importing"
			ds.DumpDigest = want
			j.Databases[d.ID] = ds
			if err = save(); err != nil {
				f.Close()
				return report, err
			}
			if _, err = mariaDBSQL(ctx, i, "DROP DATABASE `"+d.Name+"`; CREATE DATABASE `"+d.Name+"` CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;"); err != nil {
				f.Close()
				return report, err
			}
			if _, err = f.Seek(0, io.SeekStart); err != nil {
				f.Close()
				return report, err
			}
			err = recoveryMariaDBImport(ctx, i, d.Name, &contextReader{ctx: ctx, r: f})
			f.Close()
			if err != nil {
				return report, err
			}
			got, e := recoveryMariaDBDump(ctx, i, d)
			if e != nil {
				return report, e
			}
			if got != want {
				return report, errors.New("restored MariaDB dump differs from authenticated backup")
			}
			ds.Phase = "verified"
			j.Databases[d.ID] = ds
			if err = save(); err != nil {
				return report, err
			}
		}
		for _, m := range p.Databases {
			if m.Database.InstanceID == i.ID {
				if err = recoveryMariaDBAccess(ctx, i, m, false); err != nil {
					return report, err
				}
				if err = verifyRecoveryMariaDBAccess(ctx, i, m); err != nil {
					return report, err
				}
			}
		}
		state.Phase = "verified"
		j.Instances[i.ID] = state
		if err = save(); err != nil {
			return report, err
		}
	}
	for _, i := range p.Instances {
		if !p.Stopped[i.ID] {
			continue
		}
		if _, err = RunCommand(ctx, "/usr/bin/systemctl", "disable", "--now", mariadbUnit(i.ID)); err != nil {
			return report, err
		}
		proof, e := captureRecoverySQLStopped(ctx, mariadbUnit(i.ID), mariadbData(i.ID), "panel-mariadb")
		if e != nil {
			return report, e
		}
		state := j.Instances[i.ID]
		state.StoppedData = proof
		j.Instances[i.ID] = state
		if err = save(); err != nil {
			return report, err
		}
	}
	j.Report.Phase = "mariadb_complete"
	j.Report.MariaDBReconstructed = true
	if err = save(); err != nil {
		return report, err
	}
	return j.Report, nil
}
