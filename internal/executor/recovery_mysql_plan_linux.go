//go:build linux

package executor

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"local/panel/internal/core"
	"local/panel/internal/runtimecatalog"
	"runtime"
)

// Secrets remain in the authenticated in-memory control bundle. They are never
// serialized into recovery journals, reports, command arguments or task logs.
type recoveryMySQLPlan struct {
	Servers          []core.DatabaseServer
	Databases        []core.Database
	Accounts         []core.DatabaseAccount
	Backups          map[string]recoverySetMember
	Credentials      map[string]mysqlCredential
	AccountManifests map[string]mysqlAccountManifest
	Stopped          map[string]bool
}

func recoveryMySQLCredential(v verifiedSystemBundle, name, username string) (mysqlCredential, error) {
	var c mysqlCredential
	raw := v.files[name]
	if len(raw) == 0 || len(raw) > 4096 || json.Unmarshal(raw, &c) != nil || !validMySQLCredential(c, username) {
		return c, errors.New("authenticated MySQL credential is missing or invalid")
	}
	for _, e := range v.manifest.Entries {
		if e.Path == name && e.Mode == 0600 {
			return c, nil
		}
	}
	return c, errors.New("authenticated MySQL credential must have mode 0600")
}

func buildRecoveryMySQLPlan(ctx context.Context, v verifiedSystemBundle, m recoverySetManifest) (recoveryMySQLPlan, error) {
	p := recoveryMySQLPlan{Backups: map[string]recoverySetMember{}, Credentials: map[string]mysqlCredential{}, AccountManifests: map[string]mysqlAccountManifest{}, Stopped: map[string]bool{}}
	if v.manifest.Schema < 53 || m.Snapshot.SHA256 != v.digest || v.manifest.Arch != runtime.GOARCH {
		return p, errors.New("MySQL reconstruction requires an authenticated matching schema53 or newer snapshot")
	}
	db, err := openRecoverySnapshot(ctx, v.files["var/lib/panel/panel.db"])
	if err != nil {
		return p, err
	}
	defer db.Close()
	rows, err := db.QueryContext(ctx, "SELECT id,name,release_id,port,status,created_at FROM mysql_servers ORDER BY id")
	if err != nil {
		return p, err
	}
	servers := map[string]core.DatabaseServer{}
	names := map[string]bool{}
	ports := map[int]bool{}
	for rows.Next() {
		var s core.DatabaseServer
		if err = rows.Scan(&s.ID, &s.Name, &s.ReleaseID, &s.Port, &s.Status, &s.CreatedAt); err != nil {
			break
		}
		var owned mysqlManifest
		if len(p.Servers) >= 32 || !core.ValidDatabaseServer(s) || (s.Status != "running" && s.Status != "stopped") || names[s.Name] || ports[s.Port] || json.Unmarshal(v.files["etc/panel/mysql/"+s.ID+"/instance.json"], &owned) != nil || !owned.Ready || owned.Server.ID != s.ID || owned.Server.Name != s.Name || owned.Server.Port != s.Port || owned.Server.ReleaseID != s.ReleaseID {
			err = errors.New("snapshot MySQL server identity, state or owned manifest is invalid")
			break
		}
		cred, e := recoveryMySQLCredential(v, "etc/panel/mysql/"+s.ID+"/root.json", "root")
		if e != nil {
			err = e
			break
		}
		p.Credentials["server/"+s.ID] = cred
		stopped, e := recoverySQLSourceStopped(v, mysqlUnit(s.ID), s.Status == "stopped")
		if e != nil {
			err = e
			break
		}
		p.Stopped[s.ID] = stopped
		servers[s.ID] = s
		names[s.Name] = true
		ports[s.Port] = true
		p.Servers = append(p.Servers, s)
	}
	if err == nil {
		err = rows.Err()
	}
	rows.Close()
	if err != nil {
		return p, err
	}
	rows, err = db.QueryContext(ctx, `SELECT d.id,d.server_id,d.name,d.username,d.status,d.created_at,COALESCE(l.revision,1),COALESCE(l.last_job_id,'') FROM mysql_databases d LEFT JOIN mysql_database_lifecycle l ON l.database_id=d.id ORDER BY d.id`)
	if err != nil {
		return p, err
	}
	dbs := map[string]core.Database{}
	dbNames := map[string]bool{}
	for rows.Next() {
		var d, owned core.Database
		if err = rows.Scan(&d.ID, &d.ServerID, &d.Name, &d.Username, &d.Status, &d.CreatedAt, &d.Revision, &d.LastJobID); err != nil {
			break
		}
		_, parent := servers[d.ServerID]
		if len(p.Databases) >= recoveryPreviewLimit || !parent || !core.ValidID(d.ID) || !core.ValidDatabaseName(d.Name) || d.Username != "db_"+d.ID[:20] || d.Revision < 1 || (d.Status != "ready" && d.Status != "quarantined") || dbNames[d.ServerID+"/"+d.Name] || json.Unmarshal(v.files["etc/panel/mysql/"+d.ServerID+"/databases/"+d.ID+".json"], &owned) != nil || !sameLifecycleDatabase(normalizeLifecycleDatabase(owned), d) {
			err = errors.New("snapshot MySQL database identity or quarantine state is invalid")
			break
		}
		cred, e := recoveryMySQLCredential(v, "etc/panel/mysql/"+d.ServerID+"/databases/"+d.ID+".credential.json", d.Username)
		if e != nil {
			err = e
			break
		}
		p.Credentials["database/"+d.ID] = cred
		dbs[d.ID] = d
		dbNames[d.ServerID+"/"+d.Name] = true
		p.Databases = append(p.Databases, d)
	}
	if err == nil {
		err = rows.Err()
	}
	rows.Close()
	if err != nil {
		return p, err
	}
	for _, member := range m.Members {
		if member.Kind != "database" {
			continue
		}
		if member.MySQL == nil {
			return p, errors.New("missing MySQL recovery member")
		}
		b := *member.MySQL
		d, ok := dbs[b.DatabaseID]
		s := servers[d.ServerID]
		release, _ := runtimecatalog.Find(s.ReleaseID)
		if !ok || !validBackupIdentity(b) || member.Path != "backups/mysql/"+s.ID+"/"+b.ID+".sql" || b.ServerID != s.ID || b.Version != release.Version || p.Backups[d.ID].MySQL != nil || (b.Provenance != nil && b.Provenance.DatabaseName != d.Name) {
			return p, errors.New("MySQL recovery backup association mismatch")
		}
		p.Backups[d.ID] = member
	}
	if len(p.Backups) != len(p.Databases) {
		return p, errors.New("every snapshot MySQL database requires its exact registered recovery backup")
	}
	rows, err = db.QueryContext(ctx, "SELECT id,server_id,name,username,role,database_ids,enabled,status,revision,created_at,updated_at FROM mysql_accounts ORDER BY id")
	if err != nil {
		return p, err
	}
	for rows.Next() {
		var a core.DatabaseAccount
		var ids string
		if err = rows.Scan(&a.ID, &a.ServerID, &a.Name, &a.Username, &a.Role, &ids, &a.Enabled, &a.Status, &a.Revision, &a.CreatedAt, &a.UpdatedAt); err != nil {
			break
		}
		var owned mysqlAccountManifest
		if len(p.Accounts) >= 1000 || json.Unmarshal([]byte(ids), &a.DatabaseIDs) != nil || !core.ValidDatabaseAccount(a) || (a.Status != "ready" && a.Status != "quarantined") || json.Unmarshal(v.files["etc/panel/mysql/"+a.ServerID+"/accounts/"+a.ID+"/manifest.json"], &owned) != nil || !core.ValidID(owned.LastJobID) || !validAccountCredentialRef(owned.CredentialRef) || !sameAccountSpec(owned.Account, a) {
			err = errors.New("snapshot MySQL account identity or state is invalid")
			break
		}
		list := []core.Database{}
		for _, id := range a.DatabaseIDs {
			d, ok := dbs[id]
			if !ok {
				err = errors.New("snapshot MySQL account references an absent database")
				break
			}
			list = append(list, d)
		}
		if err != nil {
			break
		}
		if err = validateAccountDatabases(a, list); err != nil {
			break
		}
		cred, e := recoveryMySQLCredential(v, "etc/panel/mysql/"+a.ServerID+"/accounts/"+a.ID+"/"+owned.CredentialRef, a.Username)
		if e != nil {
			err = e
			break
		}
		p.Credentials["account/"+a.ID] = cred
		p.AccountManifests[a.ID] = owned
		p.Accounts = append(p.Accounts, a)
	}
	if err == nil {
		err = rows.Err()
	}
	rows.Close()
	return p, err
}

// mysqldump's completion timestamp is the only ignored line. SQL, definitions,
// data, conditional directives and all other comments remain in the digest.
// ReadSlice bounds allocation even when an INSERT line is several GiB long.
func recoveryMySQLDumpDigest(input io.Reader) (string, error) {
	h := sha256.New()
	r := bufio.NewReaderSize(input, 64*1024)
	lineStart, ignore := true, false
	for {
		b, err := r.ReadSlice('\n')
		if lineStart {
			ignore = bytes.HasPrefix(b, []byte("-- Dump completed on "))
			lineStart = false
		}
		if !ignore {
			h.Write(b)
		}
		if err == nil {
			lineStart = true
			continue
		}
		if err == bufio.ErrBufferFull {
			continue
		}
		if err == io.EOF {
			return hex.EncodeToString(h.Sum(nil)), nil
		}
		return "", err
	}
}
