//go:build linux

package executor

import (
	"encoding/json"
	"errors"
	"local/panel/internal/core"
	"local/panel/internal/runtimecatalog"
	"sort"
	"strings"
	"time"
)

type recoveryMariaDBPlan struct {
	Instances     []core.MariaDBInstance
	Databases     []mariaDBDatabaseManifest
	Backups       map[string]recoverySetMember
	TLSIdentities map[string][]byte
	Stopped       map[string]bool
}

func buildRecoveryMariaDBPlan(v verifiedSystemBundle, m recoverySetManifest) (recoveryMariaDBPlan, error) {
	p := recoveryMariaDBPlan{Backups: map[string]recoverySetMember{}, TLSIdentities: map[string][]byte{}, Stopped: map[string]bool{}}
	instances := map[string]core.MariaDBInstance{}
	names := map[string]bool{}
	ports := map[int]bool{}
	paths := []string{}
	for path := range v.files {
		paths = append(paths, path)
	}
	sort.Strings(paths)
	for _, path := range paths {
		parts := strings.Split(path, "/")
		if len(parts) != 5 || strings.Join(parts[:3], "/") != "etc/panel/mariadb" || parts[4] != "instance.json" {
			continue
		}
		var i core.MariaDBInstance
		if json.Unmarshal(v.files[path], &i) != nil || i.ID != parts[3] || core.ValidateMariaDBInstance(i) != nil || len(p.Instances) >= 32 || names[i.Name] || ports[i.Port] {
			return p, errors.New("authenticated MariaDB instance identity is invalid")
		}
		instances[i.ID] = i
		stopped, e := recoverySQLSourceStopped(v, mariadbUnit(i.ID), false)
		if e != nil {
			return p, e
		}
		p.Stopped[i.ID] = stopped
		names[i.Name] = true
		ports[i.Port] = true
		p.Instances = append(p.Instances, i)
	}
	for _, i := range p.Instances {
		name := "etc/panel/mariadb/" + i.ID + "/" + mariaDBTLSFile
		if raw, present := v.files[name]; present {
			validMode := false
			for _, entry := range v.manifest.Entries {
				if entry.Path == name && entry.Mode == 0640 {
					validMode = true
					break
				}
			}
			if !validMode || len(raw) > 16*1024 || validateMariaDBTLSIdentity(raw, i.ID, time.Now()) != nil {
				return p, errors.New("authenticated MariaDB TLS identity or mode is invalid")
			}
			p.TLSIdentities[i.ID] = append([]byte(nil), raw...)
		}
	}
	dbs := map[string]mariaDBDatabaseManifest{}
	dbNames := map[string]bool{}
	for _, path := range paths {
		parts := strings.Split(path, "/")
		if len(parts) != 6 || strings.Join(parts[:3], "/") != "etc/panel/mariadb" || parts[4] != "databases" || !strings.HasSuffix(parts[5], ".json") {
			continue
		}
		var d mariaDBDatabaseManifest
		id := strings.TrimSuffix(parts[5], ".json")
		if json.Unmarshal(v.files[path], &d) != nil || core.ValidateMariaDBDatabase(d.Database) != nil || d.Database.ID != id || d.Database.InstanceID != parts[3] || d.Database.Username != "mdb_"+id[:20] || d.Database.RecoveryState != "" || d.Database.RecoveryOperationID != "" || len(d.Password) != 64 || !core.ValidID(d.Password[:32]) || !core.ValidID(d.Password[32:]) || len(p.Databases) >= recoveryPreviewLimit {
			return p, errors.New("authenticated MariaDB database or credential is invalid")
		}
		if _, ok := instances[d.Database.InstanceID]; !ok {
			return p, errors.New("MariaDB database references an absent instance")
		}
		private := false
		for _, entry := range v.manifest.Entries {
			if entry.Path == path && entry.Mode == 0600 {
				private = true
				break
			}
		}
		if !private {
			return p, errors.New("MariaDB credential manifest must have mode0600")
		}
		key := d.Database.InstanceID + "/" + d.Database.Name
		if dbNames[key] {
			return p, errors.New("duplicate MariaDB database name")
		}
		dbNames[key] = true
		dbs[id] = d
		p.Databases = append(p.Databases, d)
	}
	for _, member := range m.Members {
		if member.Kind != "mariadb" {
			continue
		}
		if member.MariaDB == nil {
			return p, errors.New("missing MariaDB backup identity")
		}
		b := *member.MariaDB
		d, ok := dbs[b.DatabaseID]
		i := instances[d.Database.InstanceID]
		r, _ := runtimecatalog.Find(i.ReleaseID)
		if !ok || !validMariaDBBackup(b) || b.InstanceID != i.ID || b.DatabaseName != d.Database.Name || b.Version != r.Version || member.Path != "backups/mariadb/"+i.ID+"/"+b.ID+".sql" || p.Backups[b.DatabaseID].MariaDB != nil {
			return p, errors.New("MariaDB recovery backup association mismatch")
		}
		p.Backups[b.DatabaseID] = member
	}
	if len(p.Backups) != len(p.Databases) {
		return p, errors.New("every MariaDB database requires its exact snapshot-registered backup")
	}
	return p, nil
}
