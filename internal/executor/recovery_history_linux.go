//go:build linux

package executor

import (
	"context"
	"encoding/hex"
	"errors"
	"local/panel/internal/core"
	"strings"
	"time"
)

func validRecoverySystemBackup(b core.SystemBackup) bool {
	_, err := hex.DecodeString(b.SHA256)
	_, at := time.Parse(time.RFC3339, b.CreatedAt)
	return core.ValidID(b.ID) && core.ValidSystemBackupFormat(b.Format) && b.Bytes > 0 && b.Bytes <= systemBackupMax && len(b.SHA256) == 64 && err == nil && at == nil && b.Files > 0 && b.Files <= 10000 && b.Schema >= 21 && (b.Arch == "amd64" || b.Arch == "arm64")
}

// A history supplement is bound to every archive row in the authenticated
// snapshot, not to the current source DB or an ad-hoc filesystem enumeration.
func recoveryScopeInventory(ctx context.Context, v verifiedSystemBundle, scope string) (core.SystemRecoveryPreview, []recoveryCandidate, error) {
	preview, latest, err := recoverySnapshotInventory(ctx, v)
	if err != nil || scope == recoverySetScope {
		return preview, latest, err
	}
	if scope != recoveryHistoryScope {
		return preview, nil, errors.New("unknown recovery archive scope")
	}
	db, err := openRecoverySnapshot(ctx, v.files["var/lib/panel/panel.db"])
	if err != nil {
		return preview, nil, err
	}
	defer db.Close()
	all := []recoveryCandidate{}
	rows, err := db.QueryContext(ctx, `SELECT id,site_id,format,files,source_bytes,bytes,sha256,created_at FROM site_backups ORDER BY site_id,created_at,id LIMIT 1001`)
	if err != nil {
		return preview, nil, err
	}
	for rows.Next() {
		b := new(core.SiteBackup)
		if err = rows.Scan(&b.ID, &b.SiteID, &b.Format, &b.Files, &b.SourceBytes, &b.Bytes, &b.SHA256, &b.CreatedAt); err != nil {
			break
		}
		all = append(all, recoveryCandidate{item: core.RecoveryComponent{Kind: "site"}, site: b})
	}
	err = errors.Join(err, rows.Err(), rows.Close())
	if err != nil {
		return preview, nil, err
	}
	provenance := "''"
	if v.manifest.Schema >= 63 {
		provenance = "provenance_json"
	}
	rows, err = db.QueryContext(ctx, `SELECT id,database_id,server_id,version,bytes,sha256,created_at,`+provenance+` FROM mysql_backups ORDER BY server_id,database_id,created_at,id LIMIT 1001`)
	if err != nil {
		return preview, nil, err
	}
	for rows.Next() {
		b, e := core.ScanDatabaseBackup(rows)
		if e != nil {
			err = e
			break
		}
		all = append(all, recoveryCandidate{item: core.RecoveryComponent{Kind: "database", RequiredVersion: b.Version}, mysql: &b})
	}
	err = errors.Join(err, rows.Err(), rows.Close())
	if err != nil {
		return preview, nil, err
	}
	table := "mariadb_registered_backups"
	if v.manifest.Schema < 53 {
		table = "mariadb_schedule_backups"
	}
	rows, err = db.QueryContext(ctx, `SELECT id,database_id,instance_id,database_name,release_id,bytes,sha256,created_at FROM `+table+` ORDER BY instance_id,database_id,created_at,id LIMIT 1001`)
	if err != nil {
		return preview, nil, err
	}
	for rows.Next() {
		b := new(core.MariaDBBackup)
		var release string
		if err = rows.Scan(&b.ID, &b.DatabaseID, &b.InstanceID, &b.DatabaseName, &release, &b.Bytes, &b.SHA256, &b.CreatedAt); err != nil {
			break
		}
		if !strings.HasPrefix(release, "mariadb-") {
			err = errors.New("historical MariaDB release identity differs")
			break
		}
		b.Version = strings.TrimPrefix(release, "mariadb-")
		all = append(all, recoveryCandidate{item: core.RecoveryComponent{Kind: "mariadb", RequiredVersion: b.Version}, maria: b})
	}
	err = errors.Join(err, rows.Err(), rows.Close())
	if err != nil {
		return preview, nil, err
	}
	rows, err = db.QueryContext(ctx, `SELECT id,format,bytes,sha256,files,schema_version,architecture,created_at FROM system_backups ORDER BY created_at,id LIMIT 1001`)
	if err != nil {
		return preview, nil, err
	}
	for rows.Next() {
		b := new(core.SystemBackup)
		if err = rows.Scan(&b.ID, &b.Format, &b.Bytes, &b.SHA256, &b.Files, &b.Schema, &b.Arch, &b.CreatedAt); err != nil {
			break
		}
		all = append(all, recoveryCandidate{item: core.RecoveryComponent{Kind: "system"}, system: b})
	}
	err = errors.Join(err, rows.Err(), rows.Close())
	if err != nil {
		return preview, nil, err
	}
	// Reuse the strict typed identities and duplicate-path checks before callers
	// can open an archive or write a destination.
	if _, err = recoverySetMembers(all); err != nil {
		return preview, nil, err
	}
	return preview, all, nil
}
