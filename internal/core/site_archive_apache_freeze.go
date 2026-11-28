package core

import (
	"database/sql"
	"encoding/json"
	"errors"
	"reflect"
)

// The queue freezes Apache's complete current peer set in the same SQLite
// transaction as its persistent request. Replay always uses that saved set.
func freezeArchiveApachePeers(tx *sql.Tx, jobID, targetID string, includeTarget bool) ([]Site, error) {
	var busy int
	if err := tx.QueryRow(`SELECT (SELECT count(*) FROM jobs WHERE id!=? AND state IN ('queued','running','needs_attention') AND kind!='backup_site')+(SELECT count(*) FROM site_apply_acknowledgements WHERE state='pending')`, jobID).Scan(&busy); err != nil {
		return nil, err
	}
	if busy != 0 {
		return nil, errors.New("共享网站任务或确认尚未完成，不能冻结 Apache 当前同伴")
	}
	rows, err := tx.Query(`SELECT id,name,domain,slug,status,created_at,updated_at,runtime_instance_id,php_version_id,settings_json,settings_revision FROM sites WHERE status!='archived' AND NOT EXISTS(SELECT 1 FROM site_archives a WHERE a.site_id=sites.id) ORDER BY created_at DESC,rowid DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Site{}
	for rows.Next() {
		var site Site
		var settings string
		if err = rows.Scan(&site.ID, &site.Name, &site.Domain, &site.Slug, &site.Status, &site.CreatedAt, &site.UpdatedAt, &site.RuntimeInstanceID, &site.PHPVersionID, &settings, &site.SettingsRevision); err != nil {
			return nil, err
		}
		if err = json.Unmarshal([]byte(settings), &site.Settings); err != nil {
			return nil, err
		}
		site.Settings = DefaultSiteSettings(site.Settings)
		if site.Status != "running" && site.Status != "stopped" {
			return nil, errors.New("同伴网站状态尚未稳定，不能冻结 Apache 配置")
		}
		if site.ID == targetID && !includeTarget {
			continue
		}
		out = append(out, site)
		if len(out) > 1024 {
			return nil, errors.New("Apache 当前网站集合超限")
		}
	}
	return out, rows.Err()
}

func freezeArchiveApacheRequest(tx *sql.Tx, in ApplyRequest) (ApplyRequest, error) {
	if in.Operation != "archive" || in.Site.Settings.WebServer != "apache" {
		return in, nil
	}
	peers, err := freezeArchiveApachePeers(tx, in.JobID, in.Site.ID, true)
	if err != nil {
		return in, err
	}
	found := false
	for _, site := range peers {
		if site.ID == in.Site.ID {
			found = true
			if !reflect.DeepEqual(site, in.Site) || in.Enabled != (site.Status == "running") {
				return in, errors.New("Apache 归档目标已变化，不能固定旧目标和新同伴")
			}
		}
	}
	if !found {
		return in, errors.New("Apache 完整当前集合缺少归档目标")
	}
	in.Sites = peers
	return in, nil
}
