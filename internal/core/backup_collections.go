package core

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"reflect"
	"sort"
	"time"
)

type BackupCollectionMember struct {
	Ordinal       int              `json:"ordinal"`
	Kind          string           `json:"kind"`
	TargetID      string           `json:"target_id"`
	Name          string           `json:"name"`
	ParentID      string           `json:"parent_id,omitempty"`
	ParentName    string           `json:"parent_name,omitempty"`
	ReleaseID     string           `json:"release_id,omitempty"`
	SiteRevision  int64            `json:"site_revision,omitempty"`
	ChildJobID    string           `json:"child_job_id,omitempty"`
	ArtifactID    string           `json:"artifact_id,omitempty"`
	State         string           `json:"state"`
	Error         string           `json:"error,omitempty"`
	Site          *Site            `json:"-"`
	Database      *Database        `json:"-"`
	Server        *DatabaseServer  `json:"-"`
	MariaDB       *MariaDBDatabase `json:"-"`
	MariaInstance *MariaDBInstance `json:"-"`
}

type collectionMemberPayload struct {
	Member        BackupCollectionMember `json:"member"`
	Site          *Site                  `json:"site,omitempty"`
	Database      *Database              `json:"database,omitempty"`
	Server        *DatabaseServer        `json:"server,omitempty"`
	MariaDB       *MariaDBDatabase       `json:"mariadb,omitempty"`
	MariaInstance *MariaDBInstance       `json:"maria_instance,omitempty"`
}

type BackupCollection struct {
	ID          string                   `json:"id"`
	State       string                   `json:"state"`
	Error       string                   `json:"error,omitempty"`
	CreatedAt   string                   `json:"created_at"`
	UpdatedAt   string                   `json:"updated_at"`
	Members     []BackupCollectionMember `json:"members"`
	Completed   int                      `json:"completed"`
	Scope       string                   `json:"scope"`
	Consistency string                   `json:"consistency"`
}

func (s *Store) collectionInventory(ctx context.Context, ex *ExecutorClient) ([]BackupCollectionMember, error) {
	sites, err := s.Sites()
	if err != nil {
		return nil, err
	}
	databases, err := s.Databases()
	if err != nil {
		return nil, err
	}
	servers, err := s.DatabaseServers()
	if err != nil {
		return nil, err
	}
	items := []BackupCollectionMember{}
	for _, v := range sites {
		if v.Status == "archived" {
			continue
		}
		if v.Status == "provisioning" || v.Status == "needs_attention" {
			return nil, errors.New("网站有未完成配置，不能收集完整备份")
		}
		v := v
		items = append(items, BackupCollectionMember{Kind: "site", TargetID: v.ID, Name: v.Name, ReleaseID: v.PHPVersionID, SiteRevision: v.SettingsRevision, Site: &v})
	}
	for _, v := range databases {
		var server *DatabaseServer
		for _, candidate := range servers {
			if candidate.ID == v.ServerID {
				copy := candidate
				server = &copy
				break
			}
		}
		if server == nil || server.Status != "running" || v.Status != "ready" && v.Status != "quarantined" {
			return nil, errors.New("MySQL 实例或数据库未就绪，不能收集完整备份")
		}
		v := v
		items = append(items, BackupCollectionMember{Kind: "database", TargetID: v.ID, Name: v.Name, ParentID: server.ID, ParentName: server.Name, ReleaseID: server.ReleaseID, Database: &v, Server: server})
	}
	var maria struct {
		Databases []MariaDBDatabase `json:"databases"`
	}
	var instances struct {
		Instances []MariaDBInstance `json:"instances"`
	}
	if err = ex.Call(ctx, http.MethodGet, "/v1/mariadb/databases", nil, &maria); err != nil {
		return nil, err
	}
	if err = ex.Call(ctx, http.MethodGet, "/v1/mariadb/instances", nil, &instances); err != nil {
		return nil, err
	}
	for _, d := range maria.Databases {
		var instance *MariaDBInstance
		for _, i := range instances.Instances {
			if i.ID == d.InstanceID {
				copy := i
				instance = &copy
				break
			}
		}
		if ValidateMariaDBDatabase(d) != nil || instance == nil || ValidateMariaDBInstance(*instance) != nil || instance.Status != "running" || d.RecoveryState != "" && d.RecoveryState != "none" {
			return nil, errors.New("MariaDB 实例、数据库或恢复状态未就绪")
		}
		d := d
		items = append(items, BackupCollectionMember{Kind: "mariadb", TargetID: d.ID, Name: d.Name, ParentID: instance.ID, ParentName: instance.Name, ReleaseID: instance.ReleaseID, MariaDB: &d, MariaInstance: instance})
	}
	if len(items) == 0 || len(items) > 1000 {
		return nil, errors.New("备份收集要求1–1000个受管资源")
	}
	sort.Slice(items, func(i, j int) bool {
		if items[i].Kind == items[j].Kind {
			return items[i].TargetID < items[j].TargetID
		}
		return items[i].Kind < items[j].Kind
	})
	seen := map[string]bool{}
	for n := range items {
		key := items[n].Kind + ":" + items[n].TargetID
		if !ValidID(items[n].TargetID) || seen[key] {
			return nil, errors.New("备份收集资源身份重复或无效")
		}
		seen[key] = true
		items[n].Ordinal = n
		items[n].State = "pending"
	}
	return items, nil
}

func (s *Store) QueueBackupCollection(items []BackupCollectionMember, key, actor string) (string, error) {
	if key == "" || len(key) > 128 || len(items) == 0 || len(items) > 1000 {
		return "", errors.New("备份收集参数无效")
	}
	tx, err := s.DB.Begin()
	if err != nil {
		return "", err
	}
	defer tx.Rollback()
	var prior string
	err = tx.QueryRow(`SELECT id FROM backup_collections WHERE idempotency_key=?`, key).Scan(&prior)
	if err == nil {
		return prior, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return "", err
	}
	id, now := ID(), Now()
	if _, err = tx.Exec(`INSERT INTO backup_collections(id,state,idempotency_key,created_at,updated_at) VALUES(?,'running',?,?,?)`, id, key, now, now); err != nil {
		return "", errors.New("已有备份收集任务正在执行")
	}
	for n, item := range items {
		if item.Ordinal != n || !ValidID(item.TargetID) {
			return "", errors.New("备份收集目标无效")
		}
		raw, _ := json.Marshal(collectionMemberPayload{Member: item, Site: item.Site, Database: item.Database, Server: item.Server, MariaDB: item.MariaDB, MariaInstance: item.MariaInstance})
		if _, err = tx.Exec(`INSERT INTO backup_collection_members(collection_id,ordinal,kind,target_id,payload) VALUES(?,?,?,?,?)`, id, n, item.Kind, item.TargetID, string(raw)); err != nil {
			return "", err
		}
	}
	if _, err = tx.Exec(`INSERT INTO audit_logs(actor,action,target,result,created_at) VALUES(?,'backup.collection.queue',?,'queued',?)`, actor, id, now); err != nil {
		return "", err
	}
	return id, tx.Commit()
}

func (s *Store) BackupCollection(id string) (BackupCollection, error) {
	c := BackupCollection{Members: []BackupCollectionMember{}, Scope: "unarchived-public-websites-and-registered-SQL", Consistency: "independent-artifact-times"}
	err := s.DB.QueryRow(`SELECT id,state,error,created_at,updated_at FROM backup_collections WHERE id=?`, id).Scan(&c.ID, &c.State, &c.Error, &c.CreatedAt, &c.UpdatedAt)
	if err != nil {
		return c, err
	}
	rows, err := s.DB.Query(`SELECT ordinal,kind,target_id,payload,child_job_id,artifact_id,state,error FROM backup_collection_members WHERE collection_id=? ORDER BY ordinal`, id)
	if err != nil {
		return c, err
	}
	defer rows.Close()
	for rows.Next() {
		var m BackupCollectionMember
		var raw string
		if err = rows.Scan(&m.Ordinal, &m.Kind, &m.TargetID, &raw, &m.ChildJobID, &m.ArtifactID, &m.State, &m.Error); err != nil {
			return c, err
		}
		var p collectionMemberPayload
		if json.Unmarshal([]byte(raw), &p) != nil || p.Member.Kind != m.Kind || p.Member.TargetID != m.TargetID || p.Member.Ordinal != m.Ordinal {
			return c, errors.New("备份集合目标登记损坏")
		}
		m.Name, m.ParentID, m.ParentName, m.ReleaseID, m.SiteRevision = p.Member.Name, p.Member.ParentID, p.Member.ParentName, p.Member.ReleaseID, p.Member.SiteRevision
		m.Site, m.Database, m.Server, m.MariaDB, m.MariaInstance = p.Site, p.Database, p.Server, p.MariaDB, p.MariaInstance
		if m.State == "succeeded" {
			c.Completed++
		}
		c.Members = append(c.Members, m)
	}
	return c, rows.Err()
}

func (s *Store) BackupArtifactPinned(kind, id string) (bool, error) {
	if kind == "database" {
		var n int
		e := s.DB.QueryRow("SELECT count(*) FROM mysql_restore_recovery_requests WHERE state!='completed' AND (backup_id=? OR job_id=?)", id, id).Scan(&n)
		if e != nil || n != 0 {
			return n != 0, e
		}
	}
	active, err := s.ActiveRecoveryExport()
	if err != nil || active {
		return active, err
	}
	var n int
	err = s.DB.QueryRow(`SELECT count(*) FROM backup_collection_members m JOIN backup_collections c ON c.id=m.collection_id WHERE m.kind=? AND m.artifact_id=? AND c.state!='cancelled'`, kind, id).Scan(&n)
	return n > 0, err
}

func sameCollectionInventory(a, b []BackupCollectionMember) bool {
	if len(a) != len(b) {
		return false
	}
	for n := range a {
		x, y := a[n], b[n]
		if x.Kind != y.Kind || x.TargetID != y.TargetID || x.Name != y.Name || x.ParentID != y.ParentID || x.ReleaseID != y.ReleaseID || x.SiteRevision != y.SiteRevision {
			return false
		}
		if x.Site != nil && (y.Site == nil || x.Site.Domain != y.Site.Domain || x.Site.Slug != y.Site.Slug || !reflect.DeepEqual(x.Site.Settings, y.Site.Settings)) {
			return false
		}
		if x.Server != nil && (y.Server == nil || x.Server.Port != y.Server.Port) {
			return false
		}
		if x.MariaInstance != nil && (y.MariaInstance == nil || x.MariaInstance.Port != y.MariaInstance.Port) {
			return false
		}
	}
	return true
}

func (s *Store) collectionMemberFailure(id string, m BackupCollectionMember, message string) error {
	if len(message) > 500 {
		message = message[:500]
	}
	tx, err := s.DB.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err = tx.Exec(`UPDATE backup_collection_members SET state='failed',error=? WHERE collection_id=? AND ordinal=?`, message, id, m.Ordinal); err != nil {
		return err
	}
	if _, err = tx.Exec(`UPDATE backup_collections SET state='failed',error=?,updated_at=? WHERE id=? AND state='running'`, message, Now(), id); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) advanceBackupCollection(ctx context.Context, ex *ExecutorClient, id string) error {
	s.backupCollectionMu.Lock()
	defer s.backupCollectionMu.Unlock()
	c, err := s.BackupCollection(id)
	if err != nil || c.State != "running" {
		return err
	}
	var member *BackupCollectionMember
	for n := range c.Members {
		if c.Members[n].State != "succeeded" {
			member = &c.Members[n]
			break
		}
	}
	if member == nil {
		current, e := s.collectionInventory(ctx, ex)
		if e != nil {
			return e
		}
		if !sameCollectionInventory(c.Members, current) {
			_, err = s.DB.Exec(`UPDATE backup_collections SET state='failed',error='备份收集期间资源范围、绑定或版本已变化',updated_at=? WHERE id=? AND state='running'`, Now(), id)
			return err
		}
		_, err = s.DB.Exec(`UPDATE backup_collections SET state='succeeded',error='',updated_at=? WHERE id=? AND state='running'`, Now(), id)
		return err
	}
	m := *member
	if m.ChildJobID == "" {
		key := fmt.Sprintf("backup-collection:%s:%d", id, m.Ordinal)
		var child, artifact string
		switch m.Kind {
		case "site":
			if m.Site == nil {
				return s.collectionMemberFailure(id, m, "网站目标丢失")
			}
			actual, e := s.Site(m.TargetID)
			if e != nil || actual.Name != m.Name || actual.PHPVersionID != m.ReleaseID || actual.SettingsRevision != m.SiteRevision {
				return s.collectionMemberFailure(id, m, "网站身份或绑定已变化")
			}
			child, err = s.QueueSiteBackup(m.TargetID, m.Name, key, "backup-collection")
			if err == nil {
				var raw string
				err = s.DB.QueryRow(`SELECT payload FROM jobs WHERE id=? AND kind='backup_site'`, child).Scan(&raw)
				var p JobPayload
				if err == nil && (json.Unmarshal([]byte(raw), &p) != nil || p.SiteBackup == nil) {
					err = errors.New("网站备份子任务身份丢失")
				}
				if err == nil {
					artifact = p.SiteBackup.ID
				}
			}
		case "database":
			if m.Database == nil || m.Server == nil {
				return s.collectionMemberFailure(id, m, "MySQL 目标丢失")
			}
			d, e := s.Database(m.TargetID)
			server, se := s.DatabaseServer(m.ParentID)
			if e != nil || se != nil || d.Name != m.Name || d.ServerID != m.ParentID || server.ReleaseID != m.ReleaseID || server.Port != m.Server.Port || d.Status != "ready" && d.Status != "quarantined" || server.Status != "running" {
				return s.collectionMemberFailure(id, m, "MySQL 身份或版本已变化")
			}
			child, err = s.QueueDatabase(DatabaseOperation{Action: "backup_database", Server: server, Database: d}, key, "backup-collection")
			if err == nil {
				var raw string
				err = s.DB.QueryRow(`SELECT payload FROM mysql_jobs WHERE id=?`, child).Scan(&raw)
				var p DatabaseOperation
				if err == nil && json.Unmarshal([]byte(raw), &p) != nil {
					err = errors.New("MySQL 备份子任务身份丢失")
				}
				artifact = p.Backup.ID
			}
		case "mariadb":
			if m.MariaDB == nil || m.MariaInstance == nil {
				return s.collectionMemberFailure(id, m, "MariaDB 目标丢失")
			}
			child, err = s.QueueMariaDBBackup(*m.MariaDB, *m.MariaInstance, key, "backup-collection")
			if err == nil {
				var j MariaDBBackupJob
				j, err = s.MariaDBBackupJob(child)
				artifact = j.ArtifactID
			}
		default:
			return s.collectionMemberFailure(id, m, "备份类型无效")
		}
		if err != nil {
			return s.collectionMemberFailure(id, m, err.Error())
		}
		if !ValidID(child) || !ValidID(artifact) {
			return s.collectionMemberFailure(id, m, "备份子任务或产物身份无效")
		}
		_, err = s.DB.Exec(`UPDATE backup_collection_members SET child_job_id=?,artifact_id=?,state='running' WHERE collection_id=? AND ordinal=? AND child_job_id=''`, child, artifact, id, m.Ordinal)
		return err
	}
	var state, message string
	switch m.Kind {
	case "site":
		err = s.DB.QueryRow(`SELECT state,error FROM jobs WHERE id=? AND kind='backup_site'`, m.ChildJobID).Scan(&state, &message)
	case "database":
		err = s.DB.QueryRow(`SELECT state,error FROM mysql_jobs WHERE id=? AND kind='backup_database'`, m.ChildJobID).Scan(&state, &message)
	case "mariadb":
		err = s.DB.QueryRow(`SELECT state,error FROM mariadb_backup_jobs WHERE id=?`, m.ChildJobID).Scan(&state, &message)
	}
	if err != nil {
		return s.collectionMemberFailure(id, m, "备份子任务记录不可读")
	}
	if state == "failed" || state == "needs_attention" {
		return s.collectionMemberFailure(id, m, message)
	}
	if state != "succeeded" {
		return nil
	}
	var found bool
	switch m.Kind {
	case "site":
		b, e := s.SiteBackup(m.ArtifactID)
		found = e == nil && b.SiteID == m.TargetID
	case "database":
		b, e := s.DatabaseBackup(m.ArtifactID)
		found = e == nil && b.DatabaseID == m.TargetID && b.ServerID == m.ParentID
	case "mariadb":
		b, e := s.RegisteredMariaDBBackup(m.ArtifactID)
		found = e == nil && b.DatabaseID == m.TargetID && b.InstanceID == m.ParentID
	}
	if !found {
		return s.collectionMemberFailure(id, m, "已完成备份的登记身份不可核对")
	}
	_, err = s.DB.Exec(`UPDATE backup_collection_members SET state='succeeded',error='' WHERE collection_id=? AND ordinal=? AND child_job_id=? AND artifact_id=? AND state='running'`, id, m.Ordinal, m.ChildJobID, m.ArtifactID)
	return err
}

func RunBackupCollectionWorker(ctx context.Context, s *Store, ex *ExecutorClient) {
	if ex == nil {
		return
	}
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			var id string
			if s.DB.QueryRow(`SELECT id FROM backup_collections WHERE state='running' ORDER BY created_at,rowid LIMIT 1`).Scan(&id) == nil {
				_ = s.advanceBackupCollection(ctx, ex, id)
			}
		}
	}
}

func (a *Server) backupCollectionRoutes(m *http.ServeMux) {
	m.HandleFunc("GET /api/backups/collections", a.authorize(func(w http.ResponseWriter, r *http.Request, u identity) {
		rows, err := a.Store.DB.Query(`SELECT id FROM backup_collections ORDER BY created_at DESC,rowid DESC LIMIT 20`)
		if err != nil {
			fail(w, 500, "读取备份收集失败")
			return
		}
		ids := []string{}
		for rows.Next() {
			var id string
			if rows.Scan(&id) != nil {
				rows.Close()
				fail(w, 500, "读取备份收集失败")
				return
			}
			ids = append(ids, id)
		}
		err = rows.Err()
		rows.Close()
		if err != nil {
			fail(w, 500, "读取备份收集失败")
			return
		}
		out := []BackupCollection{}
		for _, id := range ids {
			c, e := a.Store.BackupCollection(id)
			if e != nil {
				fail(w, 500, "读取备份收集失败")
				return
			}
			out = append(out, c)
		}
		send(w, 200, map[string]any{"collections": out})
	}))
	m.HandleFunc("POST /api/backups/collections", a.authorize(func(w http.ResponseWriter, r *http.Request, u identity) {
		key := r.Header.Get("Idempotency-Key")
		if key == "" || len(key) > 128 {
			fail(w, 400, "请提供备份收集幂等键")
			return
		}
		var prior string
		if a.Store.DB.QueryRow(`SELECT id FROM backup_collections WHERE idempotency_key=?`, key).Scan(&prior) == nil {
			send(w, 202, map[string]string{"collection_id": prior})
			return
		}
		items, err := a.Store.collectionInventory(r.Context(), a.Executor)
		if err != nil {
			fail(w, 409, err.Error())
			return
		}
		id, err := a.Store.QueueBackupCollection(items, key, u.Username)
		if err != nil {
			fail(w, 409, err.Error())
			return
		}
		send(w, 202, map[string]string{"collection_id": id})
	}))
	m.HandleFunc("GET /api/backups/collections/{id}", a.authorize(func(w http.ResponseWriter, r *http.Request, u identity) {
		c, err := a.Store.BackupCollection(r.PathValue("id"))
		if err != nil {
			fail(w, 404, "备份收集不存在")
			return
		}
		send(w, 200, c)
	}))
	m.HandleFunc("POST /api/backups/collections/{id}/cancel", a.authorize(func(w http.ResponseWriter, r *http.Request, u identity) {
		a.Store.backupCollectionMu.Lock()
		defer a.Store.backupCollectionMu.Unlock()
		res, err := a.Store.DB.Exec(`UPDATE backup_collections SET state='cancelled',updated_at=? WHERE id=? AND state IN ('running','failed','succeeded')`, Now(), r.PathValue("id"))
		if err != nil {
			fail(w, 409, "无法取消备份收集")
			return
		}
		if n, _ := res.RowsAffected(); n != 1 {
			fail(w, 404, "备份收集不存在或已取消")
			return
		}
		_ = a.Store.Audit(u.Username, "backup.collection.cancel", r.PathValue("id"), "success")
		send(w, 200, map[string]string{"state": "cancelled"})
	}))
}
