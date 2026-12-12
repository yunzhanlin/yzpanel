package core

import (
	"context"
	"database/sql"
	"errors"
	"net/http"
	"regexp"
	"strconv"
	"time"
)

const MySQLStorageMigrationMaxTargets = 16
const MySQLStorageMoveAction = "move_instance_storage"

var mysqlMigrationMount = regexp.MustCompile(`^/(?:mnt|srv/panel-storage)/[A-Za-z0-9][A-Za-z0-9._-]{0,47}$`)

func ValidMySQLMigrationMount(path string) bool {
	return mysqlMigrationMount.MatchString(path)
}

func MySQLMigrationRequiredBytes(data uint64) (uint64, bool) {
	const minimumReserve = uint64(128 << 20)
	reserve := max(data/10, minimumReserve)
	return data + reserve, data <= ^uint64(0)-reserve
}

type MySQLStorageMigrationTarget struct {
	MountPoint     string `json:"mount_point"`
	MountID        string `json:"mount_id"`
	BindingSHA     string `json:"mount_binding_sha256"`
	Filesystem     string `json:"filesystem"`
	AvailableBytes string `json:"available_bytes"`
	Persistent     bool   `json:"persistent"`
}

type MySQLStorageMigrationPreview struct {
	ServerID      string                        `json:"server_id"`
	ReleaseID     string                        `json:"release_id"`
	Source        string                        `json:"source"`
	SourceMountID string                        `json:"source_mount_id"`
	SourceBinding string                        `json:"source_mount_binding_sha256"`
	DataBytes     string                        `json:"data_bytes"`
	RequiredBytes string                        `json:"required_bytes"`
	SampledAt     string                        `json:"sampled_at"`
	Targets       []MySQLStorageMigrationTarget `json:"targets"`
}

// A move is bound to the exact filesystem identities from an earlier preview.
// The executor rechecks both identities and capacity after acquiring the native
// instance lock and before opening a candidate directory.
type MySQLStorageSelection struct {
	ReleaseID     string `json:"release_id"`
	SourceBinding string `json:"source_mount_binding_sha256"`
	TargetBinding string `json:"target_mount_binding_sha256"`
	Target        string `json:"target"`
}

func (selection MySQLStorageSelection) ValidFor(server DatabaseServer) bool {
	return ValidDatabaseServer(server) && server.Status == "stopped" && selection.ReleaseID == server.ReleaseID &&
		lowerHex(selection.SourceBinding, 64) && lowerHex(selection.TargetBinding, 64) &&
		selection.SourceBinding != selection.TargetBinding && ValidMySQLMigrationMount(selection.Target)
}

func canonicalMySQLStorageUint(raw string) (uint64, bool) {
	value, err := strconv.ParseUint(raw, 10, 64)
	return value, err == nil && strconv.FormatUint(value, 10) == raw
}

func (preview MySQLStorageMigrationPreview) ValidFor(server DatabaseServer) bool {
	sourceID, validSource := canonicalMySQLStorageUint(preview.SourceMountID)
	data, validData := canonicalMySQLStorageUint(preview.DataBytes)
	required, validRequired := canonicalMySQLStorageUint(preview.RequiredBytes)
	expected, fits := MySQLMigrationRequiredBytes(data)
	_, dateErr := time.Parse(time.RFC3339, preview.SampledAt)
	if preview.ServerID != server.ID || preview.ReleaseID != server.ReleaseID ||
		preview.Source != "/srv/panel/mysql/"+server.ID+"/data" || server.Status != "stopped" ||
		!validSource || sourceID == 0 || !lowerHex(preview.SourceBinding, 64) || !validData || data == 0 ||
		!validRequired || !fits || required != expected || dateErr != nil ||
		preview.Targets == nil || len(preview.Targets) > MySQLStorageMigrationMaxTargets {
		return false
	}
	mountIDs := map[uint64]bool{sourceID: true}
	previous := ""
	for _, target := range preview.Targets {
		mountID, validMount := canonicalMySQLStorageUint(target.MountID)
		_, validFree := canonicalMySQLStorageUint(target.AvailableBytes)
		if !validMount || mountID == 0 || mountIDs[mountID] || !lowerHex(target.BindingSHA, 64) ||
			!ValidMySQLMigrationMount(target.MountPoint) || target.MountPoint <= previous ||
			target.Filesystem != "ext4" && target.Filesystem != "xfs" || !validFree {
			return false
		}
		previous = target.MountPoint
		mountIDs[mountID] = true
	}
	return true
}

func (a *Server) mysqlStorageMigrationPreview(w http.ResponseWriter, r *http.Request, u identity) {
	w.Header().Set("Cache-Control", "no-store")
	access, err := a.Store.UserAccess(u.ID)
	if err != nil || !fullAdministrator(access) || len(access.SiteIDs) != 0 {
		fail(w, http.StatusForbidden, "MySQL 迁移预检仅完整主机管理员可查看")
		return
	}
	id := r.PathValue("id")
	if !ValidID(id) || r.URL.RawQuery != "" || r.URL.ForceQuery {
		fail(w, http.StatusNotFound, "MySQL 实例不存在")
		return
	}
	server, err := a.Store.DatabaseServer(id)
	if err != nil {
		fail(w, http.StatusNotFound, "MySQL 实例不存在")
		return
	}
	if server.Status != "stopped" {
		fail(w, http.StatusConflict, "请先停止所选 MySQL 实例再检查迁移条件")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 18*time.Second)
	defer cancel()
	var preview MySQLStorageMigrationPreview
	if a.Executor == nil || a.Executor.Call(ctx, http.MethodGet, "/v1/databases/instances/"+id+"/storage/migration", nil, &preview) != nil ||
		!preview.ValidFor(server) {
		fail(w, http.StatusConflict, "无法完整核对 MySQL 数据目录、实例停机或目标挂载")
		return
	}
	latest, err := a.Store.DatabaseServer(id)
	if err != nil || latest != server {
		fail(w, http.StatusConflict, "MySQL 实例已变化，请重新检查迁移条件")
		return
	}
	current, err := a.Store.UserAccess(u.ID)
	if err != nil || current.Revision != access.Revision {
		fail(w, http.StatusForbidden, "迁移预检权限已变化")
		return
	}
	send(w, http.StatusOK, preview)
}

func (op DatabaseOperation) ValidStorageMove() bool {
	if op.Action != MySQLStorageMoveAction {
		return op.StorageMove == nil
	}
	return op.StorageMove != nil && op.StorageMove.ValidFor(op.Server) &&
		op.Database == (Database{}) && op.Backup == (DatabaseBackup{}) && op.TargetServer == (DatabaseServer{}) &&
		op.TargetDatabase == (Database{}) && op.SourceMariaDB == nil && op.Import == nil && op.Account == nil &&
		op.PreviousDatabase == nil && op.PreviousAccount == nil
}

func checkMySQLStorageMove(tx *sql.Tx, op DatabaseOperation) error {
	if !op.ValidStorageMove() {
		return errors.New("MySQL 目标挂载与任务不匹配")
	}
	var current DatabaseServer
	err := tx.QueryRow("SELECT id,name,release_id,port,status,created_at FROM mysql_servers WHERE id=?", op.Server.ID).
		Scan(&current.ID, &current.Name, &current.ReleaseID, &current.Port, &current.Status, &current.CreatedAt)
	if err != nil || current != op.Server {
		return errors.New("MySQL 版本、端口或停机状态已变化，请重新预检")
	}
	return nil
}

func (a *Server) moveMySQLStorage(w http.ResponseWriter, r *http.Request, u identity) {
	access, err := a.Store.UserAccess(u.ID)
	if err != nil || !fullAdministrator(access) || len(access.SiteIDs) != 0 {
		fail(w, http.StatusForbidden, "MySQL 数据目录迁移仅限完整主机管理员")
		return
	}
	id := r.PathValue("id")
	if !ValidID(id) || r.URL.RawQuery != "" || r.URL.ForceQuery {
		fail(w, http.StatusNotFound, "MySQL 实例不存在")
		return
	}
	var in MySQLStorageSelection
	if !decode(w, r, &in) {
		return
	}
	server, err := a.Store.DatabaseServer(id)
	if err != nil {
		fail(w, http.StatusNotFound, "MySQL 实例不存在")
		return
	}
	if !in.ValidFor(server) {
		fail(w, http.StatusConflict, "请停止原实例并重新选择通过预检的目标挂载")
		return
	}
	a.queueDatabase(w, r, u, DatabaseOperation{Action: MySQLStorageMoveAction, Server: server, StorageMove: &in})
}
