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
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"

	"local/panel/internal/core"
	"local/panel/internal/runtimecatalog"
)

func inspectMariaDBOverwrite(ctx context.Context, m mariaDBDatabaseManifest, i core.MariaDBInstance, source core.MariaDBBackup) (mariaDBOverwriteJournal, error) {
	j := mariaDBOverwriteJournal{ID: core.ID(), Instance: i, Database: m.Database, ManifestSHA256: mariaDBManifestDigest(m), Phase: "prepared", Action: "import", Locked: map[string]bool{}, UpdatedAt: core.Now()}
	if source.ID != "" {
		j.Action, j.Source = "restore", source
	}
	actual, e := readMariaDBDatabase(i.ID, m.Database.ID)
	if e != nil || mariaDBManifestDigest(actual) != j.ManifestSHA256 {
		return j, errors.New("MariaDB 原数据库身份或凭据已改变")
	}
	if e = ensureMariaDBImportGrants(ctx, i, m); e != nil {
		return j, e
	}
	raw, e := mariaDBSQL(ctx, i, "SELECT JSON_ARRAY(DEFAULT_CHARACTER_SET_NAME,DEFAULT_COLLATION_NAME) FROM information_schema.SCHEMATA WHERE SCHEMA_NAME='"+m.Database.Name+"';")
	var options []string
	if e != nil || json.Unmarshal([]byte(raw), &options) != nil || len(options) != 2 {
		return j, errors.New("无法核对 MariaDB 原字符集和排序规则")
	}
	j.Charset, j.Collation = options[0], options[1]
	// A scheduler can write without a client connection. Disabled events can be
	// backed up/restored; enabled ones need explicit maintenance before replacement.
	n, e := mariaDBSQL(ctx, i, "SELECT COUNT(*) FROM information_schema.EVENTS WHERE EVENT_SCHEMA='"+m.Database.Name+"' AND STATUS='ENABLED';")
	if e != nil || n != "0" {
		return j, errors.New("MariaDB 目标库仍有启用的事件，请先停用事件再导入或恢复")
	}
	raw, e = mariaDBSQL(ctx, i, "SELECT JSON_ARRAY(Host,IF(COALESCE(JSON_VALUE(Priv,'$.account_locked'),0),1,0),IF(JSON_VALUE(Priv,'$.plugin')='mysql_native_password' AND JSON_VALUE(Priv,'$.authentication_string')=PASSWORD('"+m.Password+"') AND JSON_EXTRACT(Priv,'$.auth_or') IS NULL,1,0)) FROM mysql.global_priv WHERE User='"+m.Database.Username+"' ORDER BY Host;")
	if e != nil {
		return j, errors.New("无法核对 MariaDB 原账号认证与锁定状态")
	}
	for _, line := range strings.Split(raw, "\n") {
		var row []json.RawMessage
		var host string
		var locked, auth int
		if json.Unmarshal([]byte(line), &row) != nil || len(row) != 3 || json.Unmarshal(row[0], &host) != nil || json.Unmarshal(row[1], &locked) != nil || json.Unmarshal(row[2], &auth) != nil || auth != 1 || (locked != 0 && locked != 1) || (host != "localhost" && host != "127.0.0.1") {
			return j, errors.New("MariaDB 原认证方式、密码或账号范围不在可恢复范围")
		}
		if _, exists := j.Locked[host]; exists {
			return j, errors.New("MariaDB 原账号重复")
		}
		j.Locked[host] = locked == 1
	}
	if !validMariaDBOverwrite(j) {
		return j, errors.New("MariaDB 覆盖恢复参数无效")
	}
	if j.Action == "import" && (j.Locked["localhost"] || j.Locked["127.0.0.1"]) {
		return j, errors.New("MariaDB 原应用账号已锁定，请先核对账号状态再上传导入")
	}
	return j, nil
}

func lockMariaDBOverwriteAccounts(ctx context.Context, j mariaDBOverwriteJournal) error {
	if !validMariaDBOverwrite(j) {
		return errors.New("MariaDB 维护记录无效")
	}
	for _, host := range []string{"localhost", "127.0.0.1"} {
		if _, e := mariaDBSQL(ctx, j.Instance, "ALTER USER '"+j.Database.Username+"'@'"+host+"' ACCOUNT LOCK;"); e != nil {
			return e
		}
	}
	n, e := mariaDBSQL(ctx, j.Instance, "SELECT COUNT(*) FROM mysql.global_priv WHERE User='"+j.Database.Username+"' AND COALESCE(JSON_VALUE(Priv,'$.account_locked'),0)=1;")
	if e != nil || n != "2" {
		return errors.New("MariaDB 应用账号未全部进入维护状态")
	}
	return nil
}

func killMariaDBOverwriteConnections(ctx context.Context, j mariaDBOverwriteJournal, keep uint64) error {
	query := "SELECT ID FROM information_schema.PROCESSLIST WHERE USER='" + j.Database.Username + "' AND ID<>" + strconv.FormatUint(keep, 10) + " ORDER BY ID;"
	raw, e := mariaDBSQL(ctx, j.Instance, query)
	if e != nil {
		return e
	}
	for _, value := range strings.Fields(raw) {
		id, e := strconv.ParseUint(value, 10, 64)
		if e != nil || id == 0 || id == keep {
			return errors.New("MariaDB 维护连接标识不可核对")
		}
		if _, e = mariaDBSQL(ctx, j.Instance, "KILL CONNECTION "+value+";"); e != nil {
			// A client may disconnect between inspection and KILL. Accept only
			// a fresh absence proof, never an arbitrary SQL error.
			n, check := mariaDBSQL(ctx, j.Instance, "SELECT COUNT(*) FROM information_schema.PROCESSLIST WHERE ID="+value+";")
			if check != nil || n != "0" {
				return errors.New("MariaDB 旧应用连接尚未关闭")
			}
		}
	}
	n, e := mariaDBSQL(ctx, j.Instance, "SELECT COUNT(*) FROM information_schema.PROCESSLIST WHERE USER='"+j.Database.Username+"' AND ID<>"+strconv.FormatUint(keep, 10)+";")
	if e != nil || n != "0" {
		return errors.New("MariaDB 仍有旧应用连接，拒绝替换数据")
	}
	if keep != 0 {
		n, e = mariaDBSQL(ctx, j.Instance, "SELECT COUNT(*) FROM information_schema.PROCESSLIST WHERE USER='"+j.Database.Username+"' AND ID="+strconv.FormatUint(keep, 10)+";")
		if e != nil || n != "1" {
			return errors.New("MariaDB 已认证维护连接丢失")
		}
	}
	return nil
}

func fingerprintMariaDBOverwrite(ctx context.Context, j mariaDBOverwriteJournal) (mariaDBOverwriteFingerprint, error) {
	var result mariaDBOverwriteFingerprint
	data, e := fingerprintMariaDB(ctx, j.Instance, j.Database)
	if e != nil {
		return result, e
	}
	release, ok := runtimecatalog.Find(j.Instance.ReleaseID)
	if !ok || release.Family != "mariadb" {
		return result, errors.New("MariaDB 指纹版本无效")
	}
	h := sha256.New()
	cmd := exec.CommandContext(ctx, release.Prefix()+"/bin/mariadb-dump", "--no-defaults", "--socket=/run/panel-mariadb-"+j.Instance.ID+"/mariadb.sock", "--user=root", "--no-data", "--routines", "--triggers", "--events", "--skip-comments", "--skip-lock-tables", j.Database.Name)
	cmd.Env = mariadbEnv(release)
	cmd.Stdout = h
	cmd.Stderr = &boundedBuffer{max: 4096}
	cmd.WaitDelay = 2 * time.Second
	if e = cmd.Run(); e != nil {
		return result, errors.New("MariaDB 对象定义指纹未完成")
	}
	result.Data, result.SchemaSHA256 = data, hex.EncodeToString(h.Sum(nil))
	return result, nil
}

func resetMariaDBOverwriteSQL(j mariaDBOverwriteJournal) (string, error) {
	if !validMariaDBOverwrite(j) {
		return "", errors.New("MariaDB 恢复记录无效")
	}
	return "DROP DATABASE IF EXISTS `" + j.Database.Name + "`; CREATE DATABASE `" + j.Database.Name + "` CHARACTER SET " + j.Charset + " COLLATE " + j.Collation + "; USE `" + j.Database.Name + "`;\n", nil
}

func restoreMariaDBOverwriteAccess(ctx context.Context, j mariaDBOverwriteJournal, m mariaDBDatabaseManifest) (ret error) {
	if mariaDBManifestDigest(m) != j.ManifestSHA256 {
		return errors.New("MariaDB 原凭据身份已改变")
	}
	defer func() {
		if ret != nil {
			locked, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			_ = lockMariaDBOverwriteAccounts(locked, j)
		}
	}()
	for _, host := range []string{"localhost", "127.0.0.1"} {
		account := "'" + j.Database.Username + "'@'" + host + "'"
		if _, e := mariaDBSQL(ctx, j.Instance, "ALTER USER "+account+" IDENTIFIED VIA mysql_native_password USING PASSWORD('"+m.Password+"') ACCOUNT LOCK; GRANT ALL PRIVILEGES ON `"+mariaDBLiteralGrant(j.Database.Name)+"`.* TO "+account+";"); e != nil {
			return e
		}
	}
	if e := ensureMariaDBImportGrants(ctx, j.Instance, m); e != nil {
		return e
	}
	// No data replacement is permitted once imported/restored is durable. A
	// death after the first unlock can only retry access, preserving new writes.
	for _, host := range []string{"localhost", "127.0.0.1"} {
		if !j.Locked[host] {
			if _, e := mariaDBSQL(ctx, j.Instance, "ALTER USER '"+j.Database.Username+"'@'"+host+"' ACCOUNT UNLOCK;"); e != nil {
				return e
			}
		}
	}
	return nil
}

func recoverMariaDBOverwriteAt(ctx context.Context, dir *os.File, j *mariaDBOverwriteJournal, m mariaDBDatabaseManifest) error {
	if mariaDBManifestDigest(m) != j.ManifestSHA256 {
		return errors.New("MariaDB 原数据库或凭据已变化，拒绝自动恢复")
	}
	action := mariaDBOverwriteAction(j.Phase)
	if action == "none" {
		return nil
	}
	if action == "invalid" {
		return errors.New("MariaDB 恢复阶段无效")
	}
	if action == "abort" || action == "rollback" {
		if e := lockMariaDBOverwriteAccounts(ctx, *j); e != nil {
			return e
		}
		if e := killMariaDBOverwriteConnections(ctx, *j, 0); e != nil {
			return e
		}
		if e := killRecordedMariaDBRootSession(ctx, *j); e != nil {
			return e
		}
	}
	if action == "rollback" {
		// Verification and consumption share one private descriptor; never use
		// an uploaded file or reopen an archive after DROP.
		file, _, e := openVerifiedMariaDBBackup(ctx, j.Safety)
		if e != nil {
			return e
		}
		defer file.Close()
		next := *j
		rootSession, e := startRecordedMariaDBRootSession(ctx, &next)
		if e != nil {
			return e
		}
		defer rootSession.stop()
		next.Phase, next.UpdatedAt = "rolling_back", core.Now()
		if e = saveMariaDBOverwriteAt(dir, next, j); e != nil {
			return e
		}
		*j = next
		reset, e := resetMariaDBOverwriteSQL(*j)
		if e != nil {
			return e
		}
		if e = rootSession.finish(io.MultiReader(strings.NewReader(reset), file)); e != nil {
			return e
		}

		actual, e := fingerprintMariaDBOverwrite(ctx, *j)
		if e != nil || actual != j.Before {
			return errors.New("MariaDB 操作前数据或对象定义指纹尚未匹配，应用保持维护状态")
		}
	}
	if action == "abort" || action == "rollback" {
		if e := advanceMariaDBOverwrite(dir, j, "restored"); e != nil {
			return e
		}
	}
	if e := restoreMariaDBOverwriteAccess(ctx, *j, m); e != nil {
		return e
	}
	phase := "rolled_back"
	if j.Phase == "imported" {
		phase = "completed"
	}
	return advanceMariaDBOverwrite(dir, j, phase)
}

func replaceMariaDBDurably(ctx context.Context, m mariaDBDatabaseManifest, i core.MariaDBInstance, backupDir *os.File, source *os.File, backup core.MariaDBBackup) (safety core.MariaDBBackup, ret error) {
	if e := requireMariaDBOverwriteClearAt(backupDir, m.Database.ID); e != nil {
		return safety, e
	}
	j, e := inspectMariaDBOverwrite(ctx, m, i, backup)
	if e != nil {
		return safety, e
	}
	if source == nil {
		return safety, errors.New("MariaDB 输入描述符缺失，数据库未改变")
	}
	if _, e = source.Seek(0, io.SeekStart); e != nil {
		return safety, e
	}
	var session *mariaDBOverwriteSession
	if j.Action == "import" {
		client, e := newMariaDBImportClient(i, m)
		if e != nil {
			return safety, e
		}
		defer client.file.Close()
		session, e = client.startOverwriteSession(ctx)
		if e != nil {
			return safety, e
		}
		defer session.stop()
	}
	dir, e := mariaDBOverwriteDirectoryAt(backupDir, true)
	if e != nil {
		return safety, e
	}
	defer dir.Close()
	if e = saveMariaDBOverwriteAt(dir, j, nil); e != nil {
		return safety, e
	}
	defer func() {
		if session != nil {
			session.stop()
		}
		if ret == nil {
			return
		}
		recovery, cancel := context.WithTimeout(context.Background(), 15*time.Minute)
		defer cancel()
		// Re-read the durable decision. In-memory state is not authoritative if
		// a sync reported an error after publication.
		durable, f, e := readMariaDBOverwriteAt(dir, m.Database.ID)
		if f != nil {
			f.Close()
		}
		if e == nil && durable.ID == j.ID {
			e = recoverMariaDBOverwriteAt(recovery, dir, &durable, m)
		}
		if e != nil {
			ret = fmt.Errorf("MariaDB 操作未交付，恢复记录保留，应用需核对维护状态: %w", e)
		} else {
			ret = errors.New("MariaDB 导入或恢复未交付，已保留或恢复操作前数据及原应用密码")
		}
	}()
	if e = lockMariaDBOverwriteAccounts(ctx, j); e != nil {
		return safety, e
	}
	keep := uint64(0)
	if session != nil {
		keep = session.connectionID
	}
	if e = killMariaDBOverwriteConnections(ctx, j, keep); e != nil {
		return safety, e
	}
	// Uploaded SQL must not launch an event that survives its client. Account
	// locking remains effective even if the session changes its own password.
	if session != nil {
		for _, host := range []string{"localhost", "127.0.0.1"} {
			if _, e = mariaDBSQL(ctx, i, "REVOKE EVENT ON `"+mariaDBLiteralGrant(m.Database.Name)+"`.* FROM '"+m.Database.Username+"'@'"+host+"';"); e != nil {
				return safety, e
			}
		}
	}
	if e = advanceMariaDBOverwrite(dir, &j, "secured"); e != nil {
		return safety, e
	}
	readUnlock, e := mariaDBReadLock(ctx, i)
	if e != nil {
		return safety, e
	}
	before, e := fingerprintMariaDBOverwrite(ctx, j)
	if e == nil {
		safety, e = createMariaDBBackupForAt(ctx, m, i, "", backupDir)
	}
	readUnlock()
	if e != nil {
		return safety, errors.New("MariaDB 操作前一致性备份未完成，数据替换尚未开始")
	}
	file, _, e := openVerifiedMariaDBBackup(ctx, safety)
	if file != nil {
		file.Close()
	}
	if e != nil {
		return safety, e
	}
	next := j
	next.Before, next.Safety, next.Phase, next.UpdatedAt = before, safety, "backup_ready", core.Now()
	if e = saveMariaDBOverwriteAt(dir, next, &j); e != nil {
		return safety, e
	}
	j = next
	next = j
	rootSession, e := startRecordedMariaDBRootSession(ctx, &next)
	if e != nil {
		return safety, e
	}
	defer rootSession.stop()
	next.Phase, next.UpdatedAt = "importing", core.Now()
	if e = saveMariaDBOverwriteAt(dir, next, &j); e != nil {
		return safety, e
	}
	j = next
	reset, e := resetMariaDBOverwriteSQL(j)
	if e != nil {
		return safety, e
	}
	if session != nil {
		if e = rootSession.finish(strings.NewReader(reset)); e == nil {
			e = session.finish(source)
		}
	} else {
		e = rootSession.finish(io.MultiReader(strings.NewReader(reset), source))
	}

	if e != nil {
		return safety, e
	}
	if e = advanceMariaDBOverwrite(dir, &j, "imported"); e != nil {
		return safety, e
	}
	if e = recoverMariaDBOverwriteAt(ctx, dir, &j, m); e != nil {
		return safety, e
	}
	return safety, nil
}
