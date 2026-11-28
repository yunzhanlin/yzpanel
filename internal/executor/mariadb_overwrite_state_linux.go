//go:build linux

package executor

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"regexp"
	"slices"
	"strings"

	"golang.org/x/sys/unix"
	"local/panel/internal/core"
)

// One current decision per database, under the permanent instance operation
// lock. Terminal decisions can be replaced only by a fresh random operation.
// Credentials stay in their existing private manifest, identified by a digest.
type mariaDBOverwriteJournal struct {
	ID             string                      `json:"id"`
	Instance       core.MariaDBInstance        `json:"instance"`
	Database       core.MariaDBDatabase        `json:"database"`
	ManifestSHA256 string                      `json:"manifest_sha256"`
	Action         string                      `json:"action"`
	Phase          string                      `json:"phase"`
	Charset        string                      `json:"charset"`
	Collation      string                      `json:"collation"`
	Locked         map[string]bool             `json:"locked"`
	Safety         core.MariaDBBackup          `json:"safety"`
	Source         core.MariaDBBackup          `json:"source"`
	Before         mariaDBOverwriteFingerprint `json:"before"`
	UpdatedAt      string                      `json:"updated_at"`
	RootConnection uint64                      `json:"root_connection,omitempty"`
	ServerProcess  string                      `json:"server_process,omitempty"`
}

type mariaDBOverwriteFingerprint struct {
	Data         mysqlFingerprint `json:"data"`
	SchemaSHA256 string           `json:"schema_sha256"`
}

var mariaDBServerProcessPattern = regexp.MustCompile(`^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}:[1-9][0-9]{0,9}:[1-9][0-9]{0,19}$`)

func mariaDBManifestDigest(m mariaDBDatabaseManifest) string {
	raw, _ := json.Marshal(m)
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

func mariaDBOverwriteAction(phase string) string {
	switch phase {
	case "prepared", "secured", "backup_ready":
		return "abort"
	case "importing", "rolling_back":
		return "rollback"
	case "imported", "restored":
		return "access"
	case "completed", "rolled_back":
		return "none"
	}
	return "invalid"
}

func validMariaDBOverwrite(j mariaDBOverwriteJournal) bool {
	if j.Database.RecoveryState != "" || j.Database.RecoveryOperationID != "" {
		return false
	}
	if (j.RootConnection == 0) != (j.ServerProcess == "") || j.RootConnection != 0 && !mariaDBServerProcessPattern.MatchString(j.ServerProcess) {
		return false
	}
	if slices.Contains([]string{"importing", "rolling_back", "imported", "completed"}, j.Phase) && j.RootConnection == 0 {
		return false
	}
	if !core.ValidID(j.ID) || core.ValidateMariaDBInstance(j.Instance) != nil || core.ValidateMariaDBDatabase(j.Database) != nil || j.Database.InstanceID != j.Instance.ID || j.Database.Username != "mdb_"+j.Database.ID[:20] || !validMariaDBDigest(j.ManifestSHA256) || (j.Action != "import" && j.Action != "restore") || mariaDBOverwriteAction(j.Phase) == "invalid" || !mysqlSchemaOption.MatchString(j.Charset) || !mysqlSchemaOption.MatchString(j.Collation) || len(j.Locked) != 2 || j.UpdatedAt == "" {
		return false
	}
	for _, host := range []string{"localhost", "127.0.0.1"} {
		if _, ok := j.Locked[host]; !ok {
			return false
		}
	}
	validBackup := func(b core.MariaDBBackup) bool {
		return validMariaDBBackup(b) && b.Bytes > 0 && validMariaDBDigest(b.SHA256) && b.DatabaseID == j.Database.ID && b.InstanceID == j.Instance.ID && b.DatabaseName == j.Database.Name && b.Version == strings.TrimPrefix(j.Instance.ReleaseID, "mariadb-")
	}
	if j.Action == "restore" && !validBackup(j.Source) || j.Action == "import" && j.Source != (core.MariaDBBackup{}) {
		return false
	}
	if j.Safety.ID != "" && (!validBackup(j.Safety) || !validMariaDBDigest(j.Before.SchemaSHA256) || !validMariaDBDigest(j.Before.Data.Sum) || j.Before.Data.Rows < 0) {
		return false
	}
	if slices.Contains([]string{"backup_ready", "importing", "imported", "completed", "rolling_back"}, j.Phase) && j.Safety.ID == "" {
		return false
	}
	return true
}

func validMariaDBDigest(value string) bool {
	return len(value) == 64 && core.ValidID(value[:32]) && core.ValidID(value[32:])
}

func mariaDBOverwriteDirectoryAt(backupDir *os.File, create bool) (*os.File, error) {
	if create {
		if e := unix.Mkdirat(int(backupDir.Fd()), "overwrites", 0700); e != nil && !errors.Is(e, unix.EEXIST) {
			return nil, e
		}
		if e := backupDir.Sync(); e != nil {
			return nil, e
		}
	}
	return openMariaDBCredentialChild(backupDir, "overwrites", true)
}

func readMariaDBOverwriteAt(dir *os.File, databaseID string) (mariaDBOverwriteJournal, *os.File, error) {
	var j mariaDBOverwriteJournal
	if !core.ValidID(databaseID) {
		return j, nil, errors.New("MariaDB 恢复数据库标识无效")
	}
	f, e := openPrivateBackupFile(dir, databaseID+".json")
	if e != nil {
		return j, nil, e
	}
	ok := false
	defer func() {
		if !ok {
			f.Close()
		}
	}()
	raw, e := io.ReadAll(io.LimitReader(f, 65537))
	if e != nil || len(raw) > 65536 {
		return j, nil, errors.New("MariaDB 恢复记录超限或不可读")
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if e = dec.Decode(&j); e != nil {
		return j, nil, errors.New("MariaDB 恢复记录格式无效")
	}
	var extra any
	if dec.Decode(&extra) != io.EOF || !validMariaDBOverwrite(j) || j.Database.ID != databaseID {
		return j, nil, errors.New("MariaDB 恢复记录归属或阶段无效")
	}
	ok = true
	return j, f, nil
}

// Caller owns the instance lock. Check the held old inode immediately before
// replacement; publish exclusively, sync the content and then the directory.
func saveMariaDBOverwriteAt(dir *os.File, j mariaDBOverwriteJournal, previous *mariaDBOverwriteJournal) error {
	if !validMariaDBOverwrite(j) {
		return errors.New("不能保存无效 MariaDB 恢复记录")
	}
	name := j.Database.ID + ".json"
	old, oldFile, e := readMariaDBOverwriteAt(dir, j.Database.ID)
	if oldFile != nil {
		defer oldFile.Close()
	}
	if previous == nil {
		if e == nil && (mariaDBOverwriteAction(old.Phase) != "none" || old.ID == j.ID) {
			return errors.New("MariaDB 已有未完成恢复或重复操作标识")
		}
		if e != nil && !errors.Is(e, os.ErrNotExist) {
			return e
		}
		if j.Phase != "prepared" {
			return errors.New("MariaDB 新恢复记录必须从准备阶段开始")
		}
	} else {
		if e != nil {
			return e
		}
		if old.Safety.ID != "" && (old.Safety != j.Safety || old.Before != j.Before) {
			return errors.New("MariaDB 操作前副本或指纹已改变")
		}
		want, _ := json.Marshal(previous)
		actual, _ := json.Marshal(old)
		if !bytes.Equal(want, actual) || !sameMariaDBOverwriteIdentity(old, j) || !mariaDBOverwriteTransition(old.Phase, j.Phase) {
			return errors.New("MariaDB 恢复记录身份或阶段已改变")
		}
	}
	raw, e := json.Marshal(j)
	if e != nil || len(raw) > 65536 {
		return errors.New("MariaDB 恢复记录超限")
	}
	part := ".journal-" + core.ID() + ".part"
	f, e := newMariaDBBackupFileAt(dir, part)
	if e != nil {
		return e
	}
	defer f.Close()
	defer func() { _ = removeOwnMariaDBBackupFileAt(dir, part, f) }()
	if _, e = f.Write(raw); e == nil {
		e = f.Sync()
	}
	if e != nil {
		return e
	}
	if e = sameBackupMemberAt(dir, part, f); e != nil {
		return e
	}
	if oldFile == nil {
		e = unix.Renameat2(int(dir.Fd()), part, int(dir.Fd()), name, unix.RENAME_NOREPLACE)
	} else {
		if e = sameBackupMemberAt(dir, name, oldFile); e != nil {
			return e
		}
		e = unix.Renameat(int(dir.Fd()), part, int(dir.Fd()), name)
	}
	if e != nil {
		return e
	}
	return dir.Sync()
}

func sameMariaDBOverwriteIdentity(a, b mariaDBOverwriteJournal) bool {
	a.RootConnection, b.RootConnection = 0, 0
	a.ServerProcess, b.ServerProcess = "", ""
	a.Phase, b.Phase = "", ""
	a.Safety, b.Safety = core.MariaDBBackup{}, core.MariaDBBackup{}
	a.Before, b.Before = mariaDBOverwriteFingerprint{}, mariaDBOverwriteFingerprint{}
	a.UpdatedAt, b.UpdatedAt = "", ""
	x, _ := json.Marshal(a)
	y, _ := json.Marshal(b)
	return bytes.Equal(x, y)
}

func mariaDBOverwriteTransition(from, to string) bool {
	next := map[string][]string{
		"prepared": {"secured", "restored"}, "secured": {"backup_ready", "restored"}, "backup_ready": {"importing", "restored"},
		"importing": {"imported", "rolling_back"}, "rolling_back": {"rolling_back", "restored"}, "imported": {"completed"}, "restored": {"rolled_back"},
	}
	return slices.Contains(next[from], to)
}

func advanceMariaDBOverwrite(dir *os.File, j *mariaDBOverwriteJournal, phase string) error {
	next := *j
	next.Phase, next.UpdatedAt = phase, core.Now()
	if e := saveMariaDBOverwriteAt(dir, next, j); e != nil {
		return e
	}
	*j = next
	return nil
}

func requireMariaDBOverwriteClearAt(backupDir *os.File, databaseID string) error {
	dir, e := mariaDBOverwriteDirectoryAt(backupDir, false)
	if errors.Is(e, os.ErrNotExist) {
		return nil
	}
	if e != nil {
		return e
	}
	defer dir.Close()
	j, f, e := readMariaDBOverwriteAt(dir, databaseID)
	if f != nil {
		f.Close()
	}
	if errors.Is(e, os.ErrNotExist) {
		return nil
	}
	if e != nil {
		return e
	}
	if mariaDBOverwriteAction(j.Phase) != "none" {
		return errors.New("MariaDB 原覆盖操作尚待恢复，拒绝备份、删除或重置密码；请核对数据库恢复服务")
	}
	return nil
}

func requireMariaDBOverwriteNameClearAt(backupDir *os.File, name string) error {
	dir, e := mariaDBOverwriteDirectoryAt(backupDir, false)
	if errors.Is(e, os.ErrNotExist) {
		return nil
	}
	if e != nil {
		return e
	}
	defer dir.Close()
	entries, e := dir.ReadDir(-1)
	if e != nil {
		return e
	}
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), ".journal-") && strings.HasSuffix(entry.Name(), ".part") {
			continue
		}
		id := strings.TrimSuffix(entry.Name(), ".json")
		if !strings.HasSuffix(entry.Name(), ".json") || !core.ValidID(id) {
			return errors.New("MariaDB 恢复目录存在未知记录，拒绝复用库名")
		}
		j, f, e := readMariaDBOverwriteAt(dir, id)
		if f != nil {
			f.Close()
		}
		if e != nil {
			return e
		}
		if j.Database.Name == name && mariaDBOverwriteAction(j.Phase) != "none" {
			return errors.New("MariaDB 同名数据库的原覆盖操作尚待恢复，不能新建或复用库名")
		}
	}
	return nil
}
