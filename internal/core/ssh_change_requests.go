package core

import (
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"local/panel/internal/sshconfig"
	"reflect"
	"slices"
	"time"
)

// The durable intent contains no password, OTP, login tuple or shell command.
type SSHChangeRequest struct {
	ID             string             `json:"id"`
	Actor          string             `json:"actor"`
	Settings       sshconfig.Settings `json:"settings"`
	SourceRevision string             `json:"source_revision"`
	Firewall       FirewallConfig     `json:"firewall"`
}

type sshChangeIntent struct {
	ID, Actor, Username, SourceRevision string
	Settings                            sshconfig.Settings
}

func validSSHRevision(s string) bool {
	b, err := hex.DecodeString(s)
	return err == nil && len(b) == 32 && hex.EncodeToString(b) == s
}

const sshChangeRequestsDDL = `CREATE TABLE security_ssh_requests(
id TEXT PRIMARY KEY,actor TEXT NOT NULL,username TEXT NOT NULL,source_revision TEXT NOT NULL,
settings_json TEXT NOT NULL,observed_json TEXT NOT NULL DEFAULT '[]',created_at TEXT NOT NULL)`

func MigrateSSHChangeRequests(db *sql.DB, appliedAt string) error {
	if len(appliedAt) > 40 {
		return errors.New("invalid SSH request migration time")
	}
	if _, err := time.Parse(time.RFC3339, appliedAt); err != nil {
		return err
	}
	var applied int
	if err := db.QueryRow(`SELECT count(*) FROM schema_migrations WHERE version=60`).Scan(&applied); err != nil {
		return err
	}
	if applied > 0 {
		return nil
	}
	tx, err := db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err = tx.Exec(sshChangeRequestsDDL); err != nil {
		return err
	}
	if _, err = tx.Exec(`INSERT INTO schema_migrations VALUES(60,?)`, appliedAt); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) migrateSSHChanges() error { return MigrateSSHChangeRequests(s.DB, Now()) }

func scanSSHIntent(row interface{ Scan(...any) error }) (sshChangeIntent, error) {
	var out sshChangeIntent
	var raw string
	err := row.Scan(&out.ID, &out.Actor, &out.Username, &out.SourceRevision, &raw)
	if err == nil {
		err = json.Unmarshal([]byte(raw), &out.Settings)
	}
	return out, err
}

func (s *Store) sshChangeIntent(id, actor string) (sshChangeIntent, error) {
	if !ValidID(id) || !ValidID(actor) {
		return sshChangeIntent{}, errors.New("SSH 请求标识无效")
	}
	out, err := scanSSHIntent(s.DB.QueryRow(`SELECT id,actor,username,source_revision,settings_json FROM security_ssh_requests WHERE id=? AND actor=?`, id, actor))
	if err != nil {
		return out, errors.New("SSH 请求不存在或不属于当前操作者")
	}
	return out, nil
}

func (s *Store) reserveSSHChange(id, actor, username, revision string, settings sshconfig.Settings) (sshChangeIntent, error) {
	settings, err := sshconfig.Normalize(settings)
	if err != nil || !ValidID(id) || !ValidID(actor) || !validSSHRevision(revision) {
		return sshChangeIntent{}, errors.New("SSH 请求、配置版本或操作者无效")
	}
	tx, err := s.DB.Begin()
	if err != nil {
		return sshChangeIntent{}, err
	}
	defer tx.Rollback()
	out, err := scanSSHIntent(tx.QueryRow(`SELECT id,actor,username,source_revision,settings_json FROM security_ssh_requests WHERE id=?`, id))
	if err == nil {
		if out.Actor != actor || out.SourceRevision != revision || !reflect.DeepEqual(out.Settings, settings) {
			return out, errors.New("同一 SSH 请求不可改绑操作者、配置版本或设置")
		}
		return out, tx.Commit()
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return out, err
	}
	var count int
	if err := tx.QueryRow(`SELECT count(*) FROM security_ssh_requests`).Scan(&count); err != nil || count >= 1000 {
		return out, errors.New("SSH 请求历史无法核对或已达上限，请先归档")
	}
	raw, _ := json.Marshal(settings)
	if _, err := tx.Exec(`INSERT INTO security_ssh_requests(id,actor,username,source_revision,settings_json,created_at) VALUES(?,?,?,?,?,?)`, id, actor, username, revision, string(raw), Now()); err != nil {
		return out, err
	}
	if _, err := tx.Exec(`INSERT INTO audit_logs(actor,action,target,result,created_at) VALUES(?,'ssh.change.request',?,'reserved',?)`, username, id, Now()); err != nil {
		return out, err
	}
	out = sshChangeIntent{id, actor, username, revision, settings}
	return out, tx.Commit()
}

func checkedSSHStatus(in sshChangeIntent, out SSHChangeStatus) error {
	settings, err := sshconfig.Normalize(in.Settings)
	if err != nil || out.ID != in.ID || out.Owner != in.Actor || out.SourceRevision != in.SourceRevision || out.Settings == nil || !reflect.DeepEqual(*out.Settings, settings) {
		return errors.New("SSH 回执与原请求不一致，未宣称应用成功")
	}
	if out.Deadline <= 0 || !slices.Contains([]string{"prepared", "applying", "pending_login", "committing", "committed", "rolling_back", "rolled_back", "needs_attention"}, out.Phase) || out.Pending != (out.Phase != "committed" && out.Phase != "rolled_back") || out.Phase == "committed" && !out.ProofReady {
		return errors.New("SSH 回执阶段或新连接证明不符")
	}
	return nil
}

func (s *Store) observeSSHChange(in sshChangeIntent, out SSHChangeStatus) error {
	if err := checkedSSHStatus(in, out); err != nil {
		return err
	}
	return s.noteSSHChange(in, out.Phase)
}

func (s *Store) sshChangeWasObserved(in sshChangeIntent) (bool, error) {
	var raw string
	if err := s.DB.QueryRow(`SELECT observed_json FROM security_ssh_requests WHERE id=? AND actor=?`, in.ID, in.Actor).Scan(&raw); err != nil {
		return false, err
	}
	var phases []string
	if err := json.Unmarshal([]byte(raw), &phases); err != nil {
		return false, err
	}
	for _, phase := range phases {
		if slices.Contains([]string{"prepared", "applying", "pending_login", "committing", "committed", "rolling_back", "rolled_back", "needs_attention"}, phase) {
			return true, nil
		}
	}
	return false, nil
}

func (s *Store) noteSSHChange(in sshChangeIntent, phase string) error {
	tx, err := s.DB.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var raw string
	if err := tx.QueryRow(`SELECT observed_json FROM security_ssh_requests WHERE id=? AND actor=?`, in.ID, in.Actor).Scan(&raw); err != nil {
		return err
	}
	var observed []string
	if err := json.Unmarshal([]byte(raw), &observed); err != nil {
		return err
	}
	if slices.Contains(observed, phase) {
		return tx.Commit()
	}
	observed = append(observed, phase)
	encoded, _ := json.Marshal(observed)
	if _, err := tx.Exec(`UPDATE security_ssh_requests SET observed_json=? WHERE id=?`, string(encoded), in.ID); err != nil {
		return err
	}
	if _, err := tx.Exec(`INSERT INTO audit_logs(actor,action,target,result,created_at) VALUES(?,'ssh.change.observe',?,?,?)`, in.Username, in.ID, phase, Now()); err != nil {
		return err
	}
	return tx.Commit()
}
