package core

// This entry is called only after the Linux command has verified root and
// dropped to the database owner. It is never registered as an HTTP handler.
import (
	"errors"
	"golang.org/x/crypto/bcrypt"
	"regexp"
	"time"
)

type ToolboxRequest struct {
	Username string `json:"username"`
	Value    string `json:"value"`
}

func (s *Store) LocalToolbox(action string, in ToolboxRequest) (map[string]any, error) {
	if action == "info" {
		rows, err := s.DB.Query(`SELECT u.username FROM users u LEFT JOIN app_user_roles r ON r.user_id=u.id WHERE COALESCE(r.role,'admin')='admin' ORDER BY u.username`)
		if err != nil {
			return nil, err
		}
		defer rows.Close()
		names := []string{}
		for rows.Next() {
			var name string
			if err = rows.Scan(&name); err != nil {
				return nil, err
			}
			names = append(names, name)
		}
		if err = rows.Err(); err != nil {
			return nil, err
		}
		rows.Close()
		access, err := s.PanelAccess()
		if err != nil {
			return nil, err
		}
		busy, err := s.panelUpdateBlocked()
		return map[string]any{"usernames": names, "access": access, "busy_reason": busy}, err
	}
	if action != "password" && action != "username" && action != "disable-totp" && action != "session" && action != "revoke-session" {
		return nil, errors.New("未知本机维护操作")
	}
	tx, err := s.DB.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	if action == "revoke-session" {
		if !regexp.MustCompile(`^[a-f0-9]{64}$`).MatchString(in.Value) {
			return nil, errors.New("维护会话无效")
		}
		_, err = tx.Exec(`DELETE FROM sessions WHERE token_hash=?`, Hash(in.Value))
		if err != nil {
			return nil, err
		}
		return map[string]any{"ok": true}, tx.Commit()
	}
	a, err := accountByName(tx, in.Username)
	if err != nil {
		return nil, errors.New("指定管理员不存在")
	}
	access, err := readUserAccess(tx, a.ID)
	if err != nil || access.Role != "admin" {
		return nil, errors.New("本机工具箱仅管理面板管理员")
	}
	result := map[string]any{"ok": true}
	switch action {
	case "password":
		if len(in.Value) < 12 || len(in.Value) > 72 {
			return nil, errors.New("新密码需为 12–72 字节")
		}
		hash, e := bcrypt.GenerateFromPassword([]byte(in.Value), 12)
		if e != nil {
			return nil, e
		}
		_, err = tx.Exec(`UPDATE users SET password_hash=? WHERE id=?`, hash, a.ID)
	case "username":
		if !regexp.MustCompile(`^[a-zA-Z][a-zA-Z0-9_-]{2,31}$`).MatchString(in.Value) {
			return nil, errors.New("用户名需为 3–32 位字母、数字、下划线或短横线，以字母开头")
		}
		_, err = tx.Exec(`UPDATE users SET username=? WHERE id=?`, in.Value, a.ID)
	case "disable-totp":
		_, err = tx.Exec(`DELETE FROM account_security WHERE user_id=?`, a.ID)
		if err == nil {
			_, err = tx.Exec(`DELETE FROM account_recovery WHERE user_id=?`, a.ID)
		}
	case "session":
		if !fullAdministrator(access) {
			return nil, errors.New("请选择具备完整菜单权限的管理员")
		}
		token, csrf := Token(), Token()
		now := time.Now()
		_, err = tx.Exec(`INSERT INTO sessions(token_hash,user_id,csrf,expires_at,last_activity_at) VALUES(?,?,?,?,?)`, Hash(token), a.ID, csrf, now.Add(90*time.Second).Unix(), now.Unix())
		result = map[string]any{"token": token, "csrf": csrf, "expires_in": 90}
	}
	if err != nil {
		return nil, err
	}
	if action != "session" {
		if _, err = tx.Exec(`DELETE FROM sessions WHERE user_id=?`, a.ID); err != nil {
			return nil, err
		}
	}
	if err = accountAudit(tx, "local-root", "toolbox."+action+":"+a.Username, "success"); err != nil {
		return nil, err
	}
	return result, tx.Commit()
}
