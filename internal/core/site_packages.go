package core

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"unicode"
	"unicode/utf8"
)

type sitePackage struct {
	ID      string            `json:"id"`
	Name    string            `json:"name"`
	Limits  SiteTrafficLimits `json:"limits"`
	Disk    uint64            `json:"disk_mib"`
	Updated string            `json:"updated"`
}
type sitePackages struct {
	Revision int64         `json:"revision"`
	Rows     []sitePackage `json:"rows"`
}
type packageChange struct {
	Action   string      `json:"action"`
	Revision int64       `json:"revision"`
	Package  sitePackage `json:"package"`
}

func (s *Store) sitePackages() (sitePackages, error) {
	var raw string
	var v sitePackages
	if err := s.DB.QueryRow("SELECT revision,entries FROM site_packages WHERE id=1").Scan(&v.Revision, &raw); err != nil || json.Unmarshal([]byte(raw), &v.Rows) != nil || v.Rows == nil || len(v.Rows) > 64 {
		return sitePackages{}, errors.New("资源包读取失败")
	}
	return v, nil
}

func (s *Store) changePackage(actor string, in packageChange) (sitePackages, error) {
	v, err := s.sitePackages()
	if err != nil {
		return v, err
	}
	stale := errors.New("资源包已变化，请刷新后重试")
	if v.Revision != in.Revision {
		return v, stale
	}
	p := in.Package
	p.Name = strings.TrimSpace(p.Name)
	idx := -1
	for i, row := range v.Rows {
		if row.ID == p.ID {
			idx = i
		} else if in.Action != "delete" && strings.EqualFold(row.Name, p.Name) {
			return v, errors.New("资源包名称已存在")
		}
	}
	switch in.Action {
	case "add", "edit":
		if p.Name == "" || p.Name == "标准" || p.Name == "轻量" || p.Name == "高并发" || utf8.RuneCountInString(p.Name) > 32 || strings.IndexFunc(p.Name, func(r rune) bool { return !unicode.IsPrint(r) }) >= 0 {
			return v, errors.New("请填写 1 至 32 个字符的自定义名称")
		}
		if !p.Limits.Enabled || p.Disk > 104857600 {
			return v, errors.New("请核对流量控制和磁盘容量")
		}
		if err = ValidateSiteControls(SiteSettings{TrafficLimits: &p.Limits}); err != nil {
			return v, err
		}
		if in.Action == "add" {
			if p.ID != "" || len(v.Rows) >= 64 {
				return v, errors.New("无法新增，最多 64 个资源包")
			}
			idx = len(v.Rows)
			p.ID = ID()
			v.Rows = append(v.Rows, sitePackage{})
		} else if idx < 0 {
			return v, stale
		}
		p.Updated = Now()
		v.Rows[idx] = p
	case "delete":
		if idx < 0 {
			return v, stale
		}
		v.Rows = append(v.Rows[:idx], v.Rows[idx+1:]...)
	default:
		return v, errors.New("资源包操作无效")
	}
	data, err := json.Marshal(v.Rows)
	if err != nil {
		return v, err
	}
	tx, err := s.DB.Begin()
	if err != nil {
		return v, errors.New("资源包暂不可写")
	}
	defer tx.Rollback()
	access, err := readUserAccess(tx, actor)
	if err != nil || !fullAdministrator(access) || len(access.SiteIDs) != 0 {
		return v, errors.New("需要完整管理员权限")
	}
	res, err := tx.Exec("UPDATE site_packages SET entries=?,revision=revision+1 WHERE id=1 AND revision=?", string(data), v.Revision)
	if err != nil {
		return v, errors.New("资源包保存失败")
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return v, stale
	}
	if _, err = tx.Exec("INSERT INTO audit_logs(actor,action,target,result,created_at) VALUES(?,?,?,?,?)", actor, "site.package."+in.Action, p.ID, "succeeded", Now()); err != nil {
		return v, errors.New("审计写入失败")
	}
	if tx.Commit() != nil {
		return v, errors.New("结果未确认，请刷新列表")
	}
	v.Revision++
	return v, nil
}

func (a *Server) sitePackageHandler(w http.ResponseWriter, r *http.Request, u identity) {
	access, err := a.Store.UserAccess(u.ID)
	if err != nil || !fullAdministrator(access) || len(access.SiteIDs) != 0 {
		fail(w, 403, "需要完整管理员权限")
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	if r.Method == "GET" {
		v, err := a.Store.sitePackages()
		if err != nil {
			fail(w, 503, err.Error())
			return
		}
		send(w, 200, v)
		return
	}
	var in packageChange
	if !decode(w, r, &in) {
		return
	}
	v, err := a.Store.changePackage(u.ID, in)
	if err != nil {
		fail(w, 409, err.Error())
		return
	}
	send(w, 200, v)
}
