package core

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"regexp"
	"time"
)

type kevItem struct {
	ID      string `json:"cveID"`
	Vendor  string `json:"vendorProject"`
	Product string `json:"product"`
	Added   string `json:"dateAdded"`
	Action  string `json:"requiredAction"`
}
type kevCatalog struct {
	Version  string    `json:"catalogVersion"`
	Released time.Time `json:"dateReleased"`
	Count    int       `json:"count"`
	Items    []kevItem `json:"vulnerabilities"`
}

var kevID = regexp.MustCompile("^CVE-[0-9]{4}-[0-9]{4,10}$")
var kevVersion = regexp.MustCompile("^[0-9.]{6,32}$")
var kevInvalid = errors.New("CISA 目录格式或时间无效")

func parseKEV(raw []byte, now time.Time) (kevCatalog, error) {
	var c kevCatalog
	if json.Unmarshal(raw, &c) != nil || !kevVersion.MatchString(c.Version) || c.Released.IsZero() || c.Released.After(now.Add(5*time.Minute)) || c.Count < 1 || c.Count > 50000 || len(c.Items) != c.Count {
		return kevCatalog{}, kevInvalid
	}
	seen := map[string]bool{}
	for _, v := range c.Items {
		if seen[v.ID] || !kevID.MatchString(v.ID) || v.Product == "" || len(v.Product) > 512 || v.Vendor == "" || len(v.Vendor) > 512 || len(v.Action) > 4096 {
			return kevCatalog{}, kevInvalid
		}
		if _, e := time.Parse("2006-01-02", v.Added); e != nil {
			return kevCatalog{}, kevInvalid
		}
		seen[v.ID] = true
	}
	return c, nil
}
func (s *Store) updateKEV(ctx context.Context, actor string) error {
	client := http.Client{Timeout: 18 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	req, e := http.NewRequestWithContext(ctx, "GET", "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json", nil)
	if e != nil {
		return kevInvalid
	}
	r, e := client.Do(req)
	if e != nil {
		return errors.New("CISA 目录连接失败")
	}
	defer r.Body.Close()
	if r.StatusCode != 200 {
		return errors.New("CISA 目录暂不可用")
	}
	raw, e := io.ReadAll(io.LimitReader(r.Body, (16<<20)+1))
	if e != nil || len(raw) > 16<<20 {
		return kevInvalid
	}
	c, e := parseKEV(raw, time.Now())
	if e != nil {
		return e
	}
	return s.storeKEV(actor, c)
}
func (s *Store) storeKEV(actor string, c kevCatalog) error {
	raw, e := json.Marshal(c)
	if e != nil {
		return kevInvalid
	}
	tx, e := s.DB.Begin()
	if e != nil {
		return errors.New("情报库忙")
	}
	defer tx.Rollback()
	access, e := readUserAccess(tx, actor)
	if e != nil || !fullAdministrator(access) {
		return errors.New("管理员权限已变化")
	}
	res, e := tx.Exec(`INSERT INTO ids_kev(id,released,checked,data) VALUES(1,?,?,?) ON CONFLICT(id) DO UPDATE SET released=excluded.released,checked=excluded.checked,data=excluded.data WHERE excluded.released>ids_kev.released OR (excluded.released=ids_kev.released AND excluded.data=ids_kev.data)`, c.Released.UnixMilli(), time.Now().Unix(), raw)
	if e != nil {
		return errors.New("情报库写入失败")
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return errors.New("目录时间回退或同版内容冲突")
	}
	if _, e = tx.Exec("INSERT INTO audit_logs(actor,action,target,result,created_at) VALUES(?,?,?,?,?)", actor, "network.ids.kev.refresh", c.Version, "succeeded", Now()); e != nil || tx.Commit() != nil {
		return errors.New("情报更新未确认，请刷新")
	}
	return nil
}
func (s *Store) kevMatches(rows []idsRuleSummary) map[string]any {
	var raw []byte
	var checked int64
	if s.DB.QueryRow("SELECT checked,data FROM ids_kev WHERE id=1").Scan(&checked, &raw) != nil {
		return nil
	}
	c, e := parseKEV(raw, time.Now())
	if e != nil {
		return nil
	}
	refs := map[string]bool{}
	for _, row := range rows {
		for _, id := range row.References {
			refs[id] = true
		}
	}
	matches := map[string]kevItem{}
	for _, item := range c.Items {
		if refs[item.ID] {
			matches[item.ID] = item
		}
	}
	return map[string]any{"version": c.Version, "checked": checked, "count": c.Count, "matches": matches, "released": c.Released, "stale": time.Now().Unix()-checked > 86400}
}
