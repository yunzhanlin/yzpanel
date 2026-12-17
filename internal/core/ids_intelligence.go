package core

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"net/netip"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"local/panel/internal/appcatalog"
)

type idsIndicator struct {
	ID      string `json:"id"`
	List    string `json:"list"`
	Kind    string `json:"kind"`
	Value   string `json:"value"`
	Note    string `json:"note"`
	Enabled bool   `json:"enabled"`
	Updated string `json:"updated"`
}
type idsIndicators struct {
	Revision int64          `json:"revision"`
	Rows     []idsIndicator `json:"rows"`
}
type idsChange struct {
	Values   []string `json:"values,omitempty"`
	Revision int64    `json:"revision"`
	Action   string   `json:"action"`
	ID       string   `json:"id"`
	List     string   `json:"list"`
	Kind     string   `json:"kind"`
	Value    string   `json:"value"`
	Note     string   `json:"note"`
	Enabled  *bool    `json:"enabled"`
}

func normalizeIndicator(kind, value string) (string, error) {
	value = strings.TrimSpace(value)
	if kind == "ip" {
		ip, e := netip.ParseAddr(value)
		if e == nil && ip.Zone() == "" && !ip.Unmap().IsUnspecified() && !ip.IsMulticast() {
			return ip.Unmap().String(), nil
		}
		return "", errors.New("请填写有效的单个 IPv4 或 IPv6 地址")
	}
	if kind == "domain" {
		v := strings.ToLower(strings.TrimSuffix(value, "."))
		if ValidDomain(v) && strings.IndexFunc(v, func(r rune) bool { return r > 127 }) < 0 && strings.IndexFunc(v, func(r rune) bool { return r >= 'a' && r <= 'z' }) >= 0 {
			return v, nil
		}
	}
	return "", errors.New("请填写完整域名，不含协议、通配符或路径")
}
func (s *Store) indicators() (idsIndicators, error) {
	var set idsIndicators
	var data string
	err := s.DB.QueryRow("SELECT revision,entries FROM ids_indicators WHERE id=1").Scan(&set.Revision, &data)
	if err == nil {
		err = json.Unmarshal([]byte(data), &set.Rows)
	}
	if err != nil || set.Rows == nil || len(set.Rows) > 512 {
		return idsIndicators{}, errors.New("指标列表读取失败")
	}
	return set, nil
}
func (s *Store) changeIndicator(actor string, in idsChange) (idsIndicators, error) {
	set, err := s.indicators()
	if err != nil {
		return set, err
	}
	if set.Revision != in.Revision {
		return set, errors.New("列表已更新，请刷新后重试")
	}
	index := -1
	for i, row := range set.Rows {
		if row.ID == in.ID {
			index = i
			break
		}
	}
	if in.Action != "add" && in.Action != "import" && index < 0 {
		return set, errors.New("记录不存在")
	}
	switch in.Action {
	case "import":
		note := strings.TrimSpace(in.Note)
		if in.List != "intel" || in.ID != "" || len(in.Values) == 0 || len(in.Values) > 100 || note == "" || utf8.RuneCountInString(note) > 120 || strings.IndexFunc(note, unicode.IsControl) >= 0 {
			return set, errors.New("请填写情报来源和 1 至 100 条指标")
		}
		seen := map[string]bool{}
		for _, r := range set.Rows {
			if r.List == "intel" {
				seen[r.Value] = true
			}
		}
		var batch []idsIndicator
		for i, v := range in.Values {
			kind := "ip"
			value, e := normalizeIndicator(kind, v)
			if e != nil {
				kind = "domain"
				value, e = normalizeIndicator(kind, v)
			}
			if e != nil {
				return set, errors.New("第 " + strconv.Itoa(i+1) + " 条指标无效，未导入")
			}
			if seen[value] {
				continue
			}
			seen[value] = true
			batch = append(batch, idsIndicator{ID(), "intel", kind, value, note, true, Now()})
		}
		if len(batch) == 0 {
			return set, errors.New("指标均已存在")
		}
		if len(batch)+len(set.Rows) > 512 {
			return set, errors.New("合计最多 512 个指标，未导入")
		}
		set.Rows = append(set.Rows, batch...)
		in.ID = "intel/" + strconv.Itoa(len(batch))
	case "add", "edit":
		if in.List != "allow" && in.List != "intel" || in.Enabled == nil || in.Action == "add" && in.ID != "" {
			return set, errors.New("请确认名单和启用状态")
		}
		value, err := normalizeIndicator(in.Kind, in.Value)
		if err != nil {
			return set, err
		}
		note := strings.TrimSpace(in.Note)
		if utf8.RuneCountInString(note) > 120 || strings.IndexFunc(note, unicode.IsControl) >= 0 || in.List == "intel" && note == "" {
			return set, errors.New("备注限 120 字，威胁指标须说明依据")
		}
		for i, r := range set.Rows {
			if i != index && r.List == in.List && r.Kind == in.Kind && r.Value == value {
				return set, errors.New("当前列表已有此指标")
			}
		}
		if index < 0 {
			if len(set.Rows) >= 512 {
				return set, errors.New("合计最多 512 个指标")
			}
			in.ID = ID()
			index = len(set.Rows)
			set.Rows = append(set.Rows, idsIndicator{})
		} else if set.Rows[index].List != in.List {
			return set, errors.New("不能直接切换名单")
		}
		set.Rows[index] = idsIndicator{in.ID, in.List, in.Kind, value, note, *in.Enabled, Now()}
	case "toggle":
		if in.Enabled == nil || *in.Enabled == set.Rows[index].Enabled {
			return set, errors.New("启用状态未变化")
		}
		set.Rows[index].Enabled = *in.Enabled
		set.Rows[index].Updated = Now()
	case "delete":
		set.Rows = append(set.Rows[:index], set.Rows[index+1:]...)
	default:
		return set, errors.New("操作无效")
	}
	data, err := json.Marshal(set.Rows)
	if err != nil {
		return set, err
	}
	tx, err := s.DB.Begin()
	if err != nil {
		return set, err
	}
	defer tx.Rollback()
	access, err := readUserAccess(tx, actor)
	if err != nil || !fullAdministrator(access) {
		return set, errors.New("管理员授权已变化")
	}
	res, err := tx.Exec("UPDATE ids_indicators SET entries=?,revision=revision+1 WHERE id=1 AND revision=?", string(data), in.Revision)
	if err != nil {
		return set, errors.New("无法写入指标")
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return set, errors.New("列表已更新，请刷新后重试")
	}
	if _, err = tx.Exec("INSERT INTO audit_logs(actor,action,target,result,created_at) VALUES(?,?,?,?,?)", actor, "network.ids.indicator."+in.Action, in.ID, "succeeded", Now()); err != nil {
		return set, errors.New("审计写入失败")
	}
	set.Revision++
	return set, tx.Commit()
}

type idsRuleSummary struct {
	SID        uint32   `json:"sid"`
	Revision   uint32   `json:"revision"`
	Category   string   `json:"category"`
	Title      string   `json:"title"`
	References []string `json:"references"`
}

var idsMsg = regexp.MustCompile(`msg:"([^"]{1,256})"`)
var idsCVE = regexp.MustCompile(`(?i)reference:cve,([0-9]{4}-[0-9]{4,10});`)

func (a *Server) idsRules(ctx context.Context) ([]idsRuleSummary, uint64, error) {
	var raw []byte
	var sequence uint64
	err := a.Store.DB.QueryRow("SELECT sequence,payload FROM ids_rule_schedule WHERE id=1 AND length(payload)<=?", appcatalog.MaxRuleFeedEnvelopeBytes).Scan(&sequence, &raw)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, 0, errors.New("尚未缓存签名规则，请在规则数据页开启自动下载")
	}
	if err != nil || a.AppCatalog == nil {
		return nil, 0, errors.New("无法读取规则缓存")
	}
	env, err := appcatalog.DecodeRuleFeedEnvelope(raw)
	var app appcatalog.Manifest
	var catalog appcatalog.RuleDataCatalog
	if err != nil || json.Unmarshal(env.AppManifest, &app) != nil || json.Unmarshal(env.DataCatalog, &catalog) != nil || catalog.Sequence != sequence {
		return nil, 0, errors.New("签名缓存格式异常")
	}
	_, bundle, err := a.AppCatalog.VerifyRuleFeedEnvelopeAt(ctx, env, app.Version, Hash(string(env.AppManifest)), time.Now())
	if err != nil {
		return nil, 0, errors.New("缓存签名无效或已过期")
	}
	rows := make([]idsRuleSummary, 0, len(bundle.Rules))
	for _, r := range bundle.Rules {
		item := idsRuleSummary{SID: r.SID, Revision: r.Revision, Category: r.Category}
		if m := idsMsg.FindStringSubmatch(r.Text); len(m) > 1 {
			item.Title = m[1]
		}
		for _, v := range idsCVE.FindAllStringSubmatch(r.Text, 8) {
			item.References = append(item.References, "CVE-"+v[1])
		}
		rows = append(rows, item)
	}
	return rows, sequence, nil
}
func (a *Server) idsIntelligenceRoutes(m *http.ServeMux) {
	const base = "/api/software/network-threat-detection/intelligence"
	admin := func(w http.ResponseWriter, r *http.Request, u identity) bool {
		access, err := a.Store.UserAccess(u.ID)
		if err != nil || !fullAdministrator(access) {
			fail(w, 403, "仅完整管理员可管理威胁指标")
			return false
		}
		if !a.idsInstalled(r.Context()) {
			fail(w, 409, "未确认网络威胁检测安装状态")
			return false
		}
		return true
	}
	m.HandleFunc("POST "+base+"/lookup", a.authorize(func(w http.ResponseWriter, r *http.Request, u identity) {
		if !admin(w, r, u) {
			return
		}
		var in struct {
			Value string `json:"value"`
		}
		if !decode(w, r, &in) {
			return
		}
		value, err := normalizeIndicator("ip", in.Value)
		kind := "ip"
		if err != nil {
			kind = "domain"
			value, err = normalizeIndicator(kind, in.Value)
			if err != nil {
				fail(w, 400, "请填写单个 IP 或完整域名")
				return
			}
		}
		set, err := a.Store.indicators()
		if err != nil {
			fail(w, 503, err.Error())
			return
		}
		rows := []idsIndicator{}
		for _, row := range set.Rows {
			if row.Kind == kind && row.Value == value {
				rows = append(rows, row)
			}
		}
		w.Header().Set("Cache-Control", "no-store")
		send(w, 200, map[string]any{"value": value, "rows": rows, "revision": set.Revision})
	}))
	m.HandleFunc("GET "+base+"/interfaces", a.authorize(func(w http.ResponseWriter, r *http.Request, u identity) {
		if !admin(w, r, u) {
			return
		}
		v, err := a.Store.idsTraffic(time.Now().Unix())
		if err != nil {
			fail(w, 503, "网卡采样读取失败")
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		send(w, 200, v)
	}))
	m.HandleFunc("GET "+base, a.authorize(func(w http.ResponseWriter, r *http.Request, u identity) {
		if !admin(w, r, u) {
			return
		}
		set, err := a.Store.indicators()
		if err != nil {
			fail(w, 503, err.Error())
			return
		}
		send(w, 200, set)
	}))
	m.HandleFunc("POST "+base, a.authorize(func(w http.ResponseWriter, r *http.Request, u identity) {
		if !admin(w, r, u) {
			return
		}
		var in idsChange
		if !decode(w, r, &in) {
			return
		}
		set, err := a.Store.changeIndicator(u.ID, in)
		if err != nil {
			fail(w, 409, err.Error())
			return
		}
		send(w, 200, set)
	}))
	m.HandleFunc("POST "+base+"/kev", a.authorize(func(w http.ResponseWriter, r *http.Request, u identity) {
		if !admin(w, r, u) {
			return
		}
		var in struct {
			Confirm string `json:"confirm"`
		}
		if !decode(w, r, &in) {
			return
		}
		if in.Confirm != "CISA KEV" {
			fail(w, 400, "请确认目录来源")
			return
		}
		if e := a.Store.updateKEV(r.Context(), u.ID); e != nil {
			fail(w, 409, e.Error())
			return
		}
		send(w, 200, map[string]bool{"updated": true})
	}))
	m.HandleFunc("GET "+base+"/rules", a.authorize(func(w http.ResponseWriter, r *http.Request, u identity) {
		if !admin(w, r, u) {
			return
		}
		rows, seq, err := a.idsRules(r.Context())
		if err != nil {
			fail(w, 409, err.Error())
			return
		}
		send(w, 200, map[string]any{"rows": rows, "sequence": seq, "kev": a.Store.kevMatches(rows)})
	}))
}

func (set idsIndicators) matches(ips []string, domains []string) []idsIndicator {
	var rows []idsIndicator
	keys := map[string]bool{}
	for _, ip := range ips {
		if value, e := normalizeIndicator("ip", ip); e == nil {
			keys[value] = true
		}
	}
	for _, hash := range domains {
		keys[hash] = true
	}
	for _, row := range set.Rows {
		if !row.Enabled {
			continue
		}
		key := row.Value
		if row.Kind == "domain" {
			key = Hash("ids-host-v1:" + key)
		}
		if keys[key] {
			rows = append(rows, row)
		}
	}
	return rows
}

// Never suppress the original event or remove an intelligence hit on an allowlist conflict.
func (a *Server) annotateIDS(ctx context.Context, user string, out any) {
	report, _ := out.(map[string]any)
	if wrapped, ok := report["result"].(map[string]any); ok {
		report = wrapped
	}
	events, _ := report["events"].(map[string]any)
	alerts, _ := events["alerts"].([]any)
	if len(alerts) == 0 {
		return
	}
	access, e := a.Store.UserAccess(user)
	admin := e == nil && fullAdministrator(access)
	set, err := a.Store.indicators()
	rules := map[string]idsRuleSummary{}
	if admin {
		if rows, seq, e := a.idsRules(ctx); e == nil {
			for _, r := range rows {
				rules[strconv.FormatUint(uint64(r.SID), 10)] = r
			}
			events["intel_sequence"] = seq
		}
	}
	for _, x := range alerts {
		row, ok := x.(map[string]any)
		if !ok {
			continue
		}
		hashes, _ := row["host_keys"].([]any)
		delete(row, "host_keys")
		if !admin {
			continue
		}
		var domains []string
		for _, v := range hashes {
			if h, ok := v.(string); ok {
				domains = append(domains, h)
			}
		}
		src, _ := row["source_ip"].(string)
		dst, _ := row["destination_ip"].(string)
		if err == nil {
			row["indicators"] = set.matches([]string{src, dst}, domains)
		} else {
			events["indicator_error"] = true
		}
		sid, _ := row["signature_id"].(float64)
		if rule, ok := rules[strconv.FormatUint(uint64(sid), 10)]; ok {
			row["rule_intel"] = rule
		}
	}
}

type idsInterface struct {
	MonitorNetworkCounter
	Name string   `json:"name"`
	In   *float64 `json:"in_bps"`
	Out  *float64 `json:"out_bps"`
}
type idsTraffic struct {
	Sampled  int64          `json:"sampled"`
	Interval int64          `json:"interval"`
	Rows     []idsInterface `json:"rows"`
}

func (s *Store) idsTraffic(now int64) (idsTraffic, error) {
	var out idsTraffic
	rows, err := s.DB.Query("SELECT sampled_at,COALESCE(boot_id,''),COALESCE(network_counters_json,'') FROM monitor_samples ORDER BY sampled_at DESC LIMIT 2")
	if err != nil {
		return out, err
	}
	defer rows.Close()
	var boot string
	for rows.Next() {
		var at int64
		var id, raw string
		if err = rows.Scan(&at, &id, &raw); err != nil {
			return out, err
		}
		var counters map[string]MonitorNetworkCounter
		if id == "" || at > now || at <= 0 || json.Unmarshal([]byte(raw), &counters) != nil || !validMonitorUtilization(MonitorSnapshot{NetworkCounters: counters}) || len(counters) == 0 {
			break
		}
		if out.Sampled == 0 {
			out.Sampled, boot = at, id
			for name, c := range counters {
				out.Rows = append(out.Rows, idsInterface{Name: name, MonitorNetworkCounter: c})
			}
			sort.Slice(out.Rows, func(i, j int) bool { return out.Rows[i].Name < out.Rows[j].Name })
			continue
		}
		if id != boot || now-out.Sampled > 120 || out.Sampled <= at || out.Sampled-at > 120 {
			break
		}
		out.Interval = out.Sampled - at
		for i := range out.Rows {
			v := &out.Rows[i]
			prev, ok := counters[v.Name]
			if !ok || !v.Up || !prev.Up || v.RX < prev.RX || v.TX < prev.TX {
				continue
			}
			v.In = nullable(float64(v.RX-prev.RX) / float64(out.Interval))
			v.Out = nullable(float64(v.TX-prev.TX) / float64(out.Interval))
		}
	}
	return out, rows.Err()
}
