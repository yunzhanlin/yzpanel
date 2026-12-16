package core

import (
	"context"
	"encoding/json"
	"errors"
	"local/panel/internal/appcatalog"
	"local/panel/internal/runtimecatalog"
	"net/http"
	"runtime"
	"time"
)

type idsSchedule struct {
	Enabled  bool   `json:"enabled"`
	Revision int64  `json:"revision"`
	Next     int64  `json:"next"`
	Checked  int64  `json:"checked"`
	Result   string `json:"result"`
	Sequence uint64 `json:"sequence"`
	Expires  string `json:"expires"`
	Feed     string `json:"feed"`
}

func (s *Store) idsSchedule() (idsSchedule, error) {
	var out idsSchedule
	err := s.DB.QueryRow("SELECT enabled,revision,due,checked,result,sequence,expires,feed FROM ids_rule_schedule WHERE id=1").Scan(&out.Enabled, &out.Revision, &out.Next, &out.Checked, &out.Result, &out.Sequence, &out.Expires, &out.Feed)
	return out, err
}

func (s *Store) setIDSSchedule(actor string, revision int64, enabled bool) error {
	tx, err := s.DB.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	result, err := tx.Exec("UPDATE ids_rule_schedule SET enabled=?,revision=revision+1,due=0,result='' WHERE id=1 AND revision=? AND enabled<>?", enabled, revision, enabled)
	if err != nil {
		return err
	}
	if n, e := result.RowsAffected(); e != nil || n != 1 {
		return errors.New("设置已变化，请刷新")
	}
	state := "disabled"
	if enabled {
		state = "enabled"
	}
	if _, err = tx.Exec("INSERT INTO audit_logs(actor,action,target,result,created_at) VALUES(?,'network.ids.rules.schedule','network-threat-detection',?,?)", actor, state, Now()); err != nil {
		return err
	}
	return tx.Commit()
}

func (a *Server) idsScheduleHandler(w http.ResponseWriter, r *http.Request, u identity) {
	role, _, err := a.Store.appUserRole(u.ID)
	if err != nil || role != "admin" {
		fail(w, 403, "仅管理员可管理规则更新")
		return
	}
	if r.Method == http.MethodPost {
		var in struct {
			Enabled  *bool `json:"enabled"`
			Revision int64 `json:"revision"`
		}
		if !decode(w, r, &in) {
			return
		}
		if in.Enabled == nil || in.Revision < 1 {
			fail(w, 400, "请指定开关和当前修订号")
			return
		}
		if *in.Enabled && !a.idsInstalled(r.Context()) {
			fail(w, 409, "未确认网络威胁检测安装状态")
			return
		}
		if err := a.Store.setIDSSchedule(u.ID, in.Revision, *in.Enabled); err != nil {
			fail(w, 409, "设置已变化或无法保存，请刷新")
			return
		}
	}
	out, err := a.Store.idsSchedule()
	if err != nil {
		fail(w, 503, "无法读取更新设置")
		return
	}
	send(w, 200, out)
}

func (a *Server) idsInstalled(ctx context.Context) bool {
	var module struct {
		Status SoftwareAppStatus `json:"status"`
	}
	return a.Executor != nil && a.Executor.Call(ctx, "GET", "/v1/app-modules/network-threat-detection", nil, &module) == nil && knownInstalledAppModule("network-threat-detection", module.Status)
}

func (a *Server) StartIDSUpdates(ctx context.Context) {
	go func() {
		t := time.NewTicker(time.Minute)
		defer t.Stop()
		for ctx.Err() == nil {
			a.refreshIDS(ctx)
			select {
			case <-ctx.Done():
				return
			case <-t.C:
			}
		}
	}()
}

// The revision and lease prevent a late response from replacing a disabled or newer cache.
func (a *Server) refreshIDS(parent context.Context) {
	s := a.Store
	st, err := s.idsSchedule()
	now := time.Now().Unix()
	if err != nil || !st.Enabled || st.Next > now || parent.Err() != nil {
		return
	}
	lease := now + 300
	r, err := s.DB.Exec("UPDATE ids_rule_schedule SET due=?,result='正在检查' WHERE id=1 AND revision=? AND enabled=1 AND due<=?", lease, st.Revision, now)
	if err != nil {
		return
	}
	if n, _ := r.RowsAffected(); n != 1 {
		return
	}
	ctx, cancel := context.WithTimeout(parent, 3*time.Minute)
	defer cancel()
	data, info, err := a.downloadIDS(ctx, st)
	now = time.Now().Unix()
	if err != nil {
		s.DB.Exec("UPDATE ids_rule_schedule SET checked=?,due=?,result=? WHERE id=1 AND enabled=1 AND revision=? AND due=?", now, now+3600, err.Error(), st.Revision, lease)
		return
	}
	s.DB.Exec("UPDATE ids_rule_schedule SET checked=?,due=?,result='已验签并缓存',sequence=?,feed=?,expires=?,payload=? WHERE id=1 AND enabled=1 AND revision=? AND due=?", now, now+21600, info.Sequence, info.Feed.ID, info.ExpiresAt, data, st.Revision, lease)
}

func (a *Server) downloadIDS(ctx context.Context, st idsSchedule) ([]byte, appcatalog.RuleDataCatalog, error) {
	var empty appcatalog.RuleDataCatalog
	if !a.idsInstalled(ctx) || a.AppCatalog == nil {
		return nil, empty, errors.New("未确认应用安装状态")
	}
	c := a.AppCatalog
	catalog, _, _, err := c.FetchCatalog(ctx)
	item, ok := appcatalog.Find(catalog, "network-threat-detection")
	if err != nil || !ok {
		return nil, empty, errors.New("应用目录验签失败")
	}
	var cursor *appcatalog.RuleDataAuthority
	var old appcatalog.RuleFeedEnvelope
	var previous []byte
	if st.Sequence > 0 {
		if err := a.Store.DB.QueryRow("SELECT payload FROM ids_rule_schedule WHERE id=1 AND length(payload)<=?", appcatalog.MaxRuleFeedEnvelopeBytes).Scan(&previous); err != nil {
			return nil, empty, errors.New("无法核对上次记录")
		}
		old, err = appcatalog.DecodeRuleFeedEnvelope(previous)
		var priorApp appcatalog.Manifest
		if err != nil || json.Unmarshal(old.AppManifest, &priorApp) != nil {
			return nil, empty, errors.New("上次规则记录无法读取")
		}
		prior, err := c.VerifyRetainedRuleDataAuthority(old.Catalog, old.Signature, old.AppManifest, old.DataCatalog, old.DataSignature, priorApp.Version, Hash(string(old.AppManifest)), time.Now())
		if err != nil || prior.Catalog().Sequence != st.Sequence {
			return nil, empty, errors.New("上次规则记录无法验签")
		}
		cursor = &prior
	}
	auth, err := c.FetchRuleDataAuthority(ctx, item.Version, item.SHA256, time.Now(), cursor)
	if err != nil {
		return nil, empty, errors.New("规则目录过期、回退或无法验签")
	}
	info := auth.Catalog()
	if st.Sequence == info.Sequence {
		if _, _, e := c.VerifyRuleFeedEnvelope(ctx, old, item.Version, item.SHA256); e == nil {
			return previous, info, nil
		}
	}
	v, err := c.FetchRuleDataEnvelope(ctx, auth, time.Now())
	if err != nil {
		return nil, empty, errors.New("规则下载或摘要校验失败")
	}
	var m appcatalog.Manifest
	if json.Unmarshal(v.AppManifest, &m) != nil || ValidateNetworkIDSRuleFeedManifestOn(m, runtimecatalog.HostPlatform(), runtime.GOARCH) != nil {
		return nil, empty, errors.New("应用与当前系统不兼容")
	}
	envelope := appcatalog.RuleFeedEnvelope{Catalog: v.AppCatalog, Signature: v.AppSignature, AppManifest: v.AppManifest, FeedID: info.Feed.ID, Files: v.Files, DataCatalog: v.DataCatalog, DataSignature: v.DataSignature}
	raw, err := json.Marshal(envelope)
	if err != nil || len(raw) > appcatalog.MaxRuleFeedEnvelopeBytes {
		return nil, empty, errors.New("规则包超过缓存上限")
	}
	return raw, info, nil
}

func (s *Store) downloadRuleFeed(ctx context.Context, c *appcatalog.Client, in NetworkIDSRuleFeedSelection) (appcatalog.RuleFeedEnvelope, error) {
	var raw []byte
	var seq uint64
	err := s.DB.QueryRow("SELECT payload,sequence FROM ids_rule_schedule WHERE id=1 AND enabled=1 AND feed=? AND length(payload)<=?", in.FeedID, appcatalog.MaxRuleFeedEnvelopeBytes).Scan(&raw, &seq)
	if err == nil {
		if cache, e := appcatalog.DecodeRuleFeedEnvelope(raw); e == nil && cache.FeedID == in.FeedID && Hash(string(cache.Files["manifest.json"])) == in.RuleManifestSHA {
			auth, e := c.FetchRuleDataAuthority(ctx, in.AppVersion, in.AppManifestSHA, time.Now(), nil)
			if e != nil {
				return appcatalog.RuleFeedEnvelope{}, e
			}
			current := auth.Catalog()
			if current.Sequence < seq {
				return appcatalog.RuleFeedEnvelope{}, errors.New("拒绝过期规则序号")
			}
			if current.Sequence == seq && current.Feed.ID == in.FeedID && current.Feed.ManifestSHA256 == in.RuleManifestSHA {
				if _, _, e = c.VerifyRuleFeedEnvelope(ctx, cache, in.AppVersion, in.AppManifestSHA); e == nil {
					return cache, nil
				}
			}
		}
	}
	return c.FetchRuleFeedEnvelope(ctx, in.AppVersion, in.AppManifestSHA, in.FeedID)
}
