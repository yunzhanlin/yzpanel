package core

import (
	"encoding/json"
	"errors"
	"sort"
	"strings"
)

func checkedACMEExpectedDomains(domains []string) ([]string, error) {
	if len(domains) == 0 || len(domains) > 21 {
		return nil, errors.New("申请域名尚未核对，请刷新面板并重新打开申请窗口")
	}
	out := append([]string{}, domains...)
	sort.Strings(out)
	for i, d := range out {
		if !ValidDomain(d) || (i > 0 && out[i-1] == d) {
			return nil, errors.New("申请域名无效或重复，请重新确认")
		}
	}
	return out, nil
}

// Use both the ordinary reader and the write transaction. The persisted order
// already owns its domain snapshot, so no new schema or historical rewrite is
// needed to bind the new request's intent.
func checkedACMENewSite(q acmeRequestReader, in ACMERequest, provider ACMEProvider) ([]string, string, error) {
	expected, err := checkedACMEExpectedDomains(in.ExpectedDomains)
	if err != nil {
		return nil, "", err
	}
	var primary, status, raw string
	if err = q.QueryRow(`SELECT domain,status,settings_json FROM sites WHERE id=?`, in.SiteID).Scan(&primary, &status, &raw); err != nil || status != "running" {
		return nil, "", errors.New("请选择已经运行的网站")
	}
	var settings SiteSettings
	if json.Unmarshal([]byte(raw), &settings) != nil {
		return nil, "", errors.New("网站设置暂不可核验")
	}
	domains := append([]string{primary}, settings.Domains...)
	sort.Strings(domains)
	if marshalString(expected) != marshalString(domains) {
		return nil, "", errors.New("网站域名已变化，请按当前域名重新确认申请")
	}
	for _, d := range domains {
		if !ValidDomain(d) {
			return nil, "", errors.New("网站域名无效")
		}
		if provider.ID != "pebble" && (strings.HasSuffix(d, ".localhost") || strings.HasSuffix(d, ".test") || strings.HasSuffix(d, ".invalid") || strings.HasSuffix(d, ".example") || strings.HasSuffix(d, ".local")) {
			return nil, "", errors.New("公开 CA 需要可公网验证的正式域名；当前开发域名不能申请")
		}
	}
	if provider.ID != "pebble" && !settings.PublicIngress {
		return nil, "", errors.New("请先在网站设置中启用标准网站端口，公开 CA 需要访问 HTTP 80 端口")
	}
	return domains, marshalString(settings.TLS), nil
}
