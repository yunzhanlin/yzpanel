package core

import (
	"database/sql"
	"encoding/json"
	"errors"
)

type acmeRequestReader interface {
	QueryRow(string, ...any) *sql.Row
}

// Only observe the original order. No current provider discovery, terms update,
// site mutation, worker dispatch or retry belongs to this receipt lookup.
func existingACMERequest(q acmeRequestReader, in ACMERequest, key string) (string, bool, error) {
	if key == "" || len(key) > 128 {
		return "", false, errors.New("请求标识无效")
	}
	var id, site, provider, email, terms, domains string
	var autoRenew, redirect bool
	err := q.QueryRow(`SELECT o.id,o.site_id,a.provider,a.email,o.terms_url,o.auto_renew,o.redirect,o.domains FROM acme_orders o LEFT JOIN acme_accounts a ON a.id=o.account_id WHERE o.idempotency_key=?`, key).Scan(&id, &site, &provider, &email, &terms, &autoRenew, &redirect, &domains)
	if errors.Is(err, sql.ErrNoRows) {
		return "", false, nil
	}
	if err != nil {
		return "", true, err
	}
	if !ValidID(id) || !ValidID(site) || !in.AcceptTerms || site != in.SiteID || provider != in.Provider || email != in.Email || terms != in.Terms || autoRenew != in.AutoRenew || redirect != in.Redirect {
		return "", true, errors.New("请求标识已被不同或不可核验的 ACME 操作使用")
	}
	// Absent domains are accepted only for observing an existing legacy
	// request. A genuinely new order always requires its observed domain set.
	if in.ExpectedDomains != nil {
		expected, e := checkedACMEExpectedDomains(in.ExpectedDomains)
		var original []string
		if e != nil || len(domains) > 8192 || json.Unmarshal([]byte(domains), &original) != nil {
			return "", true, errors.New("原证书订单域名不可核验")
		}
		actual, e := checkedACMEExpectedDomains(original)
		if e != nil || marshalString(actual) != marshalString(expected) {
			return "", true, errors.New("原请求对应的申请域名不同，请保留原编号")
		}
	}
	return id, true, nil
}
func (s *Store) existingACMERequest(in ACMERequest, key string) (string, bool, error) {
	return existingACMERequest(s.DB, in, key)
}
