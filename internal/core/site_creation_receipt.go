package core

import (
	"database/sql"
	"encoding/json"
	"errors"
)

// Saved only when a creation is first queued. Live site names/domains may later
// belong to an archive or restored binding and are not a new request identity.
// Absence means a historical payload; never backfill an inferred creator.
type siteCreationIdentity struct {
	Format int    `json:"format"`
	Actor  string `json:"actor"`
	Name   string `json:"name"`
	Slug   string `json:"slug"`
	Domain string `json:"domain"`
}

type siteCreationReader interface{ QueryRow(string, ...any) *sql.Row }

func prepareSiteCreation(name, slug, domain, actor, release string, initial *SiteSettings, project string, port int) (JobPayload, error) {
	if domain == "" {
		domain = slug + ".localhost"
	}
	if !ValidDomain(domain) {
		return JobPayload{}, errors.New("主域名需为小写完整域名，不含协议、端口或路径，国际域名请使用 Punycode")
	}
	if err := ValidateSite(name, slug); err != nil {
		return JobPayload{}, err
	}
	if initial != nil {
		normalized := DefaultSiteSettings(*initial)
		if err := ValidateSiteSettings(normalized, domain, release); err != nil {
			return JobPayload{}, err
		}
		initial = &normalized
	}
	return JobPayload{Creation: &siteCreationIdentity{Format: 1, Actor: actor, Name: name, Slug: slug, Domain: domain}, ReleaseID: release, Settings: initial, AppProjectID: project, AppHostPort: port}, nil
}

func observeSiteCreation(q siteCreationReader, key string, want JobPayload) (string, error) {
	if key == "" {
		return "", nil
	}
	var id, site, kind, payload string
	var name, slug, domain sql.NullString
	err := q.QueryRow(`SELECT j.id,j.site_id,j.kind,j.payload,s.name,s.slug,s.domain FROM jobs j LEFT JOIN sites s ON s.id=j.site_id WHERE j.idempotency_key=?`, key).Scan(&id, &site, &kind, &payload, &name, &slug, &domain)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	conflict := errors.New("幂等键已被不同请求使用，未创建新任务")
	if kind != "create_site" || !ValidID(id) || !ValidID(site) {
		return "", conflict
	}
	var old JobPayload
	var fields map[string]json.RawMessage
	if json.Unmarshal([]byte(payload), &old) != nil || json.Unmarshal([]byte(payload), &fields) != nil {
		return "", errors.New("原建站任务记录无法核对，未创建新任务")
	}
	if old.Creation != nil {
		if old.Creation.Format != 1 || *old.Creation != *want.Creation {
			return "", conflict
		}
	} else {
		if _, present := fields["creation"]; present {
			return "", errors.New("原建站请求身份缺失，未创建新任务")
		}
		// Historical jobs did not store a creator or original names. Preserve the
		// old live-binding comparison, but never invent metadata from a later state.
		if !name.Valid || !slug.Valid || !domain.Valid || name.String != want.Creation.Name || slug.String != want.Creation.Slug || domain.String != want.Creation.Domain {
			return "", conflict
		}
	}
	oldSettings, _ := json.Marshal(old.Settings)
	wantSettings, _ := json.Marshal(want.Settings)
	if old.ReleaseID != want.ReleaseID || string(oldSettings) != string(wantSettings) || old.AppProjectID != want.AppProjectID || old.AppHostPort != want.AppHostPort {
		return "", conflict
	}
	return id, nil
}

// Called by the authorized HTTP handler before requesting *new* WAF admission.
// Returning a saved job is read-only, including failed/archived jobs. It does
// not enqueue, retry, acknowledge Root, or bypass admission for a new request.
func (s *Store) registeredSiteCreation(name, slug, domain, key, actor, release string, settings *PHPSettings) (string, error) {
	var initial *SiteSettings
	if settings != nil {
		v := DefaultSiteSettings(SiteSettings{PHP: settings})
		initial = &v
	}
	want, err := prepareSiteCreation(name, slug, domain, actor, release, initial, "", 0)
	if err != nil {
		return "", err
	}
	return observeSiteCreation(s.DB, key, want)
}
