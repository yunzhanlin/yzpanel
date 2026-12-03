package core

import (
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"strings"

	"local/panel/internal/appcatalog"
)

type signedSecurityPackage struct {
	AppID         string `json:"app_id"`
	SHA256        string `json:"sha256"`
	ActorID       string `json:"actor_id,omitempty"`
	RequestSHA256 string `json:"request_sha256,omitempty"`
}

type signedSecurityRequest struct {
	actorID string
	sha256  string
}

// Hash the decoded request independently of the installed handler's defaults.
func registrySecurityRequest(u identity, input any) signedSecurityRequest {
	raw, err := json.Marshal(input)
	if err != nil {
		return signedSecurityRequest{}
	}
	return signedSecurityRequest{actorID: u.ID, sha256: Hash(string(raw))}
}

func (a *Server) replaySignedRegistryAction(w http.ResponseWriter, r *http.Request, action, version, digest string, request signedSecurityRequest) bool {
	key := r.Header.Get("Idempotency-Key")
	if key == "" || len(key) > 128 {
		return false
	}
	var job, target, kind, raw string
	err := a.Store.DB.QueryRow(`SELECT id,target_id,kind,payload FROM runtime_jobs WHERE idempotency_key=?`, key).Scan(&job, &target, &kind, &raw)
	if errors.Is(err, sql.ErrNoRows) {
		return false
	}
	if err != nil {
		fail(w, 503, "无法核对原签名软件任务")
		return true
	}
	p, parseErr := parseSoftwareActionEnvelope(raw, target, action)
	if parseErr != nil || p.Package == nil ||
		p.Package.ActorID == "" && p.Package.RequestSHA256 == "" {
		return false
	}
	if !ValidID(job) || !p.Package.valid(target) || !appcatalog.ValidVersion(p.Version) || kind != "software_"+action ||
		p.Package.AppID != strings.TrimSpace(r.PathValue("id")) || p.Package.ActorID != request.actorID ||
		p.Package.RequestSHA256 != request.sha256 || version != p.Version || digest != p.Package.SHA256 {
		fail(w, 409, "幂等键已被不同请求使用")
		return true
	}
	send(w, 202, map[string]string{"job_id": job, "provider": "panel-module", "target": target})
	return true
}

func securityRegistryTarget(target string) bool {
	return target == "nginx-waf" || target == "system-hardening" || target == "intrusion-prevention"
}

func (p signedSecurityPackage) valid(target string) bool {
	if !securityRegistryTarget(target) {
		return false
	}
	id := target
	if target == "intrusion-prevention" {
		id = appcatalog.IntrusionRegistryID
	}
	requestOK := p.ActorID == "" && p.RequestSHA256 == "" || ValidID(p.ActorID) && validLowerSHA256(p.RequestSHA256)
	return p.AppID == id && validLowerSHA256(p.SHA256) && requestOK
}

func (p signedSecurityPackage) item(target, version string) appcatalog.CatalogItem {
	return appcatalog.CatalogItem{ID: p.AppID, SHA256: p.SHA256, Target: target, Provider: "panel-module", Version: version}
}

type softwareActionPayload struct {
	Settings          map[string]any         `json:"settings"`
	Version           string                 `json:"version"`
	Package           *signedSecurityPackage `json:"signed_security,omitempty"`
	VerifyWAFOnly     bool                   `json:"verify_waf_only,omitempty"`
	IntrusionDispatch string                 `json:"intrusion_dispatch,omitempty"`
}

func (p softwareActionPayload) verifySignedSecurity(target, action string) error {
	if p.VerifyWAFOnly && (p.Package == nil || !sharedWAFUpdate(target, action, p.Version)) {
		return errors.New("仅同版本签名 WAF 任务可核对已安装应用包")
	}
	if p.Package == nil {
		return nil // built-in and historical jobs use their original protocol
	}
	supportedVersion := p.Version != "" && p.Version == SoftwareImplementationVersion(target)
	if target == "nginx-waf" {
		supportedVersion = NginxWAFReleaseSupported(p.Version)
	}
	if target == "intrusion-prevention" {
		supportedVersion = IntrusionTransactionalVersion(p.Version)
	}
	if !p.Package.valid(target) || action != "install" && action != "update" || !supportedVersion {
		return errors.New("签名安全软件包与当前固定处理器或原任务不一致")
	}
	return nil
}

func sameSignedSecurityIntent(raw string, expected softwareActionPayload, shared bool) bool {
	var p softwareActionPayload
	if json.Unmarshal([]byte(raw), &p) != nil || p.Version != expected.Version || p.VerifyWAFOnly != expected.VerifyWAFOnly {
		return false
	}
	if shared {
		if !sameSharedWAFQueueIntent(raw) {
			return false
		}
	} else {
		var fields map[string]json.RawMessage
		if json.Unmarshal([]byte(raw), &fields) != nil {
			return false
		}
		if dispatch, ok := fields["intrusion_dispatch"]; ok {
			if expected.Package == nil || !expected.Package.valid("intrusion-prevention") ||
				(string(dispatch) != `"prepared"` && string(dispatch) != `"sent"`) {
				return false
			}
			delete(fields, "intrusion_dispatch")
		}
		if len(fields) != 3 ||
			fields["settings"] == nil || fields["version"] == nil || fields["signed_security"] == nil {
			return false
		}
	}
	if p.Package == nil || expected.Package == nil {
		return p.Package == nil && expected.Package == nil && shared
	}
	expectedPackage := *expected.Package
	if p.Package.ActorID == "" && p.Package.RequestSHA256 == "" {
		// Historical tasks still compare the package and canonical settings
		// after the normal signed catalog checks.
		expectedPackage.ActorID, expectedPackage.RequestSHA256 = "", ""
	}
	if *p.Package != expectedPackage {
		return false
	}
	oldSettings, oldErr := json.Marshal(p.Settings)
	newSettings, newErr := json.Marshal(expected.Settings)
	return oldErr == nil && newErr == nil && string(oldSettings) == string(newSettings)
}

func (s *Store) queueSignedSecurityAction(item appcatalog.CatalogItem, action string, settings map[string]any, key, actor string, request signedSecurityRequest) (string, error) {
	return s.queueSignedSecurityActionWithReview(item, action, settings, key, actor, request, false)
}

func (s *Store) queueSignedSecurityActionWithReview(item appcatalog.CatalogItem, action string, settings map[string]any, key, actor string, request signedSecurityRequest, verifyOnly bool) (string, error) {
	return s.queueSignedSecurityActionIntegrated(item, action, settings, key, actor, request, verifyOnly, nil)
}

func (s *Store) queueSignedSecurityActionIntegrated(item appcatalog.CatalogItem, action string, settings map[string]any, key, actor string, request signedSecurityRequest, verifyOnly bool, bind func(*sql.Tx, string, bool) error) (string, error) {
	p := softwareActionPayload{Version: item.Version, VerifyWAFOnly: verifyOnly, Package: &signedSecurityPackage{
		AppID: item.ID, SHA256: item.SHA256, ActorID: request.actorID, RequestSHA256: request.sha256,
	}}
	if item.Provider != "panel-module" {
		return "", errors.New("签名安全软件包处理器无效")
	}
	if err := p.verifySignedSecurity(item.Target, action); err != nil {
		return "", err
	}
	return s.queueSoftwareActionIntegrated(item.Target, action, settings, item.Version, key, actor, p.Package, p.VerifyWAFOnly, bind)
}

func signedSecurityRetry(tx *sql.Tx, kind, target, raw, job string) error {
	if !strings.HasPrefix(kind, "software_") || !securityRegistryTarget(target) {
		return nil
	}
	var p softwareActionPayload
	if json.Unmarshal([]byte(raw), &p) != nil {
		return errors.New("安全软件原任务参数无效，未重试")
	}
	if p.Package == nil {
		return nil
	}
	if err := p.verifySignedSecurity(target, strings.TrimPrefix(kind, "software_")); err != nil {
		return err
	}
	return trackRegistryJobAt(tx, p.Package.item(target, p.Version), target, job)
}
