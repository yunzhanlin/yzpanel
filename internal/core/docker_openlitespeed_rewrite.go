package core

import (
	"context"
	"encoding/hex"
	"net/http"
	"strings"
	"time"
)

type OpenLiteSpeedRewriteRequest struct {
	LogRolling        *OpenLiteSpeedLogRolling   `json:"log_rolling,omitempty"`
	PHP               *OpenLiteSpeedPHPOverrides `json:"php,omitempty"`
	Site              string                     `json:"site"`
	Enabled           *bool                      `json:"enabled,omitempty"`
	AutoLoadHtaccess  *bool                      `json:"auto_load_htaccess,omitempty"`
	ExpectedSHA256    string                     `json:"expected_sha256,omitempty"`
	ExpectedCandidate string                     `json:"expected_candidate_sha256,omitempty"`
}

type OpenLiteSpeedRewriteResult struct {
	BeforeLogRolling *OpenLiteSpeedLogRolling   `json:"before_log_rolling,omitempty"`
	AfterLogRolling  *OpenLiteSpeedLogRolling   `json:"after_log_rolling,omitempty"`
	ProjectID        string                     `json:"project_id"`
	Site             string                     `json:"site"`
	BeforePHP        *OpenLiteSpeedPHPOverrides `json:"before_php,omitempty"`
	AfterPHP         *OpenLiteSpeedPHPOverrides `json:"after_php,omitempty"`
	Before           OpenLiteSpeedRewrite       `json:"before"`
	After            OpenLiteSpeedRewrite       `json:"after"`
	CurrentSHA256    string                     `json:"current_sha256"`
	NextSHA256       string                     `json:"next_sha256"`
	State            string                     `json:"state"`
}

func ValidOpenLiteSpeedRewriteRequest(action string, request OpenLiteSpeedRewriteRequest) bool {
	if !ValidOpenLiteSpeedConfigName(request.Site) {
		return false
	}
	if action == "recover" {
		return request.PHP == nil && request.LogRolling == nil && request.Enabled == nil && request.AutoLoadHtaccess == nil && request.ExpectedSHA256 == "" && request.ExpectedCandidate == ""
	}
	if request.LogRolling != nil {
		if request.PHP != nil || request.Enabled != nil || request.AutoLoadHtaccess != nil || !request.LogRolling.Valid() {
			return false
		}
	} else if request.PHP != nil {
		if request.Enabled != nil || request.AutoLoadHtaccess != nil || !ValidOpenLiteSpeedPHPOverrides(*request.PHP, true) {
			return false
		}
	} else if request.Enabled == nil && request.AutoLoadHtaccess == nil {
		return false
	}
	sha := func(value string) bool {
		_, err := hex.DecodeString(value)
		return err == nil && len(value) == 64 && value == strings.ToLower(value)
	}
	switch action {
	case "preview":
		return request.ExpectedSHA256 == "" && request.ExpectedCandidate == ""
	case "apply":
		return sha(request.ExpectedSHA256) && sha(request.ExpectedCandidate)
	default:
		return false
	}
}

func (a *Server) openLiteSpeedRewrite(w http.ResponseWriter, r *http.Request, _ identity) {
	w.Header().Set("Cache-Control", "no-store")
	id, action := r.PathValue("id"), r.PathValue("action")
	if !ValidID(id) || r.URL.RawQuery != "" || r.URL.ForceQuery {
		fail(w, http.StatusBadRequest, "OpenLiteSpeed 重写请求的身份或查询参数无效")
		return
	}
	var req OpenLiteSpeedRewriteRequest
	if !decode(w, r, &req) {
		return
	}
	if !ValidOpenLiteSpeedRewriteRequest(action, req) {
		fail(w, http.StatusBadRequest, "OpenLiteSpeed 重写请求缺少网站、变更值或预览摘要")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 89*time.Second)
	defer cancel()
	var report OpenLiteSpeedRewriteResult
	if err := a.Executor.Call(ctx, http.MethodPost, "/v1/docker/projects/"+id+"/openlitespeed-rewrite/"+action, req, &report); err != nil {
		fail(w, http.StatusConflict, err.Error())
		return
	}
	validState := action == "preview" && report.State == "preview" ||
		action == "apply" && (report.State == "applied" || report.State == "unchanged") ||
		action == "recover" && report.State == "restored"
	if report.ProjectID != id || report.Site != req.Site || !validState ||
		(req.PHP != nil && (report.BeforePHP == nil || report.AfterPHP == nil ||
			!ValidOpenLiteSpeedPHPOverrides(*report.BeforePHP, false) || !ValidOpenLiteSpeedPHPOverrides(*report.AfterPHP, false) ||
			!req.PHP.Matches(*report.AfterPHP))) ||
		(req.LogRolling != nil && (report.BeforeLogRolling == nil || !report.BeforeLogRolling.Valid() ||
			report.BeforeLogRolling.Kind != req.LogRolling.Kind || report.AfterLogRolling == nil || !req.LogRolling.Matches(*report.AfterLogRolling))) ||
		(action == "apply" && (report.CurrentSHA256 != req.ExpectedSHA256 || report.NextSHA256 != req.ExpectedCandidate)) {
		fail(w, http.StatusBadGateway, "OpenLiteSpeed 重写回执无法对应本次操作")
		return
	}
	send(w, http.StatusOK, report)
}
