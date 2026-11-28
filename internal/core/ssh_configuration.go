package core

import (
	"local/panel/internal/sshconfig"
	"net/http"
)

type SSHConfigurationPreviewRequest struct {
	Settings       sshconfig.Settings `json:"settings"`
	SourceRevision string             `json:"source_revision,omitempty"`
}

type SSHConfigurationPreview struct {
	Status         string             `json:"status"`
	Settings       sshconfig.Settings `json:"settings"`
	SourceRevision string             `json:"source_revision"`
	Files          []string           `json:"files"`
	Warnings       []string           `json:"warnings"`
	CheckedAt      string             `json:"checked_at"`
}

type SSHChangeStatus struct {
	ID                  string              `json:"id,omitempty"`
	Phase               string              `json:"phase"`
	Pending             bool                `json:"pending"`
	Deadline            int64               `json:"deadline,omitempty"`
	Settings            *sshconfig.Settings `json:"settings,omitempty"`
	ProofReady          bool                `json:"proof_ready"`
	Owner               string              `json:"owner,omitempty"`
	Owned               bool                `json:"owned"`
	ConfirmationCommand string              `json:"confirmation_command,omitempty"`
	UpdatedAt           string              `json:"updated_at,omitempty"`
	SourceRevision      string              `json:"source_revision,omitempty"`
}

func (a *Server) sshConfigurationRoutes(m *http.ServeMux) {
	a.sshChangeMutationRoutes(m)
	m.HandleFunc("GET /api/security/ssh/change", a.authorize(func(w http.ResponseWriter, r *http.Request, u identity) {
		var result SSHChangeStatus
		if err := a.Executor.Call(r.Context(), http.MethodGet, "/v1/security/ssh/change", nil, &result); err != nil {
			fail(w, 503, "SSH 变更状态暂不可核对")
			return
		}
		result.Owned = result.Owner != "" && result.Owner == u.ID
		result.Owner = ""
		if !result.Owned {
			result.ConfirmationCommand = ""
		}
		send(w, 200, result)
	}))
	m.HandleFunc("POST /api/security/ssh/preview", a.authorize(func(w http.ResponseWriter, r *http.Request, u identity) {
		var in SSHConfigurationPreviewRequest
		if !decode(w, r, &in) {
			return
		}
		settings, err := sshconfig.Normalize(in.Settings)
		if err != nil {
			fail(w, 400, err.Error())
			return
		}
		in.Settings = settings
		var result SSHConfigurationPreview
		if err := a.Executor.Call(r.Context(), http.MethodPost, "/v1/security/ssh/preview", in, &result); err != nil {
			fail(w, 409, "SSH 候选配置无法通过校验，请核对现有配置与认证策略")
			return
		}
		send(w, 200, result)
	}))
}
