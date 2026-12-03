package core

import (
	"net/http"
	"time"
)

// An observation of this host, not permission to change it. The original-job
// Root controller must independently check the full state before every write.
type IntrusionRequirements struct {
	Format                int                             `json:"format"`
	ImplementationVersion string                          `json:"implementation_version"`
	CheckedAt             string                          `json:"checked_at"`
	State                 string                          `json:"state"`
	Code                  string                          `json:"code"`
	Detail                string                          `json:"detail"`
	Migration             *IntrusionMigrationRequirements `json:"migration,omitempty"`
}

type IntrusionMigrationRequirements struct {
	ConfigurationChecked bool   `json:"configuration_checked"`
	KernelChecked        bool   `json:"kernel_checked"`
	Detail               string `json:"detail"`
	// Older executors did not inspect startup definitions. Missing remains
	// unknown, never a successful startup observation during mixed upgrades.
	StartupChecked *bool `json:"startup_checked,omitempty"`
}

func validIntrusionRequirements(out IntrusionRequirements) bool {
	_, err := time.Parse(time.RFC3339, out.CheckedAt)
	if err != nil || out.Format != 1 || out.ImplementationVersion != IntrusionAppVersion || len(out.Detail) == 0 || len(out.Detail) > 1024 {
		return false
	}
	if m := out.Migration; m != nil {
		if out.State != "blocked" || out.Code != "legacy-iptables" || len(m.Detail) == 0 || len(m.Detail) > 1024 || m.KernelChecked && !m.ConfigurationChecked || m.StartupChecked != nil && *m.StartupChecked && (!m.ConfigurationChecked || !m.KernelChecked) {
			return false
		}
	}
	switch out.State {
	case "passed":
		return out.Code == "supported-runtime"
	case "blocked":
		return out.Code == "legacy-iptables" || out.Code == "unsupported-action" || out.Code == "unsupported-fail2ban-version"
	case "unknown":
		return out.Code == "unverified" || out.Code == "transaction-unverified"
	}
	return false
}

func (a *Server) intrusionRequirementsRoutes(m *http.ServeMux) {
	m.HandleFunc("GET /api/software/intrusion-prevention/requirements", a.authorize(func(w http.ResponseWriter, r *http.Request, u identity) {
		w.Header().Set("Cache-Control", "no-store")
		var out IntrusionRequirements
		if err := a.Executor.Call(r.Context(), http.MethodGet, "/v1/software/intrusion-prevention/requirements", nil, &out); err != nil {
			fail(w, 503, "防入侵安装条件读取失败，请重新检查")
			return
		}
		if !validIntrusionRequirements(out) {
			fail(w, 503, "防入侵安装条件响应不完整，不能确认本机条件")
			return
		}
		send(w, 200, out)
	}))
}
