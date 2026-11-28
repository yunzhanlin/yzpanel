//go:build linux

package executor

import (
	"context"
	"encoding/hex"
	"errors"
	"local/panel/internal/core"
	"local/panel/internal/sshconfig"
	"net/http"
	"os"
	"time"
)

func (s *Service) sshChangeReceiptByID(id string) (sshChangeReceipt, error) {
	var none sshChangeReceipt
	if !core.ValidID(id) {
		return none, errors.New("SSH 变更标识无效")
	}
	root, err := s.sshChangeRoot(false)
	if errors.Is(err, os.ErrNotExist) {
		return none, nil
	}
	if err != nil {
		return none, err
	}
	defer root.Close()
	tx := &sshChangeTransaction{s: s, root: root}
	r, err := tx.read("current.json")
	if err == nil && r.ID == id {
		return r, nil
	}
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return none, err
	}
	r, err = tx.read(id + ".json")
	if errors.Is(err, os.ErrNotExist) {
		return none, nil
	}
	return r, err
}

func sshChangeHelperArgs(operation, id string) ([]string, error) {
	if !core.ValidID(id) || operation != "apply" && operation != "commit" && operation != "rollback" {
		return nil, errors.New("不支持的 SSH 管理操作")
	}
	return []string{"--quiet", "--wait", "--pipe", "--collect", "--unit=panel-ssh-" + operation + "-" + id,
		"--service-type=oneshot", "--property=User=root", "--property=Group=root", "--property=UMask=0077", "--property=NoNewPrivileges=true", "--property=PrivateTmp=true", "--property=ProtectHome=true", "--property=ProtectSystem=strict",
		"--property=ReadWritePaths=/etc/ssh /etc/panel /etc/fail2ban /var/lib/panel-executor /run", "--property=RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK", "--property=TimeoutStartSec=120s", "--property=KillMode=control-group", "--",
		"/opt/panel/current/bin/panel-executor", "--ssh-change-" + operation, id}, nil
}

func (s *Service) runSSHChangeHelper(ctx context.Context, operation, id, actor string) (core.SSHChangeStatus, error) {
	var none core.SSHChangeStatus
	r, err := s.sshChangeReceiptByID(id)
	if err != nil || r.ID != id || r.Actor != actor {
		return none, errors.New("SSH 原变更或操作者不匹配")
	}
	want := map[string]string{"apply": "pending_login", "commit": "committed", "rollback": "rolled_back"}[operation]
	if want == "" {
		return none, errors.New("不支持的 SSH 管理操作")
	}
	if r.Phase == want || operation == "apply" && sshChangeTerminal(r.Phase) {
		return publicSSHChange(r), nil
	}
	if operation == "apply" && r.Phase != "prepared" || operation == "commit" && (r.Phase != "pending_login" || r.LoginProof == nil || !validSSHLoginProof(r, *r.LoginProof) || !sshConfirmationOpen(r)) || operation == "rollback" && sshChangeTerminal(r.Phase) {
		return none, errors.New("SSH 当前阶段不能执行该操作")
	}
	args, err := sshChangeHelperArgs(operation, id)
	if err != nil {
		return none, err
	}
	// systemd owns the short-lived host helper. Losing the HTTP invoker does
	// not replace its durable transaction or independent recovery timer.
	if _, err := s.Config.RunWait(ctx, 130*time.Second, "/usr/bin/systemd-run", args...); err != nil {
		return none, errors.New("SSH 助手结果待核对；保留原请求和恢复计时器")
	}
	r, err = s.sshChangeReceiptByID(id)
	if err != nil || r.ID != id || r.Actor != actor || r.Phase != want {
		return none, errors.New("SSH 助手退出后原变更阶段未核实")
	}
	return publicSSHChange(r), nil
}

func (s *Service) applySSHConfiguration(ctx context.Context, in core.SSHChangeRequest) (core.SSHChangeStatus, error) {
	var none core.SSHChangeStatus
	settings, e := sshconfig.Normalize(in.Settings)
	if e != nil {
		return none, e
	}
	in.Settings = settings
	revision, err := hex.DecodeString(in.SourceRevision)
	if err != nil || len(revision) != 32 || hex.EncodeToString(revision) != in.SourceRevision || !core.ValidID(in.ID) || !core.ValidID(in.Actor) {
		return none, errors.New("SSH 请求或配置版本无效")
	}
	r, err := s.sshChangeReceiptByID(in.ID)
	if err != nil {
		return none, err
	}
	if r.ID != "" {
		if r.RequestSHA != sshChangeRequestSHA(in.Actor, in.SourceRevision, in.Settings) {
			return none, errors.New("SSH 请求不可重新绑定")
		}
	} else {
		if _, err := s.previewSSHConfiguration(ctx, core.SSHConfigurationPreviewRequest{Settings: in.Settings, SourceRevision: in.SourceRevision}); err != nil {
			return none, err
		}
		r, err = s.prepareCoordinatedSSHChange(ctx, in.ID, in.Actor, in.Settings, in.SourceRevision, in.Firewall)
		if err != nil {
			return none, err
		}
	}
	return s.runSSHChangeHelper(ctx, "apply", in.ID, in.Actor)
}

func (s *Service) sshChangeMutationRoutes(m *http.ServeMux) {
	m.HandleFunc("GET /v1/security/ssh/change/{id}", func(w http.ResponseWriter, r *http.Request) {
		out, err := s.sshChangeReceiptByID(r.PathValue("id"))
		if err != nil {
			respond(w, 409, map[string]string{"error": "SSH 原请求无法安全核对"})
			return
		}
		if out.ID == "" {
			respond(w, 200, core.SSHChangeStatus{Phase: "none"})
			return
		}
		respond(w, 200, publicSSHChange(out))
	})
	m.HandleFunc("POST /v1/security/ssh/apply", func(w http.ResponseWriter, r *http.Request) {
		var in core.SSHChangeRequest
		if !readJSON(w, r, &in) {
			return
		}
		lease, err := installedExecutorLease()
		if err != nil {
			respond(w, 409, map[string]string{"error": "安装版本或更新状态未核实，请保留原请求"})
			return
		}
		defer lease.Close()
		out, err := s.applySSHConfiguration(r.Context(), in)
		if err != nil {
			respond(w, 409, map[string]string{"error": "SSH 原变更未能核对或应用，请读取原请求，恢复证据保留"})
			return
		}
		respond(w, 200, out)
	})
	for _, operation := range []string{"commit", "rollback"} {
		m.HandleFunc("POST /v1/security/ssh/"+operation, func(w http.ResponseWriter, r *http.Request) {
			var in struct {
				ID    string `json:"id"`
				Actor string `json:"actor"`
			}
			if !readJSON(w, r, &in) {
				return
			}
			lease, err := installedExecutorLease()
			if err != nil {
				respond(w, 409, map[string]string{"error": "安装版本或更新状态未核实，请保留原请求"})
				return
			}
			defer lease.Close()
			out, err := s.runSSHChangeHelper(r.Context(), operation, in.ID, in.Actor)
			if err != nil {
				respond(w, 409, map[string]string{"error": "SSH 操作条件或最终回执未满足，请读取原请求"})
				return
			}
			respond(w, 200, out)
		})
	}
}
