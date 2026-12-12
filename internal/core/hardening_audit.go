package core

import (
	"net/http"
	"net/url"
	"strconv"
)

type hardeningAuditEntry struct {
	ID        int64  `json:"id"`
	Actor     string `json:"actor"`
	Action    string `json:"action"`
	Target    string `json:"target"`
	Result    string `json:"result"`
	CreatedAt string `json:"created_at"`
}

func (a *Server) hardeningAudit(w http.ResponseWriter, r *http.Request, u identity) {
	w.Header().Set("Cache-Control", "no-store")
	access, err := a.Store.UserAccess(u.ID)
	if err != nil || !fullAdministrator(access) || len(access.SiteIDs) != 0 {
		fail(w, http.StatusForbidden, "系统加固操作日志仅完整主机管理员可见")
		return
	}
	var before int64
	if r.URL.RawQuery != "" || r.URL.ForceQuery {
		query, err := url.ParseQuery(r.URL.RawQuery)
		value := query.Get("before_id")
		if err != nil || len(query) != 1 || len(query["before_id"]) != 1 {
			fail(w, http.StatusBadRequest, "系统加固操作日志分页参数无效")
			return
		}
		before, err = strconv.ParseInt(value, 10, 64)
		if err != nil || before <= 0 || value != strconv.FormatInt(before, 10) {
			fail(w, http.StatusBadRequest, "系统加固操作日志分页参数无效")
			return
		}
	}

	const limit = 50
	rows, err := a.Store.DB.QueryContext(r.Context(), `
		SELECT id,actor,action,target,result,created_at FROM audit_logs
		WHERE (?=0 OR id<?)
			AND ((target='system-hardening' AND action IN (
				'software.install','software.configure','software.recover','software.uninstall','software.update','software_update'
			)) OR (action='security.fail2ban.unban' AND substr(target,1,5)='sshd:')
				OR (action IN ('system-hardening.file-mode.requested','system-hardening.file-mode.repaired',
					'system-hardening.file-protect.requested','system-hardening.file-protect.verified',
					'system-hardening.file-release.requested','system-hardening.file-release.verified')
					AND (target IN ('/etc/passwd','/etc/group','/etc/shadow','/etc/gshadow','/etc/sudoers','/etc/crontab','/etc/sysctl.conf','/etc/cron.d',
						'/etc/environment','/etc/profile','/etc/rc.local','/etc/ssh/sshd_config','/var/spool/cron/crontabs')
                        OR (substr(target,1,12)='/etc/cron.d/' AND length(target) BETWEEN 13 AND 112
                            AND substr(target,13) NOT GLOB '*[^A-Za-z0-9_-]*')
                        OR (substr(target,1,20)='/etc/systemd/system/' AND length(target) BETWEEN 29 AND 127
                            AND substr(target,-8)='.service'
                            AND substr(target,21,1) GLOB '[A-Za-z0-9]'
                            AND substr(target,21) NOT GLOB '*[^A-Za-z0-9_.@-]*'
                            AND substr(target,21) NOT GLOB 'panel[-.@]*'
                            AND substr(target,21) <> 'panel.service')
                        OR (
                            substr(target,1,20)='/etc/systemd/system/'
                            AND substr(target,21,1) GLOB '[A-Za-z0-9]'
                            AND substr(target,21) NOT GLOB 'panel[-.@]*'
                            AND (
                                (length(target) BETWEEN 31 AND 129
                                    AND substr(target,-10)='.service.d'
                                    AND substr(target,21) NOT GLOB '*[^A-Za-z0-9_.@-]*')
                                OR (instr(substr(target,21),'/') BETWEEN 12 AND 110
                                    AND substr(substr(target,21,instr(substr(target,21),'/')-1),-10)='.service.d'
                                    AND substr(target,21,instr(substr(target,21),'/')-1) NOT GLOB '*[^A-Za-z0-9_.@-]*'
                                    AND length(substr(target,21+instr(substr(target,21),'/'))) BETWEEN 6 AND 85
                                    AND substr(target,21+instr(substr(target,21),'/'),1) GLOB '[A-Za-z0-9]'
                                    AND substr(target,-5)='.conf'
                                    AND substr(target,21+instr(substr(target,21),'/')) NOT GLOB '*[^A-Za-z0-9_.-]*')
                            )
                        ))))
		ORDER BY id DESC LIMIT ?`, before, before, limit+1)
	if err != nil {
		fail(w, http.StatusServiceUnavailable, "系统加固操作日志暂时无法读取")
		return
	}
	defer rows.Close()
	out := struct {
		Entries      []hardeningAuditEntry `json:"entries"`
		NextBeforeID string                `json:"next_before_id"`
	}{Entries: make([]hardeningAuditEntry, 0, limit)}
	for rows.Next() {
		var row hardeningAuditEntry
		if err := rows.Scan(&row.ID, &row.Actor, &row.Action, &row.Target, &row.Result, &row.CreatedAt); err != nil {
			fail(w, http.StatusServiceUnavailable, "系统加固操作日志暂时无法读取")
			return
		}
		if len(out.Entries) == limit {
			out.NextBeforeID = strconv.FormatInt(out.Entries[limit-1].ID, 10)
			break
		}
		out.Entries = append(out.Entries, row)
	}
	if rows.Err() != nil {
		fail(w, http.StatusServiceUnavailable, "系统加固操作日志暂时无法读取")
		return
	}
	if err := rows.Close(); err != nil {
		fail(w, http.StatusServiceUnavailable, "系统加固操作日志暂时无法读取")
		return
	}
	current, err := a.Store.UserAccess(u.ID)
	if err != nil || current.Revision != access.Revision {
		fail(w, http.StatusForbidden, "系统加固操作日志权限已变化")
		return
	}
	send(w, http.StatusOK, out)
}
