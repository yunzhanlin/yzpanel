package core

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/http"
	"time"
)

type analyticsRetentionUsage struct {
	SiteID        string                 `json:"site_id"`
	Revision      int64                  `json:"revision"`
	AsOf          int64                  `json:"as_of"`
	RetentionDays int                    `json:"retention_days"`
	ReplayDays    int                    `json:"replay_days"`
	Events        analyticsRetentionRows `json:"events"`
	Replay        analyticsRetentionRows `json:"replay"`
	CanClean      bool                   `json:"can_clean"`
}

type analyticsRetentionRows struct {
	Count   int64 `json:"count"`
	Bytes   int64 `json:"bytes"`
	Expired int64 `json:"expired"`
}

type analyticsRetentionCleanup struct {
	Revision *int64 `json:"revision"`
	AsOf     int64  `json:"as_of"`
}

func (a *Server) analyticsRetention(w http.ResponseWriter, r *http.Request, u identity) {
	w.Header().Set("Cache-Control", "private, no-store")
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()

	site := r.PathValue("id")
	if !ValidID(site) {
		fail(w, http.StatusNotFound, "网站不存在")
		return
	}
	now := time.Now()
	var in analyticsRetentionCleanup
	clean := r.Method == http.MethodPost
	if clean {
		if !decode(w, r, &in) {
			return
		}
		if in.Revision == nil || *in.Revision < 0 || in.AsOf > now.Unix() || in.AsOf < now.Add(-5*time.Minute).Unix() {
			fail(w, http.StatusConflict, "清理预览已失效，请刷新用量后重新确认")
			return
		}
	}

	tx, err := a.Store.DB.BeginTx(ctx, nil)
	if err != nil {
		fail(w, http.StatusServiceUnavailable, "暂时无法读取统计用量")
		return
	}
	defer tx.Rollback()
	access, err := readUserAccessContext(ctx, tx, u.ID)
	if err != nil || clean && !fullAdministrator(access) {
		fail(w, http.StatusForbidden, "清理过期记录需要完整管理员权限")
		return
	}
	out := analyticsRetentionUsage{SiteID: site, AsOf: now.Unix(), CanClean: fullAdministrator(access)}
	err = tx.QueryRowContext(ctx, `
		SELECT COALESCE(c.revision,0),COALESCE(c.retention,30)
		FROM sites s LEFT JOIN analytics_config c ON c.site_id=s.id
		WHERE s.id=? AND s.status!='archived'
		  AND NOT EXISTS(SELECT 1 FROM site_archives a WHERE a.site_id=s.id)`, site).Scan(&out.Revision, &out.RetentionDays)
	if errors.Is(err, sql.ErrNoRows) {
		fail(w, http.StatusNotFound, "网站不存在")
		return
	}
	if err != nil || out.RetentionDays < 1 || out.RetentionDays > 90 {
		fail(w, http.StatusServiceUnavailable, "无法核对已生效的保留设置")
		return
	}
	out.ReplayDays = min(out.RetentionDays, analyticsReplayDays)
	if clean {
		if *in.Revision != out.Revision {
			fail(w, http.StatusConflict, "保留设置已变更，请刷新用量后重新确认")
			return
		}
		out.AsOf = in.AsOf
	}
	eventsBefore := out.AsOf - int64(out.RetentionDays)*86400
	replayBefore := (out.AsOf - int64(out.ReplayDays)*86400) * 1000
	if !clean {
		err := tx.QueryRowContext(ctx, `
			SELECT e.n,e.bytes,e.expired,r.n,r.bytes,r.expired
			FROM (
				SELECT count(*) n,COALESCE(sum(length(CAST(data AS BLOB))),0) bytes,
				       count(*) FILTER (WHERE received<?2) expired
				FROM analytics_events WHERE site_id=?1
			) e CROSS JOIN (
				SELECT count(*) n,COALESCE(sum(length(frame)),0) bytes,
				       count(*) FILTER (WHERE received_ms<?3) expired
				FROM analytics_replay_frames WHERE site_id=?1
			) r`, site, eventsBefore, replayBefore).
			Scan(&out.Events.Count, &out.Events.Bytes, &out.Events.Expired, &out.Replay.Count, &out.Replay.Bytes, &out.Replay.Expired)
		if err != nil {
			fail(w, http.StatusServiceUnavailable, "统计用量暂时无法读取")
			return
		}
		send(w, http.StatusOK, out)
		return
	}

	events, replay, err := purgeAnalyticsRetention(ctx, tx, u.Username, site, eventsBefore, replayBefore)
	if err != nil {
		fail(w, http.StatusServiceUnavailable, "清理未能确认，请重新读取统计用量")
		return
	}
	send(w, http.StatusOK, map[string]int64{"events_removed": events, "replay_removed": replay})
}

func purgeAnalyticsRetention(ctx context.Context, tx *sql.Tx, actor, site string, eventsBefore, replayBefore int64) (int64, int64, error) {
	events, err := tx.ExecContext(ctx, `DELETE FROM analytics_events WHERE site_id=? AND received<?`, site, eventsBefore)
	if err != nil {
		return 0, 0, err
	}
	replay, err := tx.ExecContext(ctx, `DELETE FROM analytics_replay_frames WHERE site_id=? AND received_ms<?`, site, replayBefore)
	if err != nil {
		return 0, 0, err
	}
	eventCount, err := events.RowsAffected()
	if err != nil {
		return 0, 0, err
	}
	replayCount, err := replay.RowsAffected()
	if err != nil {
		return 0, 0, err
	}
	if eventCount+replayCount > 0 {
		result := fmt.Sprintf("events=%d replay=%d event_cutoff=%d replay_cutoff_ms=%d", eventCount, replayCount, eventsBefore, replayBefore)
		if _, err = tx.ExecContext(ctx, `INSERT INTO audit_logs(actor,action,target,result,created_at) VALUES(?,'analytics.retention.cleanup',?,?,?)`, actor, site, result, Now()); err != nil {
			return 0, 0, err
		}
	}
	return eventCount, replayCount, tx.Commit()
}
