package core

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"math"
	"strconv"
	"time"
)

const platformResourceInterval = 30 * time.Second
const platformResourceRuleLimit = platformHealthHostLimit * 7
const platformResourceHistoryLimit = 100

type platformResourceRuleInput struct {
	ID        string  `json:"id"`
	Host      string  `json:"host"`
	HostSHA   string  `json:"host_sha"`
	Metric    string  `json:"metric"`
	Threshold float64 `json:"threshold"`
	Hold      int64   `json:"hold_seconds"`
	Enabled   bool    `json:"enabled"`
	Revision  int64   `json:"revision"`
}

type platformResourceRule struct {
	platformResourceRuleInput
	Value     *float64 `json:"value"`
	SampledAt int64    `json:"sampled_at"`
	Bound     bool     `json:"bound"`
}

type platformResourceAlert struct {
	ID        string  `json:"id"`
	Host      string  `json:"host"`
	Metric    string  `json:"metric"`
	Threshold float64 `json:"threshold"`
	Peak      float64 `json:"peak"`
	State     string  `json:"state"`
	OpenedAt  int64   `json:"opened_at"`
	ClosedAt  int64   `json:"closed_at"`
}

const platformResourceRuleFields = "id,host_id,host_sha,metric,threshold,hold_seconds,enabled,revision,observed_value,sampled_at"
const platformResourceAlertFields = "id,host_id,metric,threshold,peak,state,opened_at,closed_at"

func (s *Store) migratePlatformResourceAlerts() error {
	_, err := s.DB.Exec(`
CREATE TABLE IF NOT EXISTS platform_resource_rules(
 id TEXT NOT NULL,installation_id TEXT NOT NULL,host_id TEXT NOT NULL,host_sha TEXT NOT NULL,
 metric TEXT NOT NULL CHECK(metric IN ('cpu','memory','disk')),
 threshold REAL NOT NULL CHECK(threshold BETWEEN 1 AND 100),
 hold_seconds INTEGER NOT NULL CHECK(hold_seconds BETWEEN 30 AND 3600),
 enabled INTEGER NOT NULL CHECK(enabled IN (0,1)),revision INTEGER NOT NULL CHECK(revision>0),
 observed_value REAL,sampled_at INTEGER NOT NULL DEFAULT 0,observed_at INTEGER NOT NULL DEFAULT 0,
 above_since INTEGER NOT NULL DEFAULT 0,clear_since INTEGER NOT NULL DEFAULT 0,above_peak REAL NOT NULL DEFAULT 0,
 PRIMARY KEY(installation_id,host_id,metric));
CREATE TABLE IF NOT EXISTS platform_resource_alerts(
 id TEXT PRIMARY KEY,installation_id TEXT NOT NULL,host_id TEXT NOT NULL,host_sha TEXT NOT NULL,metric TEXT NOT NULL,
 threshold REAL NOT NULL,peak REAL NOT NULL,state TEXT NOT NULL CHECK(state IN ('active','resolved','retired')),
 opened_at INTEGER NOT NULL,closed_at INTEGER NOT NULL DEFAULT 0);
CREATE UNIQUE INDEX IF NOT EXISTS platform_resource_active ON platform_resource_alerts(installation_id,host_id,metric) WHERE state='active';
CREATE INDEX IF NOT EXISTS platform_resource_recent ON platform_resource_alerts(installation_id,opened_at DESC,id);`)
	if err != nil {
		return err
	}
	if err := s.migratePlatformResourceMetrics(); err != nil {
		return err
	}
	return s.reconcilePlatformResourceHostAlerts(context.Background())
}

// A host registration and its active alerts share one transaction. A replaced
// host can only be monitored again after an administrator binds its rule.
func retirePlatformResourceHostAlerts(ctx context.Context, tx *sql.Tx, host, currentSHA string, now int64) error {
	_, err := tx.ExecContext(ctx, `UPDATE platform_resource_alerts
SET state='retired',closed_at=MAX(?,opened_at)
WHERE host_id=? AND state='active' AND (?='' OR host_sha<>?)`, now, host, currentSHA, currentSHA)
	return err
}

// Earlier versions could leave active incidents attached to removed or
// replaced registrations. Retain their original evidence and close each once.
func (s *Store) reconcilePlatformResourceHostAlerts(ctx context.Context) error {
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	rows, err := tx.QueryContext(ctx, `SELECT active.host_id,h.url,h.token,h.created_at
FROM (SELECT DISTINCT host_id FROM platform_resource_alerts WHERE state='active') AS active
LEFT JOIN app_platform_hosts AS h ON h.id=active.host_id`)
	if err != nil {
		return err
	}
	defer rows.Close()
	identities := map[string]string{}
	for rows.Next() {
		var h platformHealthHost
		var address, created sql.NullString
		if err := rows.Scan(&h.id, &address, &h.token, &created); err != nil {
			return err
		}
		pin := ""
		if address.Valid && created.Valid {
			pin = platformHostIdentity(h.id, address.String, h.token, created.String)
		}
		identities[h.id] = pin
	}
	if err := rows.Err(); err != nil {
		return err
	}
	if err := rows.Close(); err != nil {
		return err
	}
	now := time.Now().Unix()
	for host, pin := range identities {
		if err := retirePlatformResourceHostAlerts(ctx, tx, host, pin, now); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func validPlatformResourceRule(in platformResourceRuleInput) bool {
	minimum, maximum := platformResourceThresholdBounds(in.Metric)
	return in.Host != "" && len(in.Host) <= 32 && platformMaintenanceSHA.MatchString(in.HostSHA) &&
		maximum > 0 && in.Threshold >= minimum && in.Threshold <= maximum && in.Hold >= 30 && in.Hold <= 3600 &&
		(in.Revision == 0 && in.ID == "" || in.Revision > 0 && ValidID(in.ID))
}

func (s *Store) platformResourceRules(ctx context.Context, installation string, metrics platformResourceMetrics) ([]platformResourceRule, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT `+platformResourceRuleFields+` FROM platform_resource_rules
WHERE installation_id=? AND (metric IN ('cpu','memory','disk') OR (? AND metric IN ('load_1','load_5','load_15')) OR (? AND metric='swap'))
ORDER BY host_id,metric LIMIT ?`, installation, metrics.Load, metrics.Swap, platformResourceRuleLimit+1)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	rules := []platformResourceRule{}
	for rows.Next() {
		var rule platformResourceRule
		if err = rows.Scan(&rule.ID, &rule.Host, &rule.HostSHA, &rule.Metric, &rule.Threshold, &rule.Hold, &rule.Enabled, &rule.Revision, &rule.Value, &rule.SampledAt); err != nil {
			return nil, err
		}
		rules = append(rules, rule)
	}
	if len(rules) > platformResourceRuleLimit {
		return nil, errors.New("告警规则记录超出当前主机与指标上限")
	}
	return rules, rows.Err()
}

type platformResourceHistoryQuery struct {
	offset              int64
	host, metric, state string
}

func (s *Store) platformResourceHistory(ctx context.Context, installation string, query platformResourceHistoryQuery, metrics platformResourceMetrics) ([]platformResourceAlert, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT `+platformResourceAlertFields+` FROM platform_resource_alerts
WHERE installation_id=? AND (metric IN ('cpu','memory','disk') OR (? AND metric IN ('load_1','load_5','load_15')) OR (? AND metric='swap'))
AND (?='' OR host_id=?) AND (?='' OR metric=?) AND (?='' OR state=?)
ORDER BY state='active' DESC,opened_at DESC,id LIMIT ? OFFSET ?`, installation, metrics.Load, metrics.Swap,
		query.host, query.host, query.metric, query.metric, query.state, query.state,
		platformResourceHistoryLimit+1, query.offset)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []platformResourceAlert{}
	for rows.Next() {
		var alert platformResourceAlert
		if err = rows.Scan(&alert.ID, &alert.Host, &alert.Metric, &alert.Threshold, &alert.Peak, &alert.State, &alert.OpenedAt, &alert.ClosedAt); err != nil {
			return nil, err
		}
		out = append(out, alert)
	}
	return out, rows.Err()
}

func platformResourceHostSHA(ctx context.Context, tx *sql.Tx, host string) (string, error) {
	var h platformHealthHost
	h.id = host
	if err := tx.QueryRowContext(ctx, `SELECT url,token,created_at FROM app_platform_hosts WHERE id=?`, host).Scan(&h.url, &h.token, &h.created); err != nil {
		return "", err
	}
	return platformHostIdentity(h.id, h.url, h.token, h.created), nil
}

func (s *Store) savePlatformResourceRule(ctx context.Context, actor identity, installation string, in platformResourceRuleInput, remove bool) error {
	if !ValidID(installation) || !validPlatformResourceRule(in) {
		return errors.New("主机、指标、阈值或持续时间无效")
	}
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err = platformMaintenanceAdmin(ctx, tx, actor.ID); err != nil {
		return err
	}
	var old platformResourceRuleInput
	err = tx.QueryRowContext(ctx, `SELECT id,host_sha,threshold,hold_seconds,enabled,revision FROM platform_resource_rules
WHERE installation_id=? AND host_id=? AND metric=?`, installation, in.Host, in.Metric).
		Scan(&old.ID, &old.HostSHA, &old.Threshold, &old.Hold, &old.Enabled, &old.Revision)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	revision := old.Revision
	if old.ID != in.ID || revision != in.Revision || remove && (revision == 0 || old.HostSHA != in.HostSHA) {
		return errors.New("告警规则已变化，请刷新后再操作")
	}
	if !remove {
		sha, err := platformResourceHostSHA(ctx, tx, in.Host)
		if errors.Is(err, sql.ErrNoRows) || err == nil && sha != in.HostSHA {
			return errors.New("主机登记已变化，请刷新后重新选择")
		}
		if err != nil {
			return err
		}
		if old.HostSHA == in.HostSHA && old.Threshold == in.Threshold && old.Hold == in.Hold && old.Enabled == in.Enabled {
			return tx.Commit()
		}
	}
	if revision == 0 {
		var total int
		if err = tx.QueryRowContext(ctx, `SELECT count(*) FROM platform_resource_rules WHERE installation_id=?`, installation).Scan(&total); err != nil {
			return err
		}
		if total >= platformResourceRuleLimit {
			return fmt.Errorf("告警规则达到 %d 条", platformResourceRuleLimit)
		}
	}
	now := time.Now().Unix()
	if _, err = tx.ExecContext(ctx, `UPDATE platform_resource_alerts SET state='retired',closed_at=?
WHERE installation_id=? AND host_id=? AND metric=? AND state='active'`, now, installation, in.Host, in.Metric); err != nil {
		return err
	}
	action := "platform.resource-rule.save"
	result := "revision " + strconv.FormatInt(revision+1, 10)
	if remove {
		action, result = "platform.resource-rule.remove", "removed"
		_, err = tx.ExecContext(ctx, `DELETE FROM platform_resource_rules WHERE installation_id=? AND host_id=? AND metric=?`, installation, in.Host, in.Metric)
	} else {
		_, err = tx.ExecContext(ctx, `INSERT INTO platform_resource_rules(id,installation_id,host_id,host_sha,metric,threshold,hold_seconds,enabled,revision)
VALUES(?,?,?,?,?,?,?,?,?) ON CONFLICT(installation_id,host_id,metric) DO UPDATE SET
id=excluded.id,host_sha=excluded.host_sha,threshold=excluded.threshold,hold_seconds=excluded.hold_seconds,enabled=excluded.enabled,
revision=excluded.revision,observed_value=NULL,sampled_at=0,observed_at=0,above_since=0,clear_since=0,above_peak=0`,
			ID(), installation, in.Host, in.HostSHA, in.Metric, in.Threshold, in.Hold, in.Enabled, revision+1)
	}
	if err != nil {
		return err
	}
	if _, err = tx.ExecContext(ctx, `INSERT INTO audit_logs(actor,action,target,result,created_at)VALUES(?,?,?,?,?)`,
		actor.Username, action, in.Host+"/"+in.Metric, result, Now()); err != nil {
		return err
	}
	return tx.Commit()
}

// Both the peer sample and the local observation time are required. Replayed
// measurements cannot satisfy a duration and gaps do not establish recovery.
func (s *Store) evaluatePlatformResource(ctx context.Context, installation string, rule platformResourceRule, now, sampledAt int64, value *float64) error {
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	sha, err := platformResourceHostSHA(ctx, tx, rule.Host)
	if errors.Is(err, sql.ErrNoRows) || err == nil && sha != rule.HostSHA {
		return nil
	}
	if err != nil {
		return err
	}
	var sampled, observed, above, clear int64
	var abovePeak float64
	err = tx.QueryRowContext(ctx, `SELECT sampled_at,observed_at,above_since,clear_since,above_peak FROM platform_resource_rules
WHERE installation_id=? AND host_id=? AND metric=? AND host_sha=? AND id=? AND revision=? AND enabled=1`,
		installation, rule.Host, rule.Metric, rule.HostSHA, rule.ID, rule.Revision).Scan(&sampled, &observed, &above, &clear, &abovePeak)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	_, maximum := platformResourceThresholdBounds(rule.Metric)
	if value == nil || maximum == 0 || *value < 0 || *value > maximum || math.IsNaN(*value) || sampledAt <= 0 || sampledAt > now+30 || now-sampledAt > 90 || now < observed {
		_, err = tx.ExecContext(ctx, `UPDATE platform_resource_rules SET observed_value=NULL,above_since=0,clear_since=0,above_peak=0
WHERE installation_id=? AND host_id=? AND metric=?`, installation, rule.Host, rule.Metric)
		if err != nil {
			return err
		}
		return tx.Commit()
	}
	if sampledAt <= sampled {
		return nil
	}
	if now-observed > int64(2*platformResourceInterval/time.Second) {
		above, clear, abovePeak = 0, 0, 0
	}
	var active string
	err = tx.QueryRowContext(ctx, `SELECT id FROM platform_resource_alerts WHERE installation_id=? AND host_id=? AND metric=? AND state='active'`, installation, rule.Host, rule.Metric).Scan(&active)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	err = nil
	if *value >= rule.Threshold {
		clear = 0
		abovePeak = math.Max(abovePeak, *value)
		if above == 0 {
			above = now
		}
		if active != "" {
			_, err = tx.ExecContext(ctx, `UPDATE platform_resource_alerts SET peak=MAX(peak,?) WHERE id=?`, *value, active)
		} else if now-above >= rule.Hold {
			err = openPlatformResourceAlert(ctx, tx, installation, rule, above, now, *value, abovePeak)
		}
	} else {
		above, abovePeak = 0, 0
		recoveryMetric := rule.Metric
		if platformLoadWindow(rule.Metric) >= 0 {
			recoveryMetric = "load"
		}
		if active == "" || *value > monitorRecoveryThreshold(recoveryMetric, rule.Threshold) {
			clear = 0
		} else {
			if clear == 0 {
				clear = now
			}
			if now-clear >= rule.Hold {
				_, err = tx.ExecContext(ctx, `UPDATE platform_resource_alerts SET state='resolved',closed_at=? WHERE id=?`, now, active)
				clear = 0
			}
		}
	}
	if err != nil {
		return err
	}
	if _, err = tx.ExecContext(ctx, `UPDATE platform_resource_rules SET observed_value=?,sampled_at=?,observed_at=?,above_since=?,clear_since=?,above_peak=?
WHERE installation_id=? AND host_id=? AND metric=?`, *value, sampledAt, now, above, clear, abovePeak, installation, rule.Host, rule.Metric); err != nil {
		return err
	}
	return tx.Commit()
}

func openPlatformResourceAlert(ctx context.Context, tx *sql.Tx, installation string, rule platformResourceRule, opened, now int64, value, peak float64) error {
	id := ID()
	if _, err := tx.ExecContext(ctx, `INSERT INTO platform_resource_alerts(id,installation_id,host_id,host_sha,metric,threshold,peak,state,opened_at)
VALUES(?,?,?,?,?,?,?,'active',?)`, id, installation, rule.Host, rule.HostSHA, rule.Metric, rule.Threshold, peak, opened); err != nil {
		return err
	}
	settings, err := scanNotificationSettings(tx.QueryRowContext(ctx, notificationSettingsSelect))
	if err != nil || !settings.AbnormalAlerts || !settings.MonitorAlerts {
		return err
	}
	var readAt int64
	if !settings.InApp {
		readAt = now
	}
	message := fmt.Sprintf("%s 的 %s 达到 %.1f%%，阈值 %.1f%%", rule.Host, rule.Metric, value, rule.Threshold)
	if window := platformLoadWindow(rule.Metric); window >= 0 {
		message = fmt.Sprintf("%s 的 %d 分钟平均负载达到 %.2f，阈值 %.2f", rule.Host, [3]int{1, 5, 15}[window], value, rule.Threshold)
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO notifications(id,kind,title,message,severity,source,source_id,created_at,in_app,read_at)
VALUES(?,'monitor','远端主机资源告警',?,'warning','app:platform-resource',?,?,?,?)`, ID(), message, id, now, settings.InApp, readAt)
	return err
}
