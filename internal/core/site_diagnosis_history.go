package core

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode"

	"local/panel/internal/appcatalog"
)

const (
	siteDiagnosisHistoryRecordBytes = 64 << 10
	siteDiagnosisHistoryBytes       = 32 << 20
	siteDiagnosisHistoryRecords     = 1000
)

type siteDiagnosisHistoryRow struct {
	ID        string `json:"id"`
	SiteID    string `json:"site_id"`
	Domain    string `json:"domain"`
	Path      string `json:"path"`
	CheckedAt string `json:"checked_at"`
	Bytes     int    `json:"bytes"`
}

type siteDiagnosisHistorySnapshot struct {
	siteDiagnosisHistoryRow
	Report json.RawMessage `json:"report"`
}

func (s *Store) migrateSiteDiagnosisHistory() error {
	_, err := s.DB.Exec(`
CREATE TABLE IF NOT EXISTS app_site_diagnosis_history(
 id TEXT PRIMARY KEY,site_id TEXT NOT NULL,domain TEXT NOT NULL,probe_path TEXT NOT NULL,checked_at TEXT NOT NULL,
 body TEXT NOT NULL,digest TEXT NOT NULL,
 UNIQUE(site_id,digest));
CREATE INDEX IF NOT EXISTS app_site_diagnosis_history_order ON app_site_diagnosis_history(checked_at DESC,id DESC);
CREATE INDEX IF NOT EXISTS app_site_diagnosis_history_site ON app_site_diagnosis_history(site_id,checked_at DESC,id DESC);`)
	return err
}

func siteDiagnosisHistoryMetadata(siteID string, raw json.RawMessage) (siteDiagnosisHistoryRow, error) {
	var row siteDiagnosisHistoryRow
	if len(raw) < 2 || len(raw) > siteDiagnosisHistoryRecordBytes {
		return row, errors.New("单份网站诊断报告超出历史容量")
	}
	var report struct {
		siteDiagnosisHistoryRow
		Checks map[string]json.RawMessage `json:"checks"`
	}
	if err := json.Unmarshal(raw, &report); err != nil {
		return row, errors.New("网站诊断结果无法核对")
	}
	row = report.siteDiagnosisHistoryRow
	checked, timeErr := time.Parse(time.RFC3339, row.CheckedAt)
	probe, pathErr := url.ParseRequestURI(row.Path)
	if !ValidID(siteID) || row.SiteID != siteID || !ValidDomain(row.Domain) ||
		timeErr != nil || checked.UTC().Format(time.RFC3339) != row.CheckedAt ||
		pathErr != nil || !strings.HasPrefix(row.Path, "/") || strings.HasPrefix(row.Path, "//") ||
		probe.RawQuery != "" || probe.ForceQuery || len(row.Path) > 512 ||
		strings.ContainsAny(row.Path, "?#%\\") || strings.IndexFunc(row.Path, unicode.IsControl) >= 0 ||
		len(report.Checks) < 1 || len(report.Checks) > 12 {
		return siteDiagnosisHistoryRow{}, errors.New("网站诊断报告的身份、路径或检查内容无法核对")
	}
	row.ID = ""
	row.Bytes = len(raw)
	return row, nil
}

func (s *Store) storeSiteDiagnosisHistory(ctx context.Context, snapshots []siteDiagnosisHistorySnapshot) ([]string, error) {
	if len(snapshots) < 1 || len(snapshots) > 4 {
		return nil, errors.New("缺少可保存的网站诊断报告")
	}
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	var count, totalBytes int
	if err := tx.QueryRowContext(ctx, `SELECT count(*),COALESCE(sum(length(CAST(body AS BLOB))),0)
FROM app_site_diagnosis_history`).Scan(&count, &totalBytes); err != nil {
		return nil, err
	}
	ids := make([]string, 0, len(snapshots))
	for _, snapshot := range snapshots {
		row, err := siteDiagnosisHistoryMetadata(snapshot.SiteID, snapshot.Report)
		if err != nil {
			return nil, err
		}
		digest := Hash(string(snapshot.Report))
		var id string
		err = tx.QueryRowContext(ctx, `SELECT id FROM app_site_diagnosis_history
WHERE site_id=? AND digest=? AND domain=? AND probe_path=? AND checked_at=? AND body=?`,
			row.SiteID, digest, row.Domain, row.Path, row.CheckedAt, string(snapshot.Report)).Scan(&id)
		if err == nil {
			ids = append(ids, id)
			continue
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return nil, err
		}
		if count >= siteDiagnosisHistoryRecords || totalBytes+row.Bytes > siteDiagnosisHistoryBytes {
			return nil, errors.New("网站诊断历史已满，请先导出并移除选定旧报告")
		}
		id = ID()
		if _, err := tx.ExecContext(ctx, `INSERT INTO app_site_diagnosis_history(id,site_id,domain,probe_path,checked_at,body,digest)
VALUES(?,?,?,?,?,?,?)`, id, row.SiteID, row.Domain, row.Path, row.CheckedAt, string(snapshot.Report), digest); err != nil {
			return nil, err
		}
		count++
		totalBytes += row.Bytes
		ids = append(ids, id)
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return ids, nil
}

func (a *Server) withSiteDiagnosisHistory(ctx context.Context, action string, input AppModuleInput, result any) any {
	report, ok := result.(map[string]any)
	if !ok {
		return result
	}
	raw, err := json.Marshal(report)
	if err != nil {
		report["history_saved"] = false
		return report
	}
	var snapshots []siteDiagnosisHistorySnapshot
	switch action {
	case "run":
		snapshots = []siteDiagnosisHistorySnapshot{{siteDiagnosisHistoryRow: siteDiagnosisHistoryRow{SiteID: input.SiteID}, Report: raw}}
	case "diagnosis-batch":
		var batch struct {
			Rows []struct {
				SiteID string          `json:"site_id"`
				Report json.RawMessage `json:"report"`
			} `json:"diagnoses"`
		}
		if err := json.Unmarshal(raw, &batch); err != nil || len(batch.Rows) != len(input.SiteIDs) || len(batch.Rows) > 4 {
			report["history_saved"] = false
			return report
		}
		for i, row := range batch.Rows {
			if row.SiteID != input.SiteIDs[i] {
				report["history_saved"] = false
				return report
			}
			if len(row.Report) > 0 {
				snapshots = append(snapshots, siteDiagnosisHistorySnapshot{siteDiagnosisHistoryRow: siteDiagnosisHistoryRow{SiteID: row.SiteID}, Report: row.Report})
			}
		}
	default:
		return result
	}
	ids, err := a.Store.storeSiteDiagnosisHistory(ctx, snapshots)
	report["history_saved"] = err == nil
	if err == nil {
		report["history_ids"] = ids
	}
	return report
}

// Reports store second-level timestamps. Break ties by save order for old and new rows.
func (s *Store) listSiteDiagnosisHistory(ctx context.Context, siteID string, offset int) ([]siteDiagnosisHistoryRow, bool, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT id,site_id,domain,probe_path,checked_at,length(CAST(body AS BLOB))
FROM app_site_diagnosis_history WHERE (?='' OR site_id=?) ORDER BY checked_at DESC,rowid DESC LIMIT 26 OFFSET ?`, siteID, siteID, offset)
	if err != nil {
		return nil, false, err
	}
	defer rows.Close()
	result := []siteDiagnosisHistoryRow{}
	for rows.Next() {
		var row siteDiagnosisHistoryRow
		if err := rows.Scan(&row.ID, &row.SiteID, &row.Domain, &row.Path, &row.CheckedAt, &row.Bytes); err != nil {
			return nil, false, err
		}
		result = append(result, row)
	}
	if err := rows.Err(); err != nil {
		return nil, false, err
	}
	if len(result) > 25 {
		return result[:25], true, nil
	}
	return result, false, nil
}

type siteDiagnosisHistorySite struct {
	ID        string `json:"id"`
	Domain    string `json:"domain"`
	CheckedAt string `json:"checked_at"`
}

func (s *Store) siteDiagnosisHistorySites(ctx context.Context) ([]siteDiagnosisHistorySite, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT site_id,domain,checked_at FROM (
 SELECT site_id,domain,checked_at,row_number() OVER(PARTITION BY site_id ORDER BY checked_at DESC,rowid DESC) AS latest
 FROM app_site_diagnosis_history)
WHERE latest=1 ORDER BY domain,site_id LIMIT ?`, siteDiagnosisHistoryRecords)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	result := []siteDiagnosisHistorySite{}
	for rows.Next() {
		var site siteDiagnosisHistorySite
		if err := rows.Scan(&site.ID, &site.Domain, &site.CheckedAt); err != nil {
			return nil, err
		}
		stamp, timeErr := time.Parse(time.RFC3339, site.CheckedAt)
		if !ValidID(site.ID) || !ValidDomain(site.Domain) || timeErr != nil || stamp.UTC().Format(time.RFC3339) != site.CheckedAt {
			return nil, errors.New("历史报告网站身份无法核对")
		}
		result = append(result, site)
	}
	return result, rows.Err()
}

func (s *Store) readSiteDiagnosisHistory(ctx context.Context, id string) (siteDiagnosisHistorySnapshot, string, error) {
	var out siteDiagnosisHistorySnapshot
	var raw sql.NullString
	var digest string
	err := s.DB.QueryRowContext(ctx, `SELECT id,site_id,domain,probe_path,checked_at,length(CAST(body AS BLOB)),
CASE WHEN length(CAST(body AS BLOB)) BETWEEN 2 AND ? THEN body ELSE NULL END,digest
FROM app_site_diagnosis_history WHERE id=?`, siteDiagnosisHistoryRecordBytes, id).
		Scan(&out.ID, &out.SiteID, &out.Domain, &out.Path, &out.CheckedAt, &out.Bytes, &raw, &digest)
	if err != nil {
		return out, "", err
	}
	if !raw.Valid || len(raw.String) != out.Bytes || Hash(raw.String) != digest {
		return out, "", errors.New("历史报告内容或摘要无法核对")
	}
	out.Report = json.RawMessage(raw.String)
	meta, err := siteDiagnosisHistoryMetadata(out.SiteID, out.Report)
	if err != nil || meta.Domain != out.Domain || meta.Path != out.Path || meta.CheckedAt != out.CheckedAt {
		return siteDiagnosisHistorySnapshot{}, "", errors.New("历史报告与目录元数据不一致")
	}
	return out, digest, nil
}

func (s *Store) deleteSiteDiagnosisHistory(ctx context.Context, actor identity, id, digest string) error {
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	access, err := readUserAccessContext(ctx, tx, actor.ID)
	if err != nil || access.Role != "admin" || !containsMenu(access.MenuIDs, "sites") {
		return errors.New("网站管理权限已变化")
	}
	result, err := tx.ExecContext(ctx, `DELETE FROM app_site_diagnosis_history WHERE id=? AND digest=?`, id, digest)
	if err != nil {
		return err
	}
	count, err := result.RowsAffected()
	if err != nil || count != 1 {
		return errors.New("历史报告已变化，请刷新")
	}
	if _, err = tx.ExecContext(ctx, `INSERT INTO audit_logs(actor,action,target,result,created_at)
VALUES(?,'site-diagnosis.history.delete',?,'deleted',?)`, actor.Username, id, Now()); err != nil {
		return err
	}
	return tx.Commit()
}

func (a *Server) siteDiagnosisHistoryRoutes(m *http.ServeMux) {
	const route = "/api/app-modules/site-diagnosis/diagnosis-history"
	installed := func(w http.ResponseWriter, r *http.Request) bool {
		w.Header().Set("Cache-Control", "no-store")
		var module struct {
			Status SoftwareAppStatus `json:"status"`
		}
		if a.Executor.Call(r.Context(), http.MethodGet, "/v1/app-modules/site-diagnosis", nil, &module) != nil ||
			!knownInstalledAppModule("site-diagnosis", module.Status) || !appcatalog.SiteDiagnosisHistorySupported(module.Status.Version) {
			fail(w, http.StatusConflict, "请先从签名商店更新网站诊断")
			return false
		}
		return true
	}
	m.HandleFunc("GET "+route, a.authorize(func(w http.ResponseWriter, r *http.Request, _ identity) {
		if !installed(w, r) {
			return
		}
		siteID := r.URL.Query().Get("site_id")
		if siteID != "" && !ValidID(siteID) {
			fail(w, http.StatusBadRequest, "筛选的网站身份无效")
			return
		}
		var offset int
		if value := r.URL.Query().Get("offset"); value != "" {
			var err error
			offset, err = strconv.Atoi(value)
			if err != nil || offset < 0 || offset > siteDiagnosisHistoryRecords {
				fail(w, http.StatusBadRequest, "历史页码无效")
				return
			}
		}
		rows, more, err := a.Store.listSiteDiagnosisHistory(r.Context(), siteID, offset)
		if err != nil {
			fail(w, http.StatusServiceUnavailable, "无法读取网站诊断历史")
			return
		}
		sites, err := a.Store.siteDiagnosisHistorySites(r.Context())
		if err != nil {
			fail(w, http.StatusServiceUnavailable, "无法读取诊断历史的网站筛选项")
			return
		}
		send(w, http.StatusOK, map[string]any{"reports": rows, "sites": sites, "more": more, "offset": offset})
	}))
	m.HandleFunc("GET "+route+"/{report_id}", a.authorize(func(w http.ResponseWriter, r *http.Request, _ identity) {
		if !installed(w, r) {
			return
		}
		id := r.PathValue("report_id")
		if !ValidID(id) {
			fail(w, http.StatusBadRequest, "历史报告身份无效")
			return
		}
		report, digest, err := a.Store.readSiteDiagnosisHistory(r.Context(), id)
		if errors.Is(err, sql.ErrNoRows) {
			fail(w, http.StatusNotFound, "历史报告不存在")
			return
		}
		if err != nil {
			fail(w, http.StatusConflict, "历史报告完整性无法核对")
			return
		}
		send(w, http.StatusOK, struct {
			siteDiagnosisHistorySnapshot
			Digest string `json:"sha256"`
		}{report, digest})
	}))
	m.HandleFunc("DELETE "+route+"/{report_id}", a.authorize(func(w http.ResponseWriter, r *http.Request, u identity) {
		if !installed(w, r) {
			return
		}
		id := r.PathValue("report_id")
		var input struct {
			Digest string `json:"sha256"`
		}
		if !decode(w, r, &input) {
			return
		}
		if !ValidID(id) || !platformMaintenanceSHA.MatchString(input.Digest) {
			fail(w, http.StatusBadRequest, "请选择核对过的历史报告")
			return
		}
		if err := a.Store.deleteSiteDiagnosisHistory(r.Context(), u, id, input.Digest); err != nil {
			fail(w, http.StatusConflict, err.Error())
			return
		}
		send(w, http.StatusOK, map[string]bool{"deleted": true})
	}))
}
