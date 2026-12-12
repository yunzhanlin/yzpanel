//go:build linux

package executor

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"local/panel/internal/core"
	"net/http"
	"os"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

const fileMonitorDetailBytes = 256 << 10
const fileMonitorDetailBudget = 32 << 20
const fileMonitorDetailRows = 8192
const fileMonitorDetailChanges = 200

type fileMonitorHistoryChange struct {
	SiteID string `json:"site_id"`
	moduleChange
}
type fileMonitorHistoryDetail struct {
	Format  int                        `json:"format"`
	EventID string                     `json:"event_id"`
	Time    string                     `json:"time"`
	Total   int                        `json:"total"`
	Limited bool                       `json:"limited"`
	Rows    []fileMonitorHistoryChange `json:"rows"`
}

func fileMonitorHistorySHA(raw []byte) string {
	h := sha256.Sum256(raw)
	return hex.EncodeToString(h[:])
}
func fileMonitorHistoryDigest(value string) bool {
	return len(value) == 64 && strings.IndexFunc(value, func(r rune) bool { return !(r >= '0' && r <= '9' || r >= 'a' && r <= 'f') }) < 0
}
func validateFileMonitorHistoryDetail(d fileMonitorHistoryDetail, event moduleEvent) error {
	if d.Format != 1 || d.EventID != event.ID || d.Time != event.Time || event.Action != "check" || event.Outcome != "succeeded" || d.Total != event.Changes || d.Total < 0 || d.Total > 1000000 || d.Rows == nil || len(d.Rows) > fileMonitorDetailChanges || len(d.Rows) > d.Total || d.Limited != (len(d.Rows) != d.Total) {
		return errors.New("文件监控历史明细身份或计数无效")
	}
	seen := map[string]bool{}
	for _, row := range d.Rows {
		if !core.ValidID(row.SiteID) || event.SiteID != "" && event.SiteID != row.SiteID || !utf8.ValidString(row.Path) || len(row.Path) > 4096 || !core.ValidFilePath(row.Path, false) || strings.IndexFunc(row.Path, unicode.IsControl) >= 0 || seen[row.SiteID+"/"+row.Path] {
			return errors.New("文件监控历史文件身份无效")
		}
		seen[row.SiteID+"/"+row.Path] = true
		if !validFileMonitorPHPScan(row.moduleChange) {
			return errors.New("PHP 变更检测记录无效")
		}
		before, after := fileMonitorHistoryDigest(row.Before), fileMonitorHistoryDigest(row.After)
		switch row.Kind {
		case "created":
			if row.Before != "" || !after {
				return errors.New("新增文件摘要无效")
			}
		case "deleted":
			if !before || row.After != "" {
				return errors.New("删除文件摘要无效")
			}
		case "modified":
			if !before || !after || row.Before == row.After {
				return errors.New("修改文件摘要无效")
			}
		case "permission":
			if !before || !after || row.Before != row.After {
				return errors.New("权限变化文件摘要无效")
			}
		default:
			return errors.New("文件变化类型未知")
		}
	}
	return nil
}

// Copy only trusted integrity comparison output. Never persist arbitrary result
// maps, submitted inputs, file contents, passwords or remote credentials.
func fileMonitorDetailFromResult(id string, event moduleEvent, result any) (*fileMonitorHistoryDetail, error) {
	if id != "file-monitor" || event.Action != "check" || event.Outcome != "succeeded" {
		return nil, nil
	}
	value, ok := result.(map[string]any)
	if !ok {
		return nil, nil
	}
	sites, ok := value["sites"].([]any)
	if !ok {
		return nil, nil
	}
	d := fileMonitorHistoryDetail{Format: 1, EventID: event.ID, Time: event.Time, Rows: []fileMonitorHistoryChange{}}
	budget := fileMonitorDetailBytes - 4096
	for _, item := range sites {
		row, ok := item.(map[string]any)
		if !ok {
			return nil, errors.New("文件监控核查结果结构无效")
		}
		site, siteOK := row["site_id"].(string)
		verified, _ := row["signature_verified"].(bool)
		changes, changesOK := row["changes"].([]moduleChange)
		count, countOK := row["changes_count"].(int)
		if !siteOK || !core.ValidID(site) || !verified || !changesOK || !countOK || count < len(changes) || count < 0 || count > 10000 {
			return nil, errors.New("文件监控核查结果未完整验证")
		}
		d.Total += count
		for _, change := range changes {
			candidate := fileMonitorHistoryChange{SiteID: site, moduleChange: change}
			raw, err := json.Marshal(candidate)
			if err != nil {
				return nil, err
			}
			if len(d.Rows) >= fileMonitorDetailChanges || len(raw) > budget {
				continue
			}
			budget -= len(raw)
			d.Rows = append(d.Rows, candidate)
		}
	}
	d.Limited = len(d.Rows) != d.Total
	if err := validateFileMonitorHistoryDetail(d, event); err != nil {
		return nil, err
	}
	return &d, nil
}
func saveFileMonitorHistoryDetail(ctx context.Context, tx *sql.Tx, event moduleEvent, detail fileMonitorHistoryDetail) error {
	if err := validateFileMonitorHistoryDetail(detail, event); err != nil {
		return err
	}
	raw, err := json.Marshal(detail)
	if err != nil || len(raw) > fileMonitorDetailBytes {
		return errors.New("文件监控明细超过容量")
	}
	summary, err := json.Marshal(event)
	if err != nil {
		return err
	}
	if _, err = tx.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS file_monitor_details(seq INTEGER PRIMARY KEY,event_id TEXT NOT NULL UNIQUE,summary_sha TEXT NOT NULL,detail_sha TEXT NOT NULL,payload TEXT NOT NULL)`); err != nil {
		return err
	}
	var seq int64
	var original string
	if err = tx.QueryRowContext(ctx, `SELECT seq,payload FROM module_events WHERE event_id=?`, event.ID).Scan(&seq, &original); err != nil {
		return err
	}
	if original != string(summary) {
		return errors.New("原历史摘要发生变化，未关联新明细")
	}
	if _, err = tx.ExecContext(ctx, `INSERT INTO metadata(key,value) VALUES('file-monitor-detail-first-sequence',?) ON CONFLICT(key) DO NOTHING`, seq); err != nil {
		return err
	}
	if _, err = tx.ExecContext(ctx, `INSERT INTO file_monitor_details VALUES(?,?,?,?,?)`, seq, event.ID, fileMonitorHistorySHA(summary), fileMonitorHistorySHA(raw), string(raw)); err != nil {
		return err
	}
	// Remove only newly generated detail rows at write time. The original summary
	// ledger and legacy JSON ring keep their existing retention policy.
	if _, err = tx.ExecContext(ctx, `DELETE FROM file_monitor_details WHERE seq NOT IN(SELECT seq FROM module_events)`); err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `DELETE FROM file_monitor_details WHERE seq IN(SELECT seq FROM(SELECT seq,SUM(length(CAST(payload AS BLOB))) OVER(ORDER BY seq DESC) AS used,ROW_NUMBER() OVER(ORDER BY seq DESC) AS n FROM file_monitor_details) WHERE used>? OR n>?)`, fileMonitorDetailBudget, fileMonitorDetailRows)
	return err
}
func (s *Service) fileMonitorHistoryDetail(eventID string) (any, error) {
	if !core.ValidID(eventID) {
		return nil, errors.New("文件监控历史标识无效")
	}
	if _, err := s.moduleInstalledRecord("file-monitor"); err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, errors.New("安装记录无法核对，未读取或修改原历史")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	db, directory, pinned, before, err := s.openModuleLedgerReadOnly(ctx, "file-monitor")
	if errors.Is(err, os.ErrNotExist) {
		events := []moduleEvent{}
		if err = s.moduleRetrospectiveRecord("file-monitor", "history.json", &events); err != nil {
			return nil, err
		}
		for _, event := range events {
			if event.ID == eventID {
				if err = validateModuleLedgerEvent(event); err != nil {
					return nil, err
				}
				return fileMonitorDetailResponse(event, "legacy", nil), nil
			}
		}
		return nil, errors.New("原历史记录不存在")
	}
	if err != nil {
		return nil, err
	}
	defer directory.Close()
	defer pinned.Close()
	defer db.Close()
	tx, err := db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	var seq int64
	var summary string
	if err = tx.QueryRowContext(ctx, `SELECT seq,payload FROM module_events WHERE event_id=?`, eventID).Scan(&seq, &summary); err != nil {
		return nil, errors.New("原历史记录不存在或无法读取")
	}
	var event moduleEvent
	if len(summary) > 4096 || decodeModuleRetrospectiveJSON([]byte("["+summary+"]"), &[]moduleEvent{}, true) != nil || json.Unmarshal([]byte(summary), &event) != nil || validateModuleLedgerEvent(event) != nil || event.ID != eventID {
		return nil, errors.New("原历史摘要无法核对")
	}
	state := "legacy"
	var detail *fileMonitorHistoryDetail
	var table int
	if err = tx.QueryRowContext(ctx, `SELECT count(*) FROM sqlite_master WHERE type='table' AND name='file_monitor_details'`).Scan(&table); err != nil {
		return nil, err
	}
	if table == 0 {
		var markers int
		if err = tx.QueryRowContext(ctx, `SELECT count(*) FROM metadata WHERE key='file-monitor-detail-first-sequence'`).Scan(&markers); err != nil || markers != 0 {
			return nil, errors.New("历史明细表缺失，未将异常当作旧版记录")
		}
	}
	if table == 1 {
		var first int64
		if err = tx.QueryRowContext(ctx, `SELECT CAST(value AS INTEGER) FROM metadata WHERE key='file-monitor-detail-first-sequence'`).Scan(&first); err != nil || first < 1 {
			return nil, errors.New("历史明细保留起点无法核对")
		}
		var summarySHA, detailSHA, raw string
		err = tx.QueryRowContext(ctx, `SELECT summary_sha,detail_sha,payload FROM file_monitor_details WHERE event_id=? AND seq=?`, eventID, seq).Scan(&summarySHA, &detailSHA, &raw)
		if errors.Is(err, sql.ErrNoRows) {
			if seq >= first && event.Action == "check" && event.Outcome == "succeeded" {
				state = "expired"
			}
		} else if err != nil {
			return nil, err
		} else {
			if summarySHA != fileMonitorHistorySHA([]byte(summary)) || !fileMonitorHistoryDigest(detailSHA) || detailSHA != fileMonitorHistorySHA([]byte(raw)) || len(raw) > fileMonitorDetailBytes {
				return nil, errors.New("历史明细与原摘要不匹配")
			}
			// Only canonical writer output is accepted: duplicate/unknown fields,
			// case aliases, trailing values and noncanonical encodings cannot survive.
			detail = &fileMonitorHistoryDetail{}
			d := json.NewDecoder(strings.NewReader(raw))
			d.DisallowUnknownFields()
			if err = d.Decode(detail); err != nil {
				return nil, errors.New("历史明细格式损坏")
			}
			canonical, err := json.Marshal(detail)
			if err != nil || !bytes.Equal(canonical, []byte(raw)) || validateFileMonitorHistoryDetail(*detail, event) != nil {
				return nil, errors.New("历史明细内容无法核对")
			}
			state = "available"
		}
	}
	if err = tx.Commit(); err != nil {
		return nil, err
	}
	if !moduleLedgerReadUnchanged(directory, pinned, before) {
		return nil, errors.New("历史读取期间发生变化，未返回混合结果")
	}
	return fileMonitorDetailResponse(event, state, detail), nil
}
func fileMonitorDetailResponse(event moduleEvent, state string, detail *fileMonitorHistoryDetail) map[string]any {
	return map[string]any{"event": event, "state": state, "detail": detail, "read_only": true, "detail_row_limit": fileMonitorDetailChanges, "detail_retained_bytes": fileMonitorDetailBudget, "detail_retained_records": fileMonitorDetailRows, "scope": "相对已签名基线的核查结果；不是逐个内核事件。最多保留每次200项、256KiB明细；较早明细超过32MiB或8192条时淘汰，原执行摘要按原策略保留。"}
}
func (s *Service) fileMonitorHistoryDetailRoutes(m *http.ServeMux) {
	m.HandleFunc("GET /v1/app-modules/file-monitor/history/{event}", func(w http.ResponseWriter, r *http.Request) {
		if !core.ValidID(r.PathValue("event")) || r.URL.RawQuery != "" {
			respond(w, 400, map[string]string{"error": "历史标识无效"})
			return
		}
		s.mu.Lock()
		defer s.mu.Unlock()
		out, err := s.fileMonitorHistoryDetail(r.PathValue("event"))
		if err != nil {
			respond(w, 409, map[string]string{"error": err.Error()})
			return
		}
		respond(w, 200, out)
	})
}
