//go:build linux

package executor

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"time"

	"golang.org/x/sys/unix"
	"local/panel/internal/core"
)

type recoveredNativeLogGroup struct {
	ID             string             `json:"id"`
	CapturedAt     string             `json:"captured_at"`
	ControlSHA256  string             `json:"control_sha256"`
	EngineJobID    string             `json:"engine_job_id"`
	Revision       int64              `json:"revision"`
	PlainBytes     int64              `json:"plain_bytes"`
	Snapshots      []recoveredLogView `json:"snapshots"`
	FullSHAReadNow bool               `json:"full_sha_verified_now"`
}

type recoveredLogView struct {
	ID         string `json:"id"`
	Kind       string `json:"kind"`
	CapturedAt string `json:"captured_at"`
	Bytes      int64  `json:"bytes"`
	SHA256     string `json:"sha256"`
}

func (s *Service) readRecoveredNativeLogGroup(ctx context.Context, id string, full bool) (*os.Root, wafNativeLogRecoveryJournal, wafNativeLogManifest, error) {
	var j wafNativeLogRecoveryJournal
	var m wafNativeLogManifest
	if !wafLogDigestValid(id) {
		return nil, j, m, errors.New("恢复历史标识无效")
	}
	parent, err := nativeRecoveryDirectory(s.systemPath(wafRecoveredLogRoot), 0700)
	if err != nil {
		return nil, j, m, err
	}
	pid, err := nativeLogDirectoryIdentity(parent)
	parent.Close()
	if err != nil {
		return nil, j, m, err
	}
	directory := filepath.Join(s.systemPath(wafRecoveredLogRoot), id)
	f, err := nativeRecoveryDirectory(directory, 0700)
	if err != nil {
		return nil, j, m, err
	}
	did, err := nativeLogDirectoryIdentity(f)
	f.Close()
	if err != nil {
		return nil, j, m, err
	}
	root, err := os.OpenRoot(directory)
	if err != nil {
		return nil, j, m, err
	}
	fail := func(e error) (*os.Root, wafNativeLogRecoveryJournal, wafNativeLogManifest, error) {
		root.Close()
		return nil, j, m, e
	}
	j, err = nativeLogReadJournal(root, "native-log-recovery.json")
	if err != nil {
		return fail(err)
	}
	if j.Phase != "complete" || !j.Report.HistoryRestored || j.Report.TargetCurrentLogReplaced || j.Report.WholeMachineRestored || j.Report.CipherSHA256 != id || j.TargetParent != pid || j.StageIdentity != did {
		return fail(errors.New("恢复历史发布回执或目录身份异常"))
	}
	v := verifiedSystemBundle{digest: j.Report.ControlSHA256, files: map[string][]byte{"etc/panel/security-apps/nginx-waf.json": j.SourcePolicy}}
	raw, err := verifyNativeLogStage(ctx, root, v, j.Report, &j, full)
	if err != nil || !bytes.Equal(raw, j.SourceManifest) {
		return fail(errors.New("恢复历史清单或内容变化，未当成空记录"))
	}
	m, _, err = decodeWAFNativeLogManifest(raw, v)
	if err != nil {
		return fail(err)
	}
	return root, j, m, nil
}

func (s *Service) recoveredNativeLogGroups(ctx context.Context) ([]recoveredNativeLogGroup, error) {
	out := []recoveredNativeLogGroup{}
	parent, err := nativeRecoveryDirectory(s.systemPath(wafRecoveredLogRoot), 0700)
	if errors.Is(err, os.ErrNotExist) {
		return out, nil
	}
	if err != nil {
		return out, err
	}
	defer parent.Close()
	entries, err := parent.ReadDir(-1)
	if err != nil || len(entries) > wafRecoveredLogLimit {
		return nil, errors.New("恢复历史目录不可读取或数量超限")
	}
	for _, entry := range entries {
		if err = ctx.Err(); err != nil {
			return nil, err
		}
		if !wafLogDigestValid(entry.Name()) || !entry.IsDir() || entry.Type()&os.ModeSymlink != 0 {
			return nil, errors.New("恢复历史存在未知条目，未接管")
		}
		root, j, m, e := s.readRecoveredNativeLogGroup(ctx, entry.Name(), false)
		if e != nil {
			return nil, e
		}
		root.Close()
		view := recoveredNativeLogGroup{ID: entry.Name(), CapturedAt: m.CreatedAt, ControlSHA256: m.ControlSHA256, EngineJobID: m.EngineJobID, Revision: m.Revision, PlainBytes: j.Report.PlainBytes, Snapshots: []recoveredLogView{}}
		for _, member := range m.Members {
			snapshot := recoveredLogView{ID: "current", Kind: "source_current_snapshot", CapturedAt: m.CreatedAt, Bytes: member.Bytes, SHA256: member.SHA256}
			if member.Archive != nil {
				snapshot.ID = member.Archive.ID
				snapshot.Kind = "source_completed_archive"
				snapshot.CapturedAt = member.Archive.CapturedAt
			}
			view.Snapshots = append(view.Snapshots, snapshot)
		}
		out = append(out, view)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].CapturedAt == out[j].CapturedAt {
			return out[i].ID > out[j].ID
		}
		return out[i].CapturedAt > out[j].CapturedAt
	})
	return out, nil
}

func (s *Service) readRecoveredNativeLogSnapshot(ctx context.Context, group, id string) (map[string]any, error) {
	if id != "current" && !core.ValidID(id) {
		return nil, errors.New("历史快照标识无效")
	}
	root, j, m, err := s.readRecoveredNativeLogGroup(ctx, group, false)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	var selected *wafNativeLogMember
	for i := range m.Members {
		entry := &m.Members[i]
		if id == "current" && entry.Path == "current.log" || entry.Archive != nil && entry.Archive.ID == id {
			selected = entry
			break
		}
	}
	if selected == nil {
		return nil, errors.New("历史快照不存在于认证来源清单")
	}
	f, err := openRootPathNoLinks(root, selected.Path, os.O_RDONLY|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	verify := func() error {
		return nativeLogCopyAt(ctx, f, io.Discard, *selected, func(st *unix.Stat_t) error {
			check, e := openRootPathNoLinks(root, selected.Path, os.O_RDONLY|unix.O_NONBLOCK, 0)
			if e != nil {
				return e
			}
			defer check.Close()
			return unix.Fstat(int(check.Fd()), st)
		})
	}
	if err = verify(); err != nil {
		return nil, err
	}
	page, err := readWAFBodyEventsFile(f, false)
	if err != nil {
		return nil, err
	}
	if err = verify(); err != nil {
		return nil, err
	}
	return map[string]any{"group_id": group, "control_sha256": j.Report.ControlSHA256, "policy_revision": j.Report.Revision, "snapshot": selected, "metadata": page, "selected_snapshot_digest_verified": true, "export_contract": "numeric_only_recent_4MiB_5000_rules_from_independent_source_snapshot", "current_log_replaced": false}, nil
}

func (s *Service) recoveredNativeLogRoutes(m *http.ServeMux) {
	m.HandleFunc("GET /v1/software/nginx-waf/body-log/recovered", func(w http.ResponseWriter, r *http.Request) {
		if len(r.URL.Query()) != 0 {
			respond(w, 400, map[string]string{"error": "恢复历史不接受自定义查询参数"})
			return
		}
		lock, err := s.lockWAFObservation()
		if err != nil {
			respond(w, 503, map[string]string{"error": err.Error()})
			return
		}
		defer lock.Close()
		ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
		defer cancel()
		groups, err := s.recoveredNativeLogGroups(ctx)
		if err != nil {
			respond(w, 409, map[string]string{"error": err.Error()})
			return
		}
		respond(w, 200, map[string]any{"groups": groups, "limit": wafRecoveredLogLimit, "inventory_contract": "registered_source_metadata_and_file_identities; full_selected_log_digest_verified_when_opened", "counting_contract": "independent_source_snapshots_may_overlap_never_summed_as_traffic"})
	})
	m.HandleFunc("GET /v1/software/nginx-waf/body-log/recovered/{group}/{snapshot}", func(w http.ResponseWriter, r *http.Request) {
		if len(r.URL.Query()) != 0 {
			respond(w, 400, map[string]string{"error": "恢复历史不接受自定义路径或参数"})
			return
		}
		lock, err := s.lockWAFObservation()
		if err != nil {
			respond(w, 503, map[string]string{"error": err.Error()})
			return
		}
		defer lock.Close()
		ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
		defer cancel()
		out, err := s.readRecoveredNativeLogSnapshot(ctx, r.PathValue("group"), r.PathValue("snapshot"))
		if err != nil {
			respond(w, 409, map[string]string{"error": err.Error()})
			return
		}
		respond(w, 200, out)
	})
}
