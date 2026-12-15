//go:build linux

package executor

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"golang.org/x/sys/unix"
	"local/panel/internal/core"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func kernelRows(t *testing.T, s *Service, site string) []fileMonitorKernelBatch {
	t.Helper()
	out, err := s.readFileMonitorKernel(core.AppModuleInput{SiteID: site}, core.FileMonitorEventSnapshot{})
	if err != nil {
		t.Fatal(err)
	}
	return out.(map[string]any)["batches"].([]fileMonitorKernelBatch)
}
func kernelRowFound(rows []fileMonitorKernelBatch, path, kind string) bool {
	for _, b := range rows {
		for _, e := range b.Events {
			if e.Path == path && e.Kind == kind {
				return true
			}
		}
	}
	return false
}
func TestFileMonitorKernelActualTransientCreateDeleteRenameAndExcludes(t *testing.T) {
	s, site, _ := appReliabilityFixture(t)
	public := filepath.Join(s.Config.SitesDir, site, "public")
	if err := os.Mkdir(filepath.Join(public, "excluded"), 0700); err != nil {
		t.Fatal(err)
	}
	fixtureWrite(t, s, site, "rename-source.txt", "owned rename data")
	realtimeBaseline(t, s, "file-monitor", site, false, []string{"excluded"})
	realtimeWorker(t, s)
	realtimeReady(t, s, "file-monitor", site, 1)
	fixtureWrite(t, s, site, "short-lived.txt", "owned short-lived data")
	if err := os.Remove(filepath.Join(public, "short-lived.txt")); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(filepath.Join(public, "rename-source.txt"), filepath.Join(public, "rename-target.txt")); err != nil {
		t.Fatal(err)
	}
	fixtureWrite(t, s, site, "excluded/ignore.txt", "excluded data")
	realtimeEventually(t, "transient lifecycle and rename metadata persisted", func() bool {
		s.mu.Lock()
		defer s.mu.Unlock()
		out, err := s.readFileMonitorKernel(core.AppModuleInput{SiteID: site}, core.FileMonitorEventSnapshot{})
		if err != nil {
			return false
		}
		rows := out.(map[string]any)["batches"].([]fileMonitorKernelBatch)
		return kernelRowFound(rows, "short-lived.txt", "created") && kernelRowFound(rows, "short-lived.txt", "deleted") && kernelRowFound(rows, "rename-source.txt", "moved-from") && kernelRowFound(rows, "rename-target.txt", "moved-to")
	})
	s.mu.Lock()
	rows := kernelRows(t, s, site)
	s.mu.Unlock()
	var from, to uint32
	for _, b := range rows {
		for _, e := range b.Events {
			if strings.HasPrefix(e.Path, "excluded/") {
				t.Fatal("excluded path retained", e)
			}
			if e.Kind == "moved-from" {
				from = e.Cookie
			}
			if e.Kind == "moved-to" {
				to = e.Cookie
			}
		}
	}
	if from == 0 || from != to {
		t.Fatal("rename lost actual kernel cookie", from, to)
	}
	if fixtureRead(t, s, site, "rename-target.txt") != "owned rename data" {
		t.Fatal("event recorder modified data")
	}
	raw, err := os.ReadFile(filepath.Join(s.moduleDir("file-monitor"), "history.sqlite"))
	if err != nil || strings.Contains(string(raw), "owned short-lived data") || strings.Contains(string(raw), "owned rename data") {
		t.Fatal("event recorder persisted file contents", err)
	}
}
func kernelSyntheticEvent(wd int, mask, cookie uint32, name string) []byte {
	n := ((len(name) + 1 + 3) / 4) * 4
	raw := make([]byte, 16+n)
	binary.NativeEndian.PutUint32(raw, uint32(wd))
	binary.NativeEndian.PutUint32(raw[4:], mask)
	binary.NativeEndian.PutUint32(raw[8:], cookie)
	binary.NativeEndian.PutUint32(raw[12:], uint32(n))
	copy(raw[16:], name)
	return raw
}
func TestFileMonitorKernelNamesAreOnlyBoundedMetadataAndNeverActions(t *testing.T) {
	s, site, _ := appReliabilityFixture(t)
	realtimeBaseline(t, s, "file-monitor", site, false, nil)
	root, err := os.Stat(filepath.Join(s.Config.SitesDir, site, "public"))
	if err != nil {
		t.Fatal(err)
	}
	policy := realtimePolicy(t, s, "file-monitor", site)
	state := &integrityWatchSite{Root: root, Plans: []integrityWatchPlan{{ID: "file-monitor", Policy: policy}}, Watches: map[int]bool{7: true}, WatchPaths: map[int]string{7: "."}}
	w := &integrityWatcher{Service: s, FD: -1, Sites: map[string]*integrityWatchSite{site: state}, Watches: map[int]map[string]bool{7: {site: true}}, Dirty: map[string]integrityDirtySite{}}
	now := time.Now()
	for _, name := range []string{"../outside", "/absolute", "a/b", "a\\b", "bad\x00tail", string([]byte{255}), ".panel-internal"} {
		w.consume(kernelSyntheticEvent(7, unix.IN_CREATE, 0, name), now)
	}
	for i := 0; i < 300; i++ {
		w.consume(kernelSyntheticEvent(7, unix.IN_CREATE, 0, strings.Repeat("<", 200)+string(rune('a'+i%20))), now)
	}
	p := w.KernelPending[site]
	if p == nil || !p.Batch.Limited || p.Batch.Total <= len(p.Batch.Events) || len(p.Batch.Events) > 200 {
		t.Fatal("event metadata not bounded", p)
	}
	for _, e := range p.Batch.Events {
		if !core.ValidFilePath(e.Path, false) {
			t.Fatal("unsafe path retained", e)
		}
	}
	raw, err := json.Marshal(p.Batch)
	if err != nil || len(raw) > fileMonitorKernelBatchBytes {
		t.Fatal("escaped names exceeded byte budget", len(raw), err)
	}
	if err = s.saveFileMonitorKernelBatch(p.Batch); err != nil {
		t.Fatal(err)
	}
	if _, err = os.Stat(filepath.Join(s.Config.SitesDir, site, "outside")); !os.IsNotExist(err) {
		t.Fatal("event name became filesystem operation", err)
	}
}
func TestFileMonitorKernelStaleRevisionAndPausedQueueNeverWrite(t *testing.T) {
	for _, action := range []string{"pause", "watch-mode", "uninstall", "cancel"} {
		t.Run(action, func(t *testing.T) {
			s, site, _ := appReliabilityFixture(t)
			realtimeBaseline(t, s, "file-monitor", site, false, nil)
			root, _ := os.Stat(filepath.Join(s.Config.SitesDir, site, "public"))
			policy := realtimePolicy(t, s, "file-monitor", site)
			state := &integrityWatchSite{Root: root, Plans: []integrityWatchPlan{{ID: "file-monitor", Policy: policy}}, State: "active"}
			w := &integrityWatcher{Service: s, Sites: map[string]*integrityWatchSite{site: state}}
			now := time.Now()
			w.captureFileMonitorKernel(site, state, 1, []fileMonitorKernelEvent{{Path: "owned.txt", Kind: "created"}}, false, now)
			s.mu.Lock()
			var err error
			if action == "uninstall" {
				err = os.Remove(filepath.Join(s.moduleDir("file-monitor"), "installed.json"))
			} else if action != "cancel" {
				_, err = s.moduleIntegrityControl("file-monitor", action, core.AppModuleInput{SiteID: site, ExpectedRevision: policy.Revision, Realtime: false, Interval: 60})
			}
			s.mu.Unlock()
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithCancel(context.Background())
			if action == "cancel" {
				cancel()
			}
			w.flushFileMonitorKernel(ctx, now.Add(time.Second))
			cancel()
			if rows := kernelRows(t, s, site); len(rows) != 0 {
				t.Fatal("stale or paused queue wrote history", rows)
			}
		})
	}
}
func TestFileMonitorKernelLedgerReadOnlyRestartCorruptionAndMissingTable(t *testing.T) {
	for _, kind := range []string{"normal", "corrupt", "missing-table", "database-link"} {
		t.Run(kind, func(t *testing.T) {
			s, site, _ := appReliabilityFixture(t)
			batch := fileMonitorKernelBatch{Format: 1, ID: core.ID(), SiteID: site, Revision: 1, ObservedAt: core.Now(), Source: "linux-inotify", Total: 1, Events: []fileMonitorKernelEvent{{Path: "kept.txt", Kind: "deleted"}}}
			if err := s.saveFileMonitorKernelBatch(batch); err != nil {
				t.Fatal(err)
			}
			db, err := s.openModuleLedger(context.Background(), "file-monitor")
			if err != nil {
				t.Fatal(err)
			}
			if kind == "corrupt" {
				_, err = db.Exec(`UPDATE file_monitor_kernel_events SET payload='{}'`)
			}
			if kind == "missing-table" {
				_, err = db.Exec(`DROP TABLE file_monitor_kernel_events`)
			}
			db.Close()
			if err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(s.moduleDir("file-monitor"), "history.sqlite")
			if kind == "database-link" {
				if err = os.Rename(path, path+".original"); err != nil {
					t.Fatal(err)
				}
				if err = os.Symlink(path+".original", path); err != nil {
					t.Fatal(err)
				}
			}
			before, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			info, _ := os.Stat(path)
			out, readErr := New(s.Config).readFileMonitorKernel(core.AppModuleInput{SiteID: site}, core.FileMonitorEventSnapshot{})
			if kind == "normal" {
				if readErr != nil || len(out.(map[string]any)["batches"].([]fileMonitorKernelBatch)) != 1 {
					t.Fatal(out, readErr)
				}
			} else if readErr == nil {
				t.Fatal("unverified event ledger returned as clean", out)
			}
			if kind == "missing-table" {
				next := batch
				next.ID = core.ID()
				if err = s.saveFileMonitorKernelBatch(next); err == nil {
					t.Fatal("writer silently recreated missing event table")
				}
			}
			after, err := os.ReadFile(path)
			next, _ := os.Stat(path)
			if err != nil || string(before) != string(after) || info.ModTime() != next.ModTime() {
				t.Fatal("event read modified original evidence", err)
			}
		})
	}
}

func TestFileMonitorKernelByteBoundedPagingUsesReturnedCursor(t *testing.T) {
	s, site, _ := appReliabilityFixture(t)
	batch := fileMonitorKernelBatch{Format: 1, ID: core.ID(), SiteID: site, Revision: 1, ObservedAt: core.Now(), Source: "linux-inotify", Total: 200, Events: []fileMonitorKernelEvent{}}
	for i := 0; i < 200; i++ {
		batch.Events = append(batch.Events, fileMonitorKernelEvent{Path: strings.Repeat("x", 900), Kind: "created"})
	}
	if err := s.saveFileMonitorKernelBatch(batch); err != nil {
		t.Fatal(err)
	}
	db, err := s.openModuleLedger(context.Background(), "file-monitor")
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 12; i++ {
		next := batch
		next.ID = core.ID()
		raw, _ := json.Marshal(next)
		stamp, _ := time.Parse(time.RFC3339, next.ObservedAt)
		if _, err = db.Exec(`INSERT INTO file_monitor_kernel_events(event_id,created_at,site_id,payload) VALUES(?,?,?,?)`, next.ID, stamp.Unix(), site, string(raw)); err != nil {
			db.Close()
			t.Fatal(err)
		}
	}
	db.Close()
	cursor := 0
	seen := map[string]bool{}
	short := false
	for pages := 0; pages < 20; pages++ {
		out, err := s.readFileMonitorKernel(core.AppModuleInput{SiteID: site, Limit: 20, Offset: cursor}, core.FileMonitorEventSnapshot{})
		if err != nil {
			t.Fatal(err)
		}
		v := out.(map[string]any)
		rows := v["batches"].([]fileMonitorKernelBatch)
		wire, _ := json.Marshal(rows)
		if len(wire) > (1<<20)+100 {
			t.Fatal("response exceeded byte budget", len(wire))
		}
		if len(rows) < 13 && len(rows) > 0 {
			short = true
		}
		for _, b := range rows {
			if seen[b.ID] {
				t.Fatal("duplicate page event", b.ID)
			}
			seen[b.ID] = true
		}
		next := v["next_offset"].(int)
		if next != cursor+len(rows) {
			t.Fatal("cursor skipped byte-limited rows", v)
		}
		if !v["has_more"].(bool) {
			break
		}
		if next <= cursor {
			t.Fatal("pagination did not advance")
		}
		cursor = next
	}
	if len(seen) != 13 || !short {
		t.Fatal("bounded pagination lost events", len(seen), short)
	}
}
func TestFileMonitorKernelStorageBudgetKeepsOriginalSummaries(t *testing.T) {
	s, site, _ := appReliabilityFixture(t)
	if err := s.appendModuleEvent("file-monitor", "baseline", "manual", core.AppModuleInput{SiteID: site}, nil, nil); err != nil {
		t.Fatal(err)
	}
	old, err := s.moduleHistory("file-monitor", core.AppModuleInput{})
	if err != nil {
		t.Fatal(err)
	}
	original := old.(map[string]any)["history"].([]moduleEvent)[0]
	batch := fileMonitorKernelBatch{Format: 1, ID: core.ID(), SiteID: site, Revision: 1, ObservedAt: core.Now(), Source: "linux-inotify", Total: 4, Events: []fileMonitorKernelEvent{}}
	for i := 0; i < 4; i++ {
		batch.Events = append(batch.Events, fileMonitorKernelEvent{Path: strings.Repeat("x", 1000), Kind: "created"})
	}
	if err = s.saveFileMonitorKernelBatch(batch); err != nil {
		t.Fatal(err)
	}
	template := batch
	template.ID = strings.Repeat("0", 32)
	stamp, _ := time.Parse(time.RFC3339, template.ObservedAt)
	raw, _ := json.Marshal(template)
	db, err := s.openModuleLedger(context.Background(), "file-monitor")
	if err != nil {
		t.Fatal(err)
	}
	_, err = db.Exec(`WITH RECURSIVE n(x) AS(SELECT 1 UNION ALL SELECT x+1 FROM n WHERE x<8200) INSERT INTO file_monitor_kernel_events(event_id,created_at,site_id,payload) SELECT printf('%032x',x),?,?,replace(?,? ,printf('%032x',x)) FROM n`, stamp.Unix(), site, string(raw), template.ID)
	db.Close()
	if err != nil {
		t.Fatal(err)
	}
	next := batch
	next.ID = core.ID()
	if err = s.saveFileMonitorKernelBatch(next); err != nil {
		t.Fatal(err)
	}
	db, err = s.openModuleLedger(context.Background(), "file-monitor")
	if err != nil {
		t.Fatal(err)
	}
	var count, size int
	if err = db.QueryRow(`SELECT count(*),COALESCE(SUM(length(CAST(payload AS BLOB))),0) FROM file_monitor_kernel_events`).Scan(&count, &size); err != nil || count > fileMonitorKernelRecords || size > fileMonitorKernelBudget {
		db.Close()
		t.Fatal(count, size, err)
	}
	db.Close()
	after, err := s.moduleHistory("file-monitor", core.AppModuleInput{})
	if err != nil {
		t.Fatal(err)
	}
	rows := after.(map[string]any)["history"].([]moduleEvent)
	if len(rows) != 1 || rows[0] != original {
		t.Fatal("kernel event retention changed old summary", after)
	}
}

func TestFileMonitorKernelSnapshotSurvivesActualWritesAndDetectsRetention(t *testing.T) {
	s, site, _ := appReliabilityFixture(t)
	realtimeBaseline(t, s, "file-monitor", site, false, nil)
	realtimeWorker(t, s)
	realtimeReady(t, s, "file-monitor", site, 1)

	query := func(offset, snapshot string) (map[string]any, error) {
		t.Helper()
		values := url.Values{"site_id": {site}, "search": {"snapshot-probe-"}, "limit": {"1"}, "offset": {offset}}
		if snapshot != "" {
			values.Set("snapshot", snapshot)
		}
		input, selection, err := core.ParseFileMonitorEventQuery(values)
		if err != nil {
			t.Fatal(err)
		}
		s.mu.Lock()
		defer s.mu.Unlock()
		value, err := s.readFileMonitorKernel(input, selection)
		if err != nil {
			return nil, err
		}
		return value.(map[string]any), nil
	}
	only := func(page map[string]any) fileMonitorKernelBatch {
		t.Helper()
		batches := page["batches"].([]fileMonitorKernelBatch)
		if len(batches) != 1 {
			t.Fatal("expected a single recorded batch", page)
		}
		return batches[0]
	}
	writeAndRead := func(name string) {
		t.Helper()
		fixtureWrite(t, s, site, name, "owned test content")
		realtimeEventually(t, "real inotify batch for "+name, func() bool {
			s.mu.Lock()
			defer s.mu.Unlock()
			out, err := s.readFileMonitorKernel(core.AppModuleInput{SiteID: site}, core.FileMonitorEventSnapshot{})
			return err == nil && kernelRowFound(out.(map[string]any)["batches"].([]fileMonitorKernelBatch), name, "created")
		})
	}
	writeAndRead("snapshot-probe-one")
	writeAndRead("snapshot-probe-two")
	first, err := query("0", "new")
	if err != nil {
		t.Fatal(err)
	}
	firstID := only(first).ID
	token := first["snapshot"].(string)

	writeAndRead("snapshot-probe-three")
	ordinary, err := query("1", "")
	if err != nil || only(ordinary).ID != firstID {
		t.Fatal("fixture did not reproduce drifting offset pagination", err)
	}
	older, err := query("1", token)
	if err != nil || only(older).ID == firstID || !kernelRowFound([]fileMonitorKernelBatch{only(older)}, "snapshot-probe-one", "created") || older["snapshot"] != token {
		t.Fatal("snapshot skipped or repeated an older actual event", err, older)
	}
	again, err := query("0", token)
	if err != nil || only(again).ID != firstID || again["snapshot"] != token {
		t.Fatal("returning to the first snapshot page changed the observed list", err, again)
	}
	latest, err := query("0", "new")
	if err != nil || latest["snapshot"] == token || !kernelRowFound([]fileMonitorKernelBatch{only(latest)}, "snapshot-probe-three", "created") {
		t.Fatal("newly recorded actual event was unavailable from the latest page", err, latest)
	}

	// Age just the oldest owned fixture record; the next real inotify write
	// exercises the existing retention deletion, without touching another DB.
	s.mu.Lock()
	db, err := s.openModuleLedger(context.Background(), "file-monitor")
	if err == nil {
		_, err = db.Exec("UPDATE file_monitor_kernel_events SET created_at=? WHERE event_id=?", time.Now().AddDate(0, 0, -366).Unix(), only(older).ID)
		db.Close()
	}
	s.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	writeAndRead("snapshot-probe-four")
	if _, err := query("1", token); !errors.Is(err, core.ErrFileMonitorEventSnapshotExpired) {
		t.Fatal("retention shifted an already issued snapshot", err)
	}
	fresh, err := query("0", "new")
	if err != nil || !kernelRowFound([]fileMonitorKernelBatch{only(fresh)}, "snapshot-probe-four", "created") {
		t.Fatal("starting a fresh snapshot after retention failed", err)
	}
	t.Log("real inotify: reproduced the legacy repeated batch, traversed the stable snapshot, and detected retention pruning")
}

func TestFileMonitorEventSelectionLive(t *testing.T) {
	s, site, _ := appReliabilityFixture(t)
	const app = "file-monitor"
	realtimeBaseline(t, s, app, site, false, nil)
	if realtimePolicy(t, s, app, site).eventMask() != monitorAllEvents {
		t.Fatal("legacy mask")
	}
	mask := 0
	input := core.AppModuleInput{SiteID: site, Realtime: true, ExpectedRevision: 1, MonitorEventMask: &mask}
	for _, mask = range []int{-1, 0, 32} {
		if _, err := s.moduleIntegrityControl(app, "watch-mode", input); err == nil {
			t.Fatal("invalid mask accepted")
		}
	}
	mask = monitorMove | monitorDelete
	if _, err := s.moduleIntegrityControl(app, "watch-mode", input); err != nil {
		t.Fatal(err)
	}
	if _, err := s.moduleIntegrityControl(app, "watch-mode", input); err == nil {
		t.Fatal("stale revision accepted")
	}
	input.MonitorEventMask = nil
	input.ExpectedRevision = 2
	if _, err := s.moduleIntegrityControl(app, "watch-mode", input); err != nil {
		t.Fatal(err)
	}
	if realtimePolicy(t, s, app, site).eventMask() != mask {
		t.Fatal("older client reset event mask")
	}
	realtimeWorker(t, s)
	realtimeReady(t, s, app, site, 1)
	public := filepath.Join(s.Config.SitesDir, site, "public")
	fixtureWrite(t, s, site, "one.txt", "event test")
	if err := os.Rename(filepath.Join(public, "one.txt"), filepath.Join(public, "two.txt")); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(public, "two.txt")); err != nil {
		t.Fatal(err)
	}
	realtimeEventually(t, "selected events", func() bool {
		s.mu.Lock()
		defer s.mu.Unlock()
		rows := kernelRows(t, s, site)
		if kernelRowFound(rows, "one.txt", "created") || kernelRowFound(rows, "one.txt", "modified") {
			t.Fatal("excluded event recorded")
		}
		return kernelRowFound(rows, "one.txt", "moved-from") && kernelRowFound(rows, "two.txt", "moved-to") && kernelRowFound(rows, "two.txt", "deleted")
	})
}
