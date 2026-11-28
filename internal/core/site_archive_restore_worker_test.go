package core

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"reflect"
	"strings"
	"testing"
)

func archiveWorkerReply(t *testing.T, code int, v any) *http.Response {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return &http.Response{StatusCode: code, Body: io.NopCloser(strings.NewReader(string(b)))}
}

func archiveWorkerProtectedRecords(t *testing.T, s *Store) string {
	t.Helper()
	var all strings.Builder
	for _, query := range []string{
		`SELECT id,name,slug,domain,php_version_id,runtime_instance_id,settings_json,settings_revision,created_at FROM sites ORDER BY id`,
		`SELECT * FROM site_archives ORDER BY site_id`, `SELECT * FROM site_domains ORDER BY domain`, `SELECT id,payload FROM jobs ORDER BY id`, `SELECT * FROM site_apply_acknowledgements ORDER BY attempt_id`,
	} {
		rows, err := s.DB.Query(query)
		if err != nil {
			t.Fatal(err)
		}
		cols, err := rows.Columns()
		if err != nil {
			t.Fatal(err)
		}
		for rows.Next() {
			values := make([]any, len(cols))
			args := make([]any, len(cols))
			for i := range values {
				args[i] = &values[i]
			}
			if err = rows.Scan(args...); err != nil {
				t.Fatal(err)
			}
			b, _ := json.Marshal(values)
			all.Write(b)
		}
		if err = errors.Join(rows.Err(), rows.Close()); err != nil {
			t.Fatal(err)
		}
	}
	return Hash(all.String())
}

func TestArchiveRestoreWorkerUsesOnlyFrozenRestoreAndCommitsProvenOutcome(t *testing.T) {
	for _, outcome := range []string{"static", "stopped", "php", "compensated", "unproven", "wrong-digest", "invalid-success"} {
		t.Run(outcome, func(t *testing.T) {
			s := testStore(t)
			php := ""
			if outcome == "php" {
				php = "php-8.4.25"
			}
			p := archiveReservationFixture(t, s, php)
			if outcome == "stopped" {
				p.Site.Status = "stopped"
				p.Evidence.OriginalEnabled = false
			}
			j, in := reserveArchive(t, s, p)
			v := archiveReservationReceipt(in, in.Site.Status, "succeeded", "", false)
			if outcome == "compensated" {
				v = archiveReservationReceipt(in, "archived", "failed", "verified compensation", true)
			}
			if outcome == "unproven" {
				v = archiveReservationReceipt(in, "needs_attention", "needs_attention", "foreign file blocks verification", false)
			}
			if outcome == "wrong-digest" {
				v.RequestSHA = Hash("foreign input")
			}
			if outcome == "invalid-success" {
				v.Result.Restored = true
			}
			calls := 0
			ex := &ExecutorClient{Client: &http.Client{Transport: scheduleRoundTripFunc(func(r *http.Request) (*http.Response, error) {
				calls++
				if r.Method != "POST" || r.URL.Path != "/v1/site-apply-operations" {
					t.Error("restore used a different operation", r.Method, r.URL.Path)
				}
				var got ApplyRequest
				if err := json.NewDecoder(r.Body).Decode(&got); err != nil || !reflect.DeepEqual(got, in) {
					t.Error("frozen restore replaced", got, err)
				}
				return archiveWorkerReply(t, 202, v), nil
			})}}
			runArchiveRestoreJob(context.Background(), s, ex, j)
			if calls != 1 {
				t.Fatal("restore replayed or skipped", calls)
			}
			got, err := s.Job(j.ID)
			if err != nil {
				t.Fatal(err)
			}
			frozen, err := s.frozenSiteApply(j.ID)
			if err != nil || !reflect.DeepEqual(frozen, in) {
				t.Fatal("worker rewrote frozen input", frozen, err)
			}
			switch outcome {
			case "unproven", "wrong-digest", "invalid-success":
				if got.State != "needs_attention" || got.Error == "" {
					t.Fatal(got)
				}
				assertArchiveReservation(t, s, got, in, "needs_attention")
				if a, b := ackCounts(t, s); a != 0 || b != 0 {
					t.Fatal("unproved outcome created ACK", a, b)
				}
			case "compensated":
				var status string
				if err = s.DB.QueryRow(`SELECT status FROM sites WHERE id=?`, j.SiteID).Scan(&status); err != nil || status != "archived" || got.State != "failed" {
					t.Fatal(status, got, err)
				}
				if a, b := ackCounts(t, s); a != 1 || b != 0 {
					t.Fatal(a, b)
				}
			default:
				live, err := s.Site(j.SiteID)
				if err != nil || live.Status != in.Site.Status || live.PHPVersionID != in.Site.PHPVersionID || !reflect.DeepEqual(live.Settings, in.Site.Settings) || got.State != "succeeded" {
					t.Fatal(live, got, err)
				}
				if a, b := ackCounts(t, s); a != 1 || b != 0 {
					t.Fatal(a, b)
				}
			}
		})
	}
}

func TestArchiveRestoreWorkerDamagedClaimCannotReachExecutorOrReleaseResources(t *testing.T) {
	for _, damage := range []string{"frozen-intent", "missing-alias", "settings", "archive-identity"} {
		t.Run(damage, func(t *testing.T) {
			s := testStore(t)
			p := archiveReservationFixture(t, s, "")
			j, _ := reserveArchive(t, s, p)
			var err error
			switch damage {
			case "frozen-intent":
				_, err = s.DB.Exec(`UPDATE jobs SET payload=json_set(payload,'$.root_apply_request.archive_restore.snapshot_sha256','invalid') WHERE id=?`, j.ID)
			case "missing-alias":
				_, err = s.DB.Exec(`DELETE FROM site_domains WHERE site_id=? AND domain='alias-two.localhost'`, j.SiteID)
			case "settings":
				_, err = s.DB.Exec(`UPDATE sites SET settings_revision=settings_revision+1 WHERE id=?`, j.SiteID)
			case "archive-identity":
				_, err = s.DB.Exec(`UPDATE site_archives SET original_slug='foreign' WHERE site_id=?`, j.SiteID)
			}
			if err != nil {
				t.Fatal(err)
			}
			j, err = s.Job(j.ID)
			if err != nil {
				t.Fatal(err)
			}
			before := archiveWorkerProtectedRecords(t, s)
			ex := &ExecutorClient{Client: &http.Client{Transport: scheduleRoundTripFunc(func(r *http.Request) (*http.Response, error) {
				t.Error("damaged restore sent to Root")
				return nil, errors.New("unexpected")
			})}}
			runArchiveRestoreJob(context.Background(), s, ex, j)
			if before != archiveWorkerProtectedRecords(t, s) {
				t.Fatal("damaged reservation or old evidence changed")
			}
			got, err := s.Job(j.ID)
			if err != nil || got.State != "needs_attention" || got.Error == "" {
				t.Fatal("invalid job still displayed running", got, err)
			}
		})
	}
}

func TestArchiveRestoreWorkerCancellationRetainsSameAttemptForCoreRecovery(t *testing.T) {
	s := testStore(t)
	p := archiveReservationFixture(t, s, "")
	j, in := reserveArchive(t, s, p)
	ctx, cancel := context.WithCancel(context.Background())
	ex := &ExecutorClient{Client: &http.Client{Transport: scheduleRoundTripFunc(func(r *http.Request) (*http.Response, error) { cancel(); return nil, ctx.Err() })}}
	before := reservationFingerprint(t, s)
	runArchiveRestoreJob(ctx, s, ex, j)
	if before != reservationFingerprint(t, s) {
		t.Fatal("cancellation changed original reservation")
	}
	if err := s.Recover(); err != nil {
		t.Fatal(err)
	}
	claimed, err := s.NextJob()
	if err != nil || claimed.ID != j.ID {
		t.Fatal(claimed, err)
	}
	frozen, err := s.frozenSiteApply(j.ID)
	if err != nil || !reflect.DeepEqual(frozen, in) {
		t.Fatal("Core restart regenerated attempt", frozen, err)
	}
}

func TestArchiveRestoreExplicitRecoveryUsesOriginalAttemptAndFailedArchiveStatus(t *testing.T) {
	s := testStore(t)
	p := archiveReservationFixture(t, s, "php-8.4.25")
	j, in := reserveArchive(t, s, p)
	if err := s.Finish(j, "needs_attention", "Root process interrupted", nil); err != nil {
		t.Fatal(err)
	}
	j, err := s.Job(j.ID)
	if err != nil {
		t.Fatal(err)
	}
	v := archiveReservationReceipt(in, "needs_attention", "needs_attention", "Root process interrupted", false)
	v.CanRecover = true
	calls := []string{}
	ex := &ExecutorClient{Client: &http.Client{Transport: scheduleRoundTripFunc(func(r *http.Request) (*http.Response, error) {
		calls = append(calls, r.Method+" "+r.URL.Path)
		if r.Method == "POST" {
			if r.URL.Path != "/v1/site-apply-operations/"+in.AttemptID+"/recover" {
				t.Error("recovery became a new publication", r.URL.Path)
			}
			var raw map[string]string
			if err := json.NewDecoder(r.Body).Decode(&raw); err != nil || raw["job_id"] != j.ID || !ValidID(raw["recovery_id"]) {
				t.Error(raw, err)
			}
			v = archiveReservationReceipt(in, "archived", "failed", "verified original archive", true)
			v.RecoveryID = raw["recovery_id"]
		}
		return archiveWorkerReply(t, 200, v), nil
	})}}
	a := &Server{Store: s, Executor: ex}
	status, err := a.siteRecoveryStatus(context.Background(), j)
	if err != nil || !status.Required || !status.CanRecover {
		t.Fatal(status, err)
	}
	if _, err = s.QueueSiteRecovery(j, "admin"); err != nil {
		t.Fatal(err)
	}
	claimed, err := s.NextJob()
	if err != nil || claimed.ID != j.ID {
		t.Fatal(claimed, err)
	}
	runArchiveRestoreJob(context.Background(), s, ex, claimed)
	result, err := s.Job(j.ID)
	if err != nil || result.State != "failed" || result.Error != "verified original archive" {
		t.Fatal(result, err)
	}
	if a, b := ackCounts(t, s); a != 1 || b != 0 {
		t.Fatal(a, b)
	}
	if len(calls) != 3 || calls[2] != "POST /v1/site-apply-operations/"+in.AttemptID+"/recover" {
		t.Fatal(calls)
	}
	frozen, err := s.frozenSiteApply(j.ID)
	if err != nil || !reflect.DeepEqual(frozen, in) {
		t.Fatal(frozen, err)
	}
	status, err = a.siteRecoveryStatus(context.Background(), result)
	if err != nil || status.CanRecover {
		t.Fatal("archived old restore is recoverable", status, err)
	}
}
