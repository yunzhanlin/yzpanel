package executor

import (
	"bytes"
	"encoding/json"
	"local/panel/internal/core"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

func TestArchiveRestoreExecutionRemainsClosedAndCannotAttachToNormalApply(t *testing.T) {
	for _, kind := range []string{"ordinary_with_intent", "archive_with_intent", "unsupported_restore"} {
		t.Run(kind, func(t *testing.T) {
			s := New(Config{StateDir: t.TempDir()})
			s.siteApplyQueueStarted = true
			s.siteApplyQueueWake = make(chan struct{}, 1)
			in := siteApplyInput()
			in.ArchiveRestore = &core.ArchiveRestoreIntent{Source: "manifest", SnapshotSHA: core.Hash("source"), SourceJobID: core.ID(), SourceAttempt: core.ID()}
			if kind == "archive_with_intent" {
				in.Operation = "archive"
			}
			if kind == "unsupported_restore" {
				in.Operation = "restore_archive"
			}
			m := http.NewServeMux()
			s.siteApplyOperationRoutes(m)
			b, _ := json.Marshal(in)
			w := httptest.NewRecorder()
			m.ServeHTTP(w, httptest.NewRequest("POST", "/v1/site-apply-operations", bytes.NewReader(b)))
			if w.Code < 400 || w.Code >= 500 {
				t.Fatal("closed restore admitted", w.Code, w.Body.String())
			}
			items, err := os.ReadDir(s.Config.StateDir)
			if err != nil || len(items) != 0 {
				t.Fatal("rejection touched Root files", items, err)
			}
		})
	}
}

func TestArchiveRestoreIntentOnHistoricalNormalReceiptFailsClosed(t *testing.T) {
	s, v, _ := rootACKFixture(t)
	v.Request.ArchiveRestore = &core.ArchiveRestoreIntent{Source: "manifest"}
	v.RequestSHA = siteApplyHash(v.Request)
	if err := s.saveSiteApply(v); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(filepath.Join(s.siteApplyDir(), v.ID+".json"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err = readSiteApplyRecords(s.siteApplyDir()); err == nil {
		t.Fatal("historical normal apply with restore intent admitted")
	}
	after, err := os.ReadFile(filepath.Join(s.siteApplyDir(), v.ID+".json"))
	if err != nil || !bytes.Equal(before, after) {
		t.Fatal("invalid receipt modified", err)
	}
}
