//go:build linux

package executor

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestRecoveryImportSlowUploadDeadlineAndOriginalResume(t *testing.T) {
	s, v := recoveryImportFixture(t)
	readFailure := make(chan error, 1)
	// First reproduce the old 10s JSON deadline on a short test clock. No bytes
	// are published or receipted until the whole chunk is present and verified.
	old := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, e := s.receiveRecoveryImport(r.Context(), v.ID, 0, v.Bytes, v.SHA256, r.Body)
		readFailure <- e
		w.WriteHeader(409)
	}))
	old.Config.ReadTimeout = 50 * time.Millisecond
	old.Config.WriteTimeout = 2 * time.Second
	old.Start()
	upload := func(url string) (int, error) {
		reader, writer := io.Pipe()
		go func() {
			defer writer.Close()
			writer.Write([]byte("abc"))
			time.Sleep(200 * time.Millisecond)
			writer.Write([]byte("defghijkl"))
		}()
		req, e := http.NewRequestWithContext(context.Background(), "POST", url, reader)
		if e != nil {
			return 0, e
		}
		req.ContentLength = v.Bytes
		req.Header.Set("Content-Type", "application/octet-stream")
		client := http.Client{Timeout: 5 * time.Second}
		resp, e := client.Do(req)
		if e != nil {
			return 0, e
		}
		defer resp.Body.Close()
		_, e = io.Copy(io.Discard, resp.Body)
		return resp.StatusCode, e
	}
	code, e := upload(old.URL)
	old.Close()
	select {
	case failure := <-readFailure:
		var timeout net.Error
		if !errors.As(failure, &timeout) || !timeout.Timeout() {
			t.Fatal("old-budget fixture did not reproduce a read timeout", code, e, failure)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("old-budget fixture handler did not finish")
	}
	current, e := s.recoveryImportStatus(v.ID)
	if e != nil || current.Received != 0 || current.State != "receiving" {
		t.Fatal("partial upload published", current, e)
	}
	// The production route must override both read and write deadlines while
	// preserving the original operation and all length/SHA checks.
	fixed := httptest.NewUnstartedServer(s.Handler())
	fixed.Config.ReadTimeout = 50 * time.Millisecond
	fixed.Config.WriteTimeout = 50 * time.Millisecond
	fixed.Start()
	defer fixed.Close()
	code, e = upload(fixed.URL + "/v1/recovery-imports/" + v.ID + "/upload?offset=0&sha256=" + v.SHA256)
	if e != nil || code != 200 {
		t.Fatal("bounded streaming route failed", code, e)
	}
	done := awaitImportVerified(t, s, v.ID)
	if done.ID != v.ID || done.Received != v.Bytes {
		t.Fatal(done)
	}
}
