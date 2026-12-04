//go:build linux

package executor

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"local/panel/internal/core"
	"net/http"
	"os"
	"slices"
	"sync"
	"syscall"
	"time"
)

const wafTrafficTail = 64 << 10

func wafTrafficExecutorRoute(m *http.ServeMux) {
	var lock sync.Mutex
	var ids []string
	var previous core.WAFTrafficSample
	var measured time.Time
	m.HandleFunc("POST /v1/sites/waf-traffic", func(w http.ResponseWriter, r *http.Request) {
		var in struct {
			Sites []string `json:"site_ids"`
		}
		if !readJSON(w, r, &in) {
			return
		}
		slices.Sort(in.Sites)
		if len(in.Sites) > core.WAFTrafficSiteLimit || !validWAFSampleSites(in.Sites) {
			respond(w, 400, map[string]string{"error": "实时采样网站列表无效"})
			return
		}
		lock.Lock()
		defer lock.Unlock()
		now := time.Now()
		if now.Sub(measured) < 3*time.Second && slices.Equal(ids, in.Sites) {
			respond(w, 200, previous)
			return
		}
		sample, err := sampleWAFRequests(r.Context(), "/var/log/nginx", in.Sites, now)
		if err != nil {
			respond(w, 503, map[string]string{"error": "受管访问日志暂不可读取"})
			return
		}
		ids, previous, measured = slices.Clone(in.Sites), sample, now
		respond(w, 200, sample)
	})
}

func validWAFSampleSites(sorted []string) bool {
	for index, id := range sorted {
		if !core.ValidID(id) || (index != 0 && id == sorted[index-1]) {
			return false
		}
	}
	return true
}

func sampleWAFRequests(ctx context.Context, directory string, ids []string, now time.Time) (core.WAFTrafficSample, error) {
	end := now.UTC().Truncate(time.Second)
	out := core.WAFTrafficSample{End: end.Format(time.RFC3339), Seconds: make([]int, core.WAFTrafficWindow), Sites: len(ids)}
	if len(ids) == 0 {
		return out, nil
	}
	root, err := os.OpenRoot(directory)
	if errors.Is(err, os.ErrNotExist) {
		out.Partial = true
		return out, nil
	}
	if err != nil {
		return out, err
	}
	defer root.Close()
	scratch := make([]byte, wafTrafficTail)
	for _, id := range ids {
		if err := ctx.Err(); err != nil {
			return out, err
		}
		if !core.ValidID(id) {
			return out, errors.New("无效网站标识")
		}
		name := "panel-" + id + ".access.log"
		file, err := root.OpenFile(name, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
		if err != nil {
			out.Partial = true
			continue
		}
		covered, err := countWAFLogTail(file, scratch, end, out.Seconds)
		// The sample has no need to keep the access log open across refreshes.
		file.Close()
		if err == nil {
			out.Read++
		}
		out.Partial = out.Partial || err != nil || !covered
	}
	return out, nil
}

func countWAFLogTail(file *os.File, scratch []byte, end time.Time, counts []int) (bool, error) {
	info, err := file.Stat()
	if err != nil {
		return false, err
	}
	if err = privateLogEntry(info); err != nil {
		return false, err
	}
	offset := max(0, info.Size()-int64(len(scratch)))
	n, err := file.ReadAt(scratch[:info.Size()-offset], offset)
	if err != nil && !errors.Is(err, io.EOF) {
		return false, err
	}
	raw := scratch[:n]
	if offset != 0 {
		// Drop any partial first line. One extra line is harmless and keeps
		// coverage conservative when the offset happens to be line-aligned.
		_, raw, _ = bytes.Cut(raw, []byte{'\n'})
	}
	if info.Size()-offset != int64(n) {
		return false, errors.New("读取期间日志已截短")
	}
	begin := end.Add(-time.Duration(len(counts)) * time.Second)
	beforeWindow := false
	for len(raw) != 0 {
		line, following, complete := bytes.Cut(raw, []byte{'\n'})
		if !complete {
			return false, nil
		}
		raw = following
		var event trafficLine
		if json.Unmarshal(line, &event) != nil {
			continue
		}
		stamp, err := time.Parse(time.RFC3339Nano, event.Time)
		if err != nil {
			continue
		}
		if stamp.Before(begin) {
			beforeWindow = true
			continue
		}
		if stamp.Before(end) && event.Bytes >= 0 {
			counts[int(stamp.Sub(begin)/time.Second)]++
		}
	}
	// A newly reopened, empty or very recent file can follow rotation.
	// Only older records or an old empty file establish complete coverage.
	return beforeWindow || (offset == 0 && info.ModTime().Before(begin)), nil
}
