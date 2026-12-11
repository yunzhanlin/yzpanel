package telemetry

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"time"

	"local/panel/internal/runtimecatalog"
)

// ReleaseVersion is set by the GitHub release build. Source builds can set it
// with -ldflags; ordinary development runs have no telemetry version.
var ReleaseVersion string

// ReleaseEndpoint is set by release packaging for the hosted collector.
var ReleaseEndpoint string

const (
	appKey            = "yzpanel"
	requestTimeout    = 4 * time.Second
	retryInterval     = time.Hour
	heartbeatInterval = 24 * time.Hour
)

var (
	uuidV4     = regexp.MustCompile(`(?i)^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)
	versionTag = regexp.MustCompile(`^v[0-9]+\.[0-9]+\.[0-9]+([.-][a-z0-9]+)*$`)
)

type Reporter struct {
	dataDir, endpoint, key, version string
	heartbeat                       bool
	client                          *http.Client
}

type report struct {
	InstanceID    string `json:"instance_id"`
	Event         string `json:"event"`
	Version       string `json:"version"`
	PrevVersion   string `json:"prev_version"`
	OS            string `json:"os"`
	OSVersion     string `json:"os_version"`
	Arch          string `json:"arch"`
	InstallMethod string `json:"install_method"`
	Timestamp     int64  `json:"timestamp"`
}

type state struct {
	InstanceID          string `json:"instance_id"`
	LastReportedVersion string `json:"last_reported_version"`
	LastHeartbeatAt     int64  `json:"last_heartbeat_at"`
}

// FromEnvironment applies the opt-out and any endpoint override for this boot.
func FromEnvironment(dataDir string) *Reporter {
	if os.Getenv("YZPANEL_NO_TELEMETRY") == "1" || len(ReleaseVersion) > 64 || !versionTag.MatchString(ReleaseVersion) {
		return nil
	}
	endpointURL, overridden := os.LookupEnv("YZPANEL_TELEMETRY_URL")
	if !overridden {
		endpointURL = ReleaseEndpoint
	}
	endpoint, err := url.Parse(endpointURL)
	if err != nil || endpoint.Scheme != "https" || endpoint.Hostname() == "" ||
		endpoint.User != nil || endpoint.ForceQuery || endpoint.RawQuery != "" || endpoint.Fragment != "" {
		return nil
	}
	key := os.Getenv("YZPANEL_TELEMETRY_KEY")
	if key == "" {
		key = appKey
	}
	return &Reporter{
		dataDir: dataDir, endpoint: endpoint.String(), key: key, version: ReleaseVersion,
		heartbeat: os.Getenv("YZPANEL_NO_TELEMETRY_HEARTBEAT") != "1",
		client: &http.Client{
			Timeout: requestTimeout,
			Transport: &http.Transport{
				Proxy:               http.ProxyFromEnvironment,
				DialContext:         (&net.Dialer{Timeout: requestTimeout}).DialContext,
				TLSHandshakeTimeout: requestTimeout,
				DisableKeepAlives:   true,
			},
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}
}

// Run is owned by the healthy panel process and uses its shutdown context.
func (r *Reporter) Run(ctx context.Context) {
	platform, osVersion, _ := strings.Cut(runtimecatalog.HostPlatform(), "-")
	if platform == "" {
		platform = runtime.GOOS
	}
	event := report{
		Version: r.version, OS: platform, OSVersion: osVersion,
		Arch: runtime.GOARCH, InstallMethod: "github_release",
	}
	timer := time.NewTimer(0)
	defer timer.Stop()
	for ctx.Err() == nil {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
		}
		delay, err := r.check(ctx, event, time.Now())
		if err != nil && ctx.Err() == nil {
			// The endpoint, response body, report and key may contain private values.
			slog.Debug("panel telemetry report deferred", "error", err.Error())
		}
		if delay == 0 {
			return
		}
		timer.Reset(delay)
	}
}

func (r *Reporter) check(ctx context.Context, event report, now time.Time) (time.Duration, error) {
	if err := ctx.Err(); err != nil {
		return 0, nil
	}
	id, err := instanceID(filepath.Join(r.dataDir, "instance.id"))
	if err != nil {
		return retryInterval, errors.New("instance ID unavailable")
	}
	path := filepath.Join(r.dataDir, "telemetry-state.json")
	var last state
	if raw, err := os.ReadFile(path); err == nil {
		if err := json.Unmarshal(raw, &last); err != nil {
			return retryInterval, errors.New("telemetry state unreadable")
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return retryInterval, errors.New("telemetry state unavailable")
	}

	if last.InstanceID != id {
		last = state{InstanceID: id}
	}
	event.InstanceID = id
	event.Timestamp = now.Unix()
	switch {
	case last.LastReportedVersion == "":
		event.Event = "install"
	case last.LastReportedVersion != event.Version:
		event.Event, event.PrevVersion = "upgrade", last.LastReportedVersion
	case !r.heartbeat:
		return 0, nil
	default:
		elapsed := now.Sub(time.Unix(last.LastHeartbeatAt, 0))
		if elapsed >= 0 && elapsed < heartbeatInterval {
			return heartbeatInterval - elapsed, nil
		}
		event.Event = "heartbeat"
		// Record attempts so restarts and a collector outage cannot cause extra daily heartbeats.
		last.LastHeartbeatAt = event.Timestamp
		if err := saveState(path, last); err != nil {
			return retryInterval, err
		}
		return heartbeatInterval, r.send(ctx, event)
	}
	if err := r.send(ctx, event); err != nil {
		return retryInterval, err
	}
	last.LastReportedVersion = event.Version
	last.LastHeartbeatAt = event.Timestamp
	if err := saveState(path, last); err != nil {
		return retryInterval, err
	}
	if !r.heartbeat {
		return 0, nil
	}
	return heartbeatInterval, nil
}

func (r *Reporter) send(ctx context.Context, event report) error {
	body, err := json.Marshal(event)
	if err != nil {
		return errors.New("report encoding failed")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, r.endpoint, bytes.NewReader(body))
	if err != nil {
		return errors.New("report request creation failed")
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "YZPanel/"+event.Version)
	req.Header.Set("X-Telemetry-Key", r.key)
	res, err := r.client.Do(req)
	if err != nil {
		return errors.New("collector request failed")
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusNoContent {
		return fmt.Errorf("collector returned HTTP %d", res.StatusCode)
	}
	return nil
}

func instanceID(path string) (string, error) {
	raw, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		var b [16]byte
		rand.Read(b[:])
		b[6] = b[6]&0x0f | 0x40
		b[8] = b[8]&0x3f | 0x80
		id := fmt.Sprintf("%x-%x-%x-%x-%x", b[:4], b[4:6], b[6:8], b[8:10], b[10:])
		err = writePrivate(path, []byte(id+"\n"), false)
		if err == nil {
			return id, nil
		}
		if errors.Is(err, os.ErrExist) {
			raw, err = os.ReadFile(path)
		}
	}
	if err != nil {
		return "", err
	}
	id := strings.TrimSpace(string(raw))
	if !uuidV4.MatchString(id) {
		return "", errors.New("invalid UUID v4")
	}
	return strings.ToLower(id), nil
}

func saveState(path string, last state) error {
	raw, err := json.Marshal(last)
	if err != nil || writePrivate(path, raw, true) != nil {
		return errors.New("telemetry state write failed")
	}
	return nil
}

func writePrivate(path string, raw []byte, replace bool) error {
	dir := filepath.Dir(path)
	f, err := os.CreateTemp(dir, ".telemetry-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	_, writeErr := f.Write(raw)
	syncErr := f.Sync()
	if err := errors.Join(writeErr, syncErr, f.Close()); err != nil {
		return err
	}
	if replace {
		err = os.Rename(f.Name(), path)
	} else {
		// Publish the complete UUID without replacing a concurrent creator's ID.
		err = os.Link(f.Name(), path)
	}
	if err != nil {
		return err
	}
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}
