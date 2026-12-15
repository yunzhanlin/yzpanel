package executor

import (
	"bufio"
	"bytes"
	"errors"
	"local/panel/internal/core"
	"net/http"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"
)

type apacheTraffic struct {
	Site         string `json:"site"`
	Requests     int    `json:"requests"`
	Errors       int    `json:"errors"`
	ServerErrors int    `json:"server_errors"`
	Bytes        int64  `json:"bytes"`
	Partial      bool   `json:"partial"`
	Available    bool   `json:"available"`
	Last         string `json:"last"`
}

var apacheMonitorLog = regexp.MustCompile(`^CustomLog (/var/(?:log/apache2|lib/panel-apache-logs)/panel-[a-f0-9]{32}\.access\.log) combined$`)
var apacheMonitorModule = regexp.MustCompile(`^LoadModule ([a-zA-Z0-9_]+)_module `)
var apacheMonitorRequest = regexp.MustCompile(`^[^ ]+ [^ ]+ [^ ]+ \[([^]]+)\] ".*" ([1-5][0-9]{2}) (-|[0-9]+)$`)

func apacheTrafficTail(path, site string, now time.Time) apacheTraffic {
	row := apacheTraffic{Site: site}
	f, e := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if e != nil {
		return row
	}
	defer f.Close()
	st, e := f.Stat()
	if e != nil || !st.Mode().IsRegular() {
		return row
	}
	size := min(st.Size(), int64(256<<10))
	data := make([]byte, size)
	if _, e = f.ReadAt(data, st.Size()-size); e != nil {
		return row
	}
	row.Available = true
	clipped := st.Size() > size
	if clipped {
		_, data, _ = bytes.Cut(data, []byte("\n"))
	}
	if len(data) > 0 && data[len(data)-1] != '\n' {
		row.Partial = true
		if end := bytes.LastIndexByte(data, '\n'); end >= 0 {
			data = data[:end+1]
		} else {
			data = nil
		}
	}
	reader := bufio.NewScanner(bytes.NewReader(data))
	for reader.Scan() {
		m := apacheMonitorRequest.FindSubmatch(reader.Bytes())
		if m == nil {
			row.Partial = true
			continue
		}
		stamp, e := time.Parse("02/Jan/2006:15:04:05 -0700", string(m[1]))
		if e != nil || stamp.After(now) {
			row.Partial = true
			continue
		}
		row.Last = stamp.UTC().Format(time.RFC3339)
		if stamp.Before(now.Add(-5 * time.Minute)) {
			clipped = false
			continue
		}
		row.Requests++
		if m[2][0] == '4' {
			row.Errors++
		} else if m[2][0] == '5' {
			row.ServerErrors++
		}
		if string(m[3]) != "-" {
			n, e := strconv.ParseInt(string(m[3]), 10, 63)
			if e != nil || n > 1<<62-row.Bytes {
				row.Partial = true
				continue
			}
			row.Bytes += n
		}
	}
	row.Partial = row.Partial || clipped || reader.Err() != nil
	return row
}

func apacheMonitorConfig(data []byte) ([]string, map[string]string, error) {
	modules := []string{}
	sites := map[string]string{}
	if !bytes.HasPrefix(data, []byte("# managed by panel\n")) {
		return nil, nil, errors.New("非受管配置")
	}
	domain := ""
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if m := apacheMonitorModule.FindStringSubmatch(line); m != nil {
			modules = append(modules, m[1])
		}
		if strings.HasPrefix(line, "<VirtualHost ") || line == "</VirtualHost>" {
			domain = ""
		}
		if strings.HasPrefix(line, "ServerName ") {
			domain = strings.TrimPrefix(line, "ServerName ")
		}
		if m := apacheMonitorLog.FindStringSubmatch(line); m != nil && core.ValidDomain(domain) {
			sites[domain] = m[1]
		}
	}
	sort.Strings(modules)
	return modules, sites, nil
}

func (s *Service) apacheMonitor(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	state, id, e := s.apacheRunningRelease(ctx)
	if e != nil {
		respond(w, 409, map[string]string{"error": "Apache 进程身份待核对"})
		return
	}
	data, e := apacheWAFReadStableFile(s.Config.ApacheSiteConfig, 2<<20)
	if e != nil {
		respond(w, 409, map[string]string{"error": "Apache 配置不可读"})
		return
	}
	modules, sites, e := apacheMonitorConfig(data)
	if e != nil {
		respond(w, 409, map[string]string{"error": e.Error()})
		return
	}
	names := make([]string, 0, len(sites))
	for name := range sites {
		names = append(names, name)
	}
	sort.Strings(names)
	metrics := map[string]int64{}
	if state == "active" {
		text, err := s.Config.Run(ctx, "/usr/bin/systemctl", "show", "panel-apache", "--property=MainPID,MemoryCurrent,CPUUsageNSec,TasksCurrent,ActiveEnterTimestampMonotonic")
		if err == nil {
			for _, line := range strings.Split(text, "\n") {
				key, v, ok := strings.Cut(line, "=")
				if n, err := strconv.ParseInt(v, 10, 64); ok && err == nil && n >= 0 {
					metrics[key] = n
				}
			}
			if us := metrics["ActiveEnterTimestampMonotonic"]; us > 0 {
				var info syscall.Sysinfo_t
				if syscall.Sysinfo(&info) == nil && info.Uptime >= us/1e6 {
					metrics["uptime"] = info.Uptime - us/1e6
				}
			}
		}
		if counts := balanceConnections(); counts != nil {
			metrics["connections"] = int64(counts[19080])
		}
	}
	now := time.Now()
	traffic := []apacheTraffic{}
	for _, name := range names[:min(32, len(names))] {
		if ctx.Err() != nil {
			return
		}
		traffic = append(traffic, apacheTrafficTail(sites[name], name, now))
	}
	respond(w, 200, map[string]any{"state": state, "running": id, "sample": now.UTC().Format(time.RFC3339Nano), "metrics": metrics, "modules": modules, "sites": len(sites), "traffic": traffic})
}
