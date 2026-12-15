package executor

import (
	"context"
	"errors"
	"fmt"
	"local/panel/internal/core"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const tuneMarker = "# panel-apache-tuning\n"
const tuneEnd = "# end-panel-apache-tuning\n"

func apacheTuneBlock(p core.ApacheTuning) string {
	on := "Off"
	if p.KeepAlive {
		on = "On"
	}
	return fmt.Sprintf("%sTimeout %d\nKeepAlive %s\nKeepAliveTimeout %d\nMaxKeepAliveRequests %d\nMaxRequestWorkers %d\n%s", tuneMarker, p.Timeout, on, p.Idle, p.Requests, p.Workers, tuneEnd)
}
func apacheTuningRead(text string) (core.ApacheTuning, bool, string, error) {
	p := core.ApacheTuning{Timeout: 60, KeepAlive: true, Idle: 5, Requests: 100, Workers: 400}
	prefix, tail, found := strings.Cut(text, tuneMarker)
	invalid := errors.New("Apache 性能参数区段已变更，拒绝覆盖")
	if found {
		block, rest, ok := strings.Cut(tail, tuneEnd)
		var on string
		_, err := fmt.Sscanf(block, "Timeout %d\nKeepAlive %s\nKeepAliveTimeout %d\nMaxKeepAliveRequests %d\nMaxRequestWorkers %d\n", &p.Timeout, &on, &p.Idle, &p.Requests, &p.Workers)
		p.KeepAlive = on == "On"
		if !ok || err != nil || !p.Valid() || apacheTuneBlock(p) != tuneMarker+block+tuneEnd || !strings.HasSuffix(prefix, "TypesConfig /etc/mime.types\n") {
			return p, false, "", invalid
		}
		text = prefix + rest
	}
	if strings.Contains(text, "panel-apache-tuning") {
		return p, false, "", invalid
	}
	return p, found, text, nil
}
func insertApacheTuning(base string, p *core.ApacheTuning) (string, error) {
	if p == nil {
		return base, nil
	}
	anchor := "TypesConfig /etc/mime.types\n"
	if !p.Valid() || strings.Count(base, anchor) != 1 {
		return "", errors.New("Apache 配置不支持性能调整")
	}
	for _, line := range strings.Split(base, "\n") {
		f := strings.Fields(line)
		if len(f) == 0 {
			continue
		}
		switch strings.ToLower(f[0]) {
		case "timeout", "keepalive", "keepalivetimeout", "maxkeepaliverequests", "maxrequestworkers", "threadsperchild", "serverlimit":
			return "", errors.New("存在独立性能指令，未覆盖")
		}
	}
	return strings.Replace(base, anchor, anchor+apacheTuneBlock(*p), 1), nil
}
func preserveApacheTuning(old, next string, n int) (string, int, error) {
	p, found, _, err := apacheTuningRead(old)
	if err != nil || !found {
		return next, n, err
	}
	next, err = insertApacheTuning(next, &p)
	return next, n, err
}

func (s *Service) applyApacheTuning(ctx context.Context, req core.ApacheServiceRequest, before core.ApacheServiceReceipt, source, bin string) (core.ApacheServiceReceipt, error) {
	var zero core.ApacheServiceReceipt
	_, _, base, e := apacheTuningRead(source)
	if e != nil {
		return zero, e
	}
	next, e := insertApacheTuning(base, req.Tuning)
	if e != nil {
		return zero, e
	}
	if next == source {
		return zero, errors.New("性能参数无变化")
	}
	path := s.Config.ApacheSiteConfig
	tmp, e := os.CreateTemp(filepath.Dir(path), ".tuning-*")
	if e != nil {
		return zero, e
	}
	defer os.Remove(tmp.Name())
	_, e = tmp.WriteString(next)
	closeErr := tmp.Close()
	if e != nil || closeErr != nil {
		return zero, errors.New("无法写入候选配置")
	}
	if _, e = s.Config.Run(ctx, bin, "-t", "-f", tmp.Name()); e != nil {
		return zero, errors.New("候选配置检查失败，未写入")
	}
	if check, err := s.apacheServiceSnapshot(ctx); err != nil || check != before {
		return zero, errors.New("检查期间配置发生变化")
	}
	matches := func(want string) bool {
		b, err := apacheWAFReadStableFile(path, 2<<20)
		return err == nil && string(b) == want
	}
	if !matches(source) {
		return zero, errors.New("原配置已变化")
	}
	if e = atomicWrite(path, []byte(next), 0644); e != nil {
		return zero, e
	}
	reload := func(parent context.Context, want string) (core.ApacheServiceReceipt, error) {
		deadline, cancel := context.WithTimeout(parent, 10*time.Second)
		defer cancel()
		workers := apacheServiceChildren(before.PID, bin)
		if len(workers) > 0 && matches(want) {
			if _, err := s.Config.Run(deadline, "/usr/bin/systemctl", "reload", "panel-apache"); err == nil {
				for deadline.Err() == nil {
					for child := range apacheServiceChildren(before.PID, bin) {
						if workers[child] {
							continue
						}
						probe := probeComposeHTTPListener(deadline, 19080, false)
						if probe.HTTPStatus > 0 && probe.HTTPStatus < 500 {
							current, err := s.apacheServiceSnapshot(deadline)
							if err == nil && current.PID == before.PID && current.Release == before.Release && matches(want) {
								current.Action = req.Action
								return current, nil
							}
						}
					}
					time.Sleep(150 * time.Millisecond)
				}
			}
		}
		return zero, errors.New("重载未确认")
	}
	result, e := reload(ctx, next)
	if e == nil {
		return result, nil
	}
	if !matches(next) || atomicWrite(path, []byte(source), 0644) != nil {
		return zero, errors.New("重载失败，原配置未恢复，请检查现场")
	}
	if _, err := reload(context.Background(), source); err != nil {
		return zero, errors.New("已恢复原配置文件，服务状态待核对")
	}
	return zero, errors.New("重载失败，已恢复原配置和服务")
}
