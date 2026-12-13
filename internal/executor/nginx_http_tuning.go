package executor

import (
	"bytes"
	"errors"
	"local/panel/internal/core"
	"sort"
	"strconv"
)

type httpParam struct {
	token                statisticsNginxToken
	blocked              bool
	addedStart, addedEnd int
}

var errHTTPDirective = errors.New("HTTP 参数的作用域、格式或原始配置无法核对")

const nginxStatusDir = "/var/lib/panel-executor/nginx-status"
const nginxStatusSocket = nginxStatusDir + "/metrics.sock"
const nginxStatusBlock = "\n    server {\n        listen unix:" + nginxStatusSocket + ";\n        server_name localhost;\n        access_log off;\n        location = /status { stub_status; }\n        location / { return 404; }\n    } # yzpanel private counters"

const addedSuffix = "; # managed by yzpanel"

func managedHTTPLine(key, value string) string { return "\n    " + key + " " + value + addedSuffix }

func (s *nginxWorkerSettings) scanHTTP(data []byte, tokens []statisticsNginxToken) {
	fields := s.HTTP.Fields()
	s.params = map[string]httpParam{}
	depth, start, blocks := 0, 0, 0
	inHTTP := false
	for i, t := range tokens {
		if t.quoted {
			continue
		}
		switch t.value {
		case "{":
			if depth == 0 {
				inHTTP = i == start+1 && !tokens[start].quoted && tokens[start].value == "http"
				if inHTTP {
					blocks++
					s.httpStart = t.end
				}
			}
			depth++
			start = i + 1
		case "}":
			depth--
			start = i + 1
		case ";":
			if depth == 1 && inHTTP && start < i {
				name := tokens[start]
				key := name.value
				if v, allowed := fields[key]; allowed {
					_, seen := s.params[key]
					val := tokens[start+1]
					if seen || name.quoted || i != start+2 || val.quoted || !core.ValidNginxHTTPValue(key, val.value) {
						s.params[key] = httpParam{blocked: true}
						*v = ""
					} else {
						*v = val.value
						rec := httpParam{token: val}
						pos := name.start - len("\n    ")
						line := managedHTTPLine(key, val.value)
						if pos >= 0 && bytes.HasPrefix(data[pos:], []byte(line)) && len(data) > pos+len(line) && data[pos+len(line)] == '\n' {
							rec.addedStart = pos
							rec.addedEnd = pos + len(line)
						}
						s.params[key] = rec
					}
				}
			}
			start = i + 1
		}
	}
	if blocks != 1 {
		s.httpStart = 0
	} else if bytes.HasPrefix(data[s.httpStart:], []byte(nginxStatusBlock+"\n")) {
		s.StatusSocket = true
		s.httpStart += len(nginxStatusBlock)
	}
}
func (s nginxWorkerSettings) limits() (locked, removable []string) {
	for k := range s.HTTP.Fields() {
		v := s.params[k]
		if s.httpStart == 0 || v.blocked {
			locked = append(locked, k)
		} else if v.addedEnd != 0 {
			removable = append(removable, k)
		}
	}
	sort.Strings(locked)
	sort.Strings(removable)
	return
}
func (s nginxWorkerSettings) render(data []byte, next core.NginxWorkerSettings) ([]byte, error) {
	if !next.Valid() {
		return nil, errNginxWorkerSettings
	}
	type patch struct {
		start, end int
		value      string
	}
	patches := []patch{{s.processes.start, s.processes.end, next.Processes}, {s.connections.start, s.connections.end, strconv.Itoa(int(next.Connections))}}
	before := s.HTTP.Fields()
	var added []string
	for key, v := range next.HTTP.Fields() {
		if *v == *before[key] {
			continue
		}
		item := s.params[key]
		if s.httpStart == 0 || item.blocked {
			return nil, errHTTPDirective
		}
		switch {
		case *v == "":
			if item.addedEnd == 0 {
				return nil, errHTTPDirective
			}
			patches = append(patches, patch{item.addedStart, item.addedEnd, ""})
		case item.token.end > 0:
			patches = append(patches, patch{item.token.start, item.token.end, *v})
		default:
			added = append(added, managedHTTPLine(key, *v))
		}
	}
	if len(added) > 0 || s.StatusSocket != next.StatusSocket {
		sort.Strings(added)
		// Mark only complete lines owned by the panel. Never swallow adjacent content.
		if s.httpStart == 0 || s.httpStart >= len(data) || data[s.httpStart] != '\n' {
			return nil, errHTTPDirective
		}
		start := s.httpStart
		var lines string
		if s.StatusSocket != next.StatusSocket {
			if next.StatusSocket {
				if bytes.Contains(data, []byte(nginxStatusSocket)) {
					return nil, errHTTPDirective
				}
				lines = nginxStatusBlock
			} else {
				start -= len(nginxStatusBlock)
			}
		}
		for _, line := range added {
			lines += line
		}
		patches = append(patches, patch{start, s.httpStart, lines})
	}
	sort.Slice(patches, func(i, j int) bool {
		if patches[i].start == patches[j].start {
			return patches[i].end < patches[j].end
		}
		return patches[i].start < patches[j].start
	})
	var out bytes.Buffer
	at := 0
	for _, p := range patches {
		if p.start < at || p.end > len(data) {
			return nil, errHTTPDirective
		}
		out.Write(data[at:p.start])
		out.WriteString(p.value)
		at = p.end
	}
	out.Write(data[at:])
	if out.Len() > 256<<10 {
		return nil, errHTTPDirective
	}
	parsed, err := nginxWorkerSettingsFromConfig(out.Bytes())
	if err != nil || parsed.NginxWorkerSettings != next {
		return nil, errHTTPDirective
	}
	return out.Bytes(), nil
}
