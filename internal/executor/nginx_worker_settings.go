package executor

import (
	"bytes"
	"errors"
	"strconv"

	"local/panel/internal/core"
)

var errNginxWorkerSettings = errors.New("无法在 Nginx 主配置中确定唯一的工作进程数和每进程连接数")

type nginxWorkerSettings struct {
	core.NginxWorkerSettings
	processes, connections statisticsNginxToken
}

func nginxWorkerSettingsFromConfig(source []byte) (nginxWorkerSettings, error) {
	var out nginxWorkerSettings
	tokens, err := statisticsNginxTokens(source)
	if err != nil {
		return out, errNginxWorkerSettings
	}
	stack := []bool{}
	statement := 0
	events := 0
	for i, token := range tokens {
		if token.quoted {
			continue
		}
		switch token.value {
		case "{":
			if i <= statement {
				return out, errNginxWorkerSettings
			}
			inEvents := len(stack) == 0 && i == statement+1 && !tokens[statement].quoted && tokens[statement].value == "events"
			if inEvents {
				events++
			}
			stack = append(stack, inEvents)
			statement = i + 1
		case "}":
			if i != statement || len(stack) == 0 {
				return out, errNginxWorkerSettings
			}
			stack = stack[:len(stack)-1]
			statement = i + 1
		case ";":
			if i <= statement {
				return out, errNginxWorkerSettings
			}
			name := tokens[statement]
			if !name.quoted {
				switch {
				case len(stack) == 0 && name.value == "worker_processes":
					if out.processes.value != "" || i != statement+2 || tokens[statement+1].quoted {
						return out, errNginxWorkerSettings
					}
					out.processes = tokens[statement+1]
					out.Processes = out.processes.value
				case len(stack) == 1 && stack[0] && name.value == "worker_connections":
					if out.connections.value != "" || i != statement+2 || tokens[statement+1].quoted {
						return out, errNginxWorkerSettings
					}
					out.connections = tokens[statement+1]
					value, err := strconv.ParseUint(out.connections.value, 10, 32)
					if err != nil || strconv.FormatUint(value, 10) != out.connections.value {
						return out, errNginxWorkerSettings
					}
					out.Connections = uint32(value)
				}
			}
			statement = i + 1
		}
	}
	if statement != len(tokens) || len(stack) != 0 || events != 1 || !out.Valid() {
		return out, errNginxWorkerSettings
	}
	return out, nil
}

func (before nginxWorkerSettings) render(source []byte, settings core.NginxWorkerSettings) ([]byte, error) {
	if !settings.Valid() {
		return nil, errNginxWorkerSettings
	}
	first, second := before.processes, before.connections
	firstValue, secondValue := settings.Processes, strconv.FormatUint(uint64(settings.Connections), 10)
	if first.start > second.start {
		first, second = second, first
		firstValue, secondValue = secondValue, firstValue
	}
	return bytes.Join([][]byte{source[:first.start], []byte(firstValue), source[first.end:second.start], []byte(secondValue), source[second.end:]}, nil), nil
}
