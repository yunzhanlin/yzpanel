package core

import (
	"errors"
	"fmt"
	"maps"
	"net/url"
	"regexp"
	"strconv"
	"strings"
)

const FileMonitorEventHistoryLimit = 8192
const FileMonitorEventSnapshotExpiredCode = "file_monitor_snapshot_expired"

var ErrFileMonitorEventSnapshotExpired = errors.New("快照中的文件事件已按保留策略轮换，或查询条件已变化。请返回最新事件重新查询。")
var snapshotDigest = regexp.MustCompile(`^[a-f0-9]{64}$`)

type FileMonitorEventSnapshot struct {
	Requested bool
	Bound     bool
	Sequence  int64
	Count     int
	Digest    string
}

func ParseFileMonitorEventQuery(values url.Values) (AppModuleInput, FileMonitorEventSnapshot, error) {
	entries, requested := values["snapshot"]
	if requested {
		values = maps.Clone(values)
		delete(values, "snapshot")
	}
	input, err := ParseModuleHistoryQuery(values)
	if err != nil || input.ResourceID != "" {
		return input, FileMonitorEventSnapshot{}, errors.New("文件事件筛选参数无效")
	}
	if !requested {
		return input, FileMonitorEventSnapshot{}, nil
	}
	invalid := errors.New("文件事件快照或分页参数无效")
	if len(entries) != 1 || input.Offset > FileMonitorEventHistoryLimit {
		return input, FileMonitorEventSnapshot{}, invalid
	}
	if entries[0] == "new" {
		if input.Offset != 0 {
			return input, FileMonitorEventSnapshot{}, invalid
		}
		return input, FileMonitorEventSnapshot{Requested: true}, nil
	}
	parts := strings.Split(entries[0], ".")
	if len(parts) != 3 {
		return input, FileMonitorEventSnapshot{}, invalid
	}
	sequence, seqErr := strconv.ParseInt(parts[0], 10, 64)
	count, countErr := strconv.Atoi(parts[1])
	if seqErr != nil || countErr != nil || sequence < 0 || count < 0 || count > FileMonitorEventHistoryLimit ||
		sequence == 0 && count != 0 || input.Offset > count || !snapshotDigest.MatchString(parts[2]) ||
		fmt.Sprintf("%d.%d.%s", sequence, count, parts[2]) != entries[0] {
		return input, FileMonitorEventSnapshot{}, invalid
	}
	return input, FileMonitorEventSnapshot{Requested: true, Bound: true, Sequence: sequence, Count: count, Digest: parts[2]}, nil
}
