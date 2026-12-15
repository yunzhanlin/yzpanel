package executor

import (
	"strconv"
	"strings"
)

type nfsIO struct {
	Read          uint64 `json:"read"`
	Write         uint64 `json:"write"`
	ReadRetries   uint64 `json:"read_retries"`
	WriteRetries  uint64 `json:"write_retries"`
	ReadQueue     uint64 `json:"read_queue_ms"`
	WriteQueue    uint64 `json:"write_queue_ms"`
	ReadDuration  uint64 `json:"read_ms"`
	WriteDuration uint64 `json:"write_ms"`
}

// /proc/self/mountstats reports cumulative RPC times in milliseconds, not queue depth.
func nfsMountIO(raw []byte, target, source string) (nfsIO, bool) {
	var result nfsIO
	active, found, ops, read, write := false, false, false, false, false
	for line := range strings.SplitSeq(string(raw), "\n") {
		if strings.HasPrefix(line, "device ") {
			f := strings.Fields(line)
			active = false
			if len(f) < 8 || f[4] != target {
				continue
			}
			if found || f[1] != source || f[2] != "mounted" || f[3] != "on" || f[5] != "with" || f[6] != "fstype" || f[7] != "nfs4" {
				return nfsIO{}, false
			}
			active, found = true, true
			continue
		}
		if !active {
			continue
		}
		line = strings.TrimSpace(line)
		if line == "per-op statistics" {
			ops = true
			continue
		}
		if !ops || (!strings.HasPrefix(line, "READ:") && !strings.HasPrefix(line, "WRITE:")) {
			continue
		}
		f := strings.Fields(line)
		if len(f) != 9 && len(f) != 10 {
			return nfsIO{}, false
		}
		var values [9]uint64
		for i, v := range f[1:] {
			n, e := strconv.ParseUint(v, 10, 53)
			if e != nil {
				return nfsIO{}, false
			}
			values[i] = n
		}
		if values[1] < values[0] {
			return nfsIO{}, false
		}
		switch f[0] {
		case "READ:":
			if read {
				return nfsIO{}, false
			}
			read = true
			result.Read, result.ReadRetries, result.ReadQueue, result.ReadDuration = values[0], values[1]-values[0], values[5], values[7]
		case "WRITE:":
			if write {
				return nfsIO{}, false
			}
			write = true
			result.Write, result.WriteRetries, result.WriteQueue, result.WriteDuration = values[0], values[1]-values[0], values[5], values[7]
		}
	}
	return result, found && read && write
}
