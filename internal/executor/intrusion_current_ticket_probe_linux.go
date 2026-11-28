//go:build linux

package executor

import (
	_ "embed"
	"encoding/json"
	"errors"
	"math"
	"net/netip"
	"strconv"
	"time"

	"local/panel/internal/core"
)

// Read-only component selected only by an explicit startup profile. Its
// metadata cannot grant write/closure authority or renew a handoff lease.
//
//go:embed intrusion_current_ticket_probe.py
var intrusionCurrentTicketProbeScript string

type intrusionCurrentTicketRow struct {
	intrusionStartupHandoffRow
	ObjectID uint64 `json:"object_id"`
	Banned   bool   `json:"banned"`
	Restored bool   `json:"restored"`
}

type intrusionCurrentTicketMetadata struct {
	Format   int                         `json:"format"`
	Policy   string                      `json:"policy"`
	Nonce    string                      `json:"nonce"`
	PID      uint32                      `json:"pid"`
	Start    uint64                      `json:"start_ticks"`
	Boot     string                      `json:"boot_id"`
	NetNS    uint64                      `json:"netns"`
	WallNS   int64                       `json:"observed_wall_ns"`
	Boottime int64                       `json:"observed_boottime_ns"`
	Rows     []intrusionCurrentTicketRow `json:"rows"`
}

type intrusionCurrentTicketWindow struct {
	WallBefore, WallAfter, BootBefore, BootAfter int64
}

// Only the bounded decoder creates this read-only application observation.
// It proves neither kernel coverage nor historical uninterrupted protection.
type intrusionCurrentTicketObservation struct {
	metadata intrusionCurrentTicketMetadata
}

func validIntrusionCurrentTicketTiming(row intrusionStartupHandoffRow) bool {
	finite := func(x float64) bool { return x > 0 && x < 1<<53 && !math.IsNaN(x) && !math.IsInf(x, 0) }
	return finite(row.Start) && finite(row.End) && row.Count > 0 && row.Count < 1<<63 &&
		row.Duration >= -1 && row.Duration != 0 && row.Duration < 1<<53 &&
		(row.Duration == -1 && row.End == 0x7fffffffffff || row.Duration > 0 && row.End == row.Start+float64(row.Duration))
}

func decodeIntrusionCurrentTicketMetadata(raw []byte, nonce string, manager intrusionRejoinManagerIdentity, boot string, netns uint64, w intrusionCurrentTicketWindow) (out intrusionCurrentTicketObservation, err error) {
	bad := errors.New("当前票据元数据未绑定确切进程、挑战或本次只读时钟窗口")
	var v intrusionCurrentTicketMetadata
	var current intrusionBackendObservation
	current.Legacy.PID, current.Legacy.ProcessStart = manager.PID, manager.Start
	pid, pe := strconv.ParseUint(manager.PID, 10, 32)
	start, se := strconv.ParseUint(manager.Start, 10, 64)
	if len(raw) == 0 || len(raw) > 128<<10 || !core.ValidID(nonce) || !intrusionRejoinManagerValid(manager, current) || pe != nil || se != nil ||
		boot == "" || netns == 0 || w.WallBefore <= 0 || w.BootBefore <= 0 || w.WallAfter < w.WallBefore || w.BootAfter < w.BootBefore ||
		w.WallAfter-w.WallBefore > int64(4*time.Second) || w.BootAfter-w.BootBefore > int64(4*time.Second) ||
		intrusionCurrentExactJSON(raw, &v, "format", "policy", "nonce", "pid", "start_ticks", "boot_id", "netns", "observed_wall_ns", "observed_boottime_ns", "rows") != nil ||
		v.Format != 1 || v.Policy != "current-ticket-metadata-v1" || v.Nonce != nonce || uint64(v.PID) != pid || v.Start != start ||
		v.Boot != boot || v.NetNS != netns || v.WallNS < w.WallBefore || v.WallNS > w.WallAfter || v.Boottime < w.BootBefore || v.Boottime > w.BootAfter ||
		v.Rows == nil || len(v.Rows) > 512 {
		return out, bad
	}
	var shape struct {
		Rows []json.RawMessage `json:"rows"`
	}
	if err = json.Unmarshal(raw, &shape); err != nil {
		return out, err
	}
	objects := map[uint64]bool{}
	var previous netip.Addr
	for i, row := range v.Rows {
		var typed intrusionCurrentTicketRow
		var flags struct {
			Banned   *bool `json:"banned"`
			Restored *bool `json:"restored"`
		}
		a, e := netip.ParseAddr(row.IP)
		started, te := intrusionStartupTicketEndNS(row.Start)
		if e != nil || a.String() != row.IP || a.Is4In6() || a.Zone() != "" || previous.IsValid() && previous.Compare(a) >= 0 ||
			te != nil || started > uint64(v.WallNS) ||
			!validIntrusionCurrentTicketTiming(row.intrusionStartupHandoffRow) || row.ObjectID == 0 || row.ObjectID >= 1<<53 || objects[row.ObjectID] ||
			intrusionCurrentExactJSON(shape.Rows[i], &typed, "ip", "object_id", "start", "end", "duration", "bancount", "banned", "restored") != nil ||
			json.Unmarshal(shape.Rows[i], &flags) != nil || flags.Banned == nil || flags.Restored == nil {
			return out, errors.New("当前票据含部分字段、重复对象或未知期限/计数")
		}
		objects[row.ObjectID], previous = true, a
	}
	return intrusionCurrentTicketObservation{v}, nil
}

// Exact scalar comparison only. Never reconstruct from SQL's rounded start,
// current display strings, the new process start time, or a fresh duration.
// The caller must separately authenticate the original capsule and current
// service and bracket complete native coverage; this value grants no action.
func compareIntrusionCurrentOriginalTickets(current intrusionCurrentTicketObservation, original intrusionStartupHandoffCapsule) (matched, expired int, err error) {
	bad := errors.New("当前进程未按原精确期限与计数保留全部仍有效票据")
	if current.metadata.Format != 1 || current.metadata.Policy != "current-ticket-metadata-v1" || current.metadata.WallNS <= 0 ||
		original.Format != 1 || original.Rows == nil || len(original.Rows) > 512 || original.CapturedAt <= 0 || original.CapturedAt >= 1<<53 || math.IsNaN(original.CapturedAt) || math.IsInf(original.CapturedAt, 0) {
		return 0, 0, bad
	}
	captured, e := intrusionStartupTicketEndNS(original.CapturedAt)
	if e != nil || captured > uint64(current.metadata.WallNS) {
		return 0, 0, bad
	}
	seen := map[string]bool{}
	rows := map[string]intrusionCurrentTicketRow{}
	for _, row := range current.metadata.Rows {
		rows[row.IP] = row
	}
	for _, row := range original.Rows {
		a, e := netip.ParseAddr(row.IP)
		if e != nil || a.String() != row.IP || a.Is4In6() || a.Zone() != "" || seen[row.IP] || row.Start > original.CapturedAt ||
			!validIntrusionCurrentTicketTiming(row.intrusionStartupHandoffRow) || !intrusionBackendDigestValid(row.DataSHA) {
			return 0, 0, bad
		}
		seen[row.IP] = true
		if row.Duration != -1 {
			deadline, e := intrusionStartupTicketEndNS(row.End)
			if e != nil {
				return 0, 0, e
			}
			if deadline <= uint64(current.metadata.WallNS) {
				expired++
				continue
			}
		}
		have, found := rows[row.IP]
		if !found || !have.Banned || !have.Restored || have.intrusionStartupHandoffRow != row.intrusionStartupHandoffRow {
			return 0, 0, bad
		}
		matched++
	}
	return matched, expired, nil
}
