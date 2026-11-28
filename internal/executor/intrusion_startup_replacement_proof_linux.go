//go:build linux

package executor

import (
	"context"
	_ "embed"
	"errors"
	"math"
	"net/netip"
	"time"

	"local/panel/internal/core"
)

//go:embed intrusion_startup_replacement_proof.py
var intrusionStartupReplacementProofScript string

type intrusionStartupReplacementTicket struct {
	intrusionStartupHandoffRow
	Banned   bool `json:"banned"`
	Restored bool `json:"restored"`
}

type intrusionStartupReplacementProof struct {
	Format     int                                 `json:"format"`
	ClaimSHA   string                              `json:"claim_sha256"`
	Nonce      string                              `json:"nonce"`
	Rows       []intrusionStartupReplacementTicket `json:"rows"`
	WallNS     int64                               `json:"observed_wall_ns"`
	Boottime   int64                               `json:"observed_boottime_ns"`
	PID        uint32                              `json:"pid"`
	Start      uint64                              `json:"start_ticks"`
	Invocation string                              `json:"invocation_id"`
	Boot       string                              `json:"boot_id"`
	NetNS      uint64                              `json:"netns"`
}

func intrusionStartupReplacementProofDecode(raw []byte, ledger intrusionStartupRestartLedger, nonce string) (out intrusionStartupReplacementProof, err error) {
	if len(raw) > intrusionStartupHandoffLimit ||
		intrusionCurrentExactJSON(raw, &out, "format", "claim_sha256", "nonce", "rows", "observed_wall_ns",
			"observed_boottime_ns", "pid", "start_ticks", "invocation_id", "boot_id", "netns") != nil ||
		out.Format != 1 || !ledger.ClaimPin.Exists || out.ClaimSHA != ledger.ClaimPin.SHA256 || out.Nonce != nonce ||
		out.PID != ledger.Claim.PID || out.Start != ledger.Claim.Start || out.Invocation != ledger.Claim.InvocationID ||
		out.Boot != ledger.Claim.BootID || out.NetNS != ledger.Claim.NetNS || out.WallNS <= 0 ||
		out.Boottime < ledger.Restart.ArmedBoottime || out.Boottime >= ledger.Scope.Deadline || len(out.Rows) > 512 {
		return out, errors.New("替换服务票据观察未绑定原接收、进程或时钟")
	}
	current := make(map[string]intrusionStartupReplacementTicket, len(out.Rows))
	var previous string
	for _, row := range out.Rows {
		addr, e := netip.ParseAddr(row.IP)
		if e != nil || addr.String() != row.IP || addr.Is4In6() || addr.Zone() != "" || row.IP <= previous ||
			row.Start <= 0 || math.IsInf(row.Start, 0) || math.IsNaN(row.Start) || row.Count == 0 ||
			row.Duration < -1 || row.Duration >= 1<<53 || row.Duration == 0 ||
			row.Duration > 0 && row.End != row.Start+float64(row.Duration) {
			return out, errors.New("替换服务存在不完整或重复的实际票据")
		}
		previous = row.IP
		live := row.Duration == -1
		if !live {
			deadline, e := intrusionStartupTicketEndNS(row.End)
			if e != nil {
				return out, e
			}
			live = deadline > uint64(out.WallNS)
		}
		if live && !row.Banned {
			return out, errors.New("替换服务的当前票据仍在处理")
		}
		current[row.IP] = row
	}
	for _, original := range ledger.Capsule.Rows {
		live := original.Duration == -1
		if !live {
			deadline, e := intrusionStartupTicketEndNS(original.End)
			if e != nil {
				return out, e
			}
			live = deadline > uint64(out.WallNS)
		}
		if !live {
			continue
		}
		row, ok := current[original.IP]
		if !ok || !row.Restored || row.intrusionStartupHandoffRow != original.intrusionStartupHandoffRow {
			return out, errors.New("替换服务尚未按原期限和计数承接全部有效封禁")
		}
	}
	return out, nil
}

// A fresh application-layer observation. The recovery caller must still
// bracket the kernel rule comparison and verify the same live service.
func (s *Service) readIntrusionStartupReplacementProof(ctx context.Context, ledger intrusionStartupRestartLedger) (out intrusionStartupReplacementProof, err error) {
	if s.Config.Inspect == nil || !ledger.ClaimPin.Exists || !intrusionBackendDigestValid(ledger.ClaimPin.SHA256) {
		return out, errors.New("缺替换服务的原接收回执")
	}
	before, err := intrusionCurrentClock()
	if err != nil || before >= ledger.Scope.Deadline {
		return out, errors.New("替换服务原观察窗口已失效")
	}
	wall := time.Now().UnixNano()
	nonce := core.ID()
	bounded, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	raw, err := s.Config.Inspect(bounded, "/usr/bin/fail2ban-client", "get", "sshd", "panel-startup-proof", ledger.ClaimPin.SHA256, nonce)
	if err != nil {
		return out, err
	}
	after, err := intrusionCurrentClock()
	if err != nil {
		return out, err
	}
	out, err = intrusionStartupReplacementProofDecode([]byte(raw), ledger, nonce)
	if err != nil {
		return out, err
	}
	if out.Boottime < before || out.Boottime > after || out.WallNS < wall || out.WallNS > time.Now().UnixNano() || bounded.Err() != nil {
		return out, errors.New("替换服务回复不在这次新鲜观察窗口")
	}
	return out, nil
}
