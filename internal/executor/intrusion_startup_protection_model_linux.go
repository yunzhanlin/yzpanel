//go:build linux

package executor

import (
	"encoding/json"
	"errors"
	"math"
	"math/big"
	"net/netip"
	"reflect"
	"slices"

	"local/panel/internal/core"
)

// Pure packet model, not permission to dispatch. The future upper controller
// must hold the original authenticated live lease, EX/guard, armed recovery,
// durable intent, and current full-kernel CAS. A retained snapshot is not one.
type intrusionStartupProtectionModel struct {
	Format             int                             `json:"format"`
	Table              string                          `json:"table"`
	Ports              []int                           `json:"ports"`
	Rows               []intrusionStartupProtectionRow `json:"rows"`
	Spec               intrusionCurrentGateSpec        `json:"spec"`
	Guard              []byte                          `json:"guard"`
	Current            intrusionBackendObservation     `json:"current"`
	Frame              intrusionCurrentFrame           `json:"frame"`
	ModuleSHA256       string                          `json:"module_sha256"`
	MutationAuthorized bool                            `json:"mutation_authorized"`
}

type intrusionStartupProtectionRow struct {
	IP        string `json:"ip"`
	EndNS     uint64 `json:"end_ns"`
	Permanent bool   `json:"permanent"`
}

// Floor the EXACT binary floating-point ticket value, without first rounding
// float64 * 1e9 (which may round upward by hundreds of ns at current epochs).
// Maximum finite under-protection is less than one ns. No relative timeout or
// rounded display/SQLite time can silently extend the original end.
func intrusionStartupTicketEndNS(end float64) (uint64, error) {
	if end <= 0 || math.IsNaN(end) || math.IsInf(end, 0) {
		return 0, errors.New("原票据结束时间未知")
	}
	r := new(big.Rat).SetFloat64(end)
	r.Mul(r, big.NewRat(1000000000, 1))
	n := new(big.Int).Quo(r.Num(), r.Denom())
	if !n.IsUint64() || n.Sign() <= 0 {
		return 0, errors.New("原票据绝对结束时间超出内核64位范围")
	}
	return n.Uint64(), nil
}

func planIntrusionStartupProtection(g intrusionBackendGuard, raw []byte, current intrusionBackendObservation, spec intrusionCurrentGateSpec, moduleSHA string, frame intrusionCurrentFrame) (out intrusionStartupProtectionModel, err error) {
	if err = validateIntrusionStartupGateSpec(g, raw, current, spec); err != nil {
		return out, err
	}
	module, _, _, err := renderIntrusionStartupGate(g, raw, current, spec)
	if err != nil || core.Hash(string(module)) != moduleSHA {
		return out, errors.New("临时保护缺原完整源码绑定")
	}
	encoded, err := json.Marshal(frame)
	if err != nil {
		return out, err
	}
	if _, err = intrusionCurrentFrameRecordDecode(encoded, spec, moduleSHA, frame.Phase, 3); err != nil {
		return out, err
	}
	ports := slices.Clone(current.SSHPorts)
	if len(ports) == 0 || len(ports) > intrusionMaxPorts || !slices.IsSorted(ports) {
		return out, errors.New("临时保护缺完整原SSH端口")
	}
	for i, p := range ports {
		if p < 1 || p > 65535 || i > 0 && p == ports[i-1] {
			return out, errors.New("临时保护原端口未知或重复")
		}
	}
	rows := make([]intrusionStartupProtectionRow, 0, len(frame.Rows))
	for _, ticket := range frame.Rows {
		ip, e := netip.ParseAddr(ticket.IP)
		if e != nil || ip.String() != ticket.IP || ip.Zone() != "" || ip.Is4In6() || !ticket.Banned || ticket.Duration == 0 || ticket.Duration < -1 {
			return out, errors.New("临时保护票据身份未知")
		}
		row := intrusionStartupProtectionRow{IP: ticket.IP, Permanent: ticket.Duration == -1}
		if !row.Permanent {
			row.EndNS, e = intrusionStartupTicketEndNS(ticket.End)
			if e != nil {
				return out, e
			}
		}
		rows = append(rows, row)
	}
	// Canonical clone: do not keep a caller's mutable slices/maps as evidence.
	out = intrusionStartupProtectionModel{Format: 1, Table: "panel_startup_" + core.Hash(g.ID + ":" + g.Attempt + ":" + spec.Control)[:32], Ports: ports, Rows: rows, Spec: spec, Guard: raw, Current: current, Frame: frame, ModuleSHA256: moduleSHA}
	all, e := json.Marshal(out)
	if e != nil {
		return out, e
	}
	var copy intrusionStartupProtectionModel
	if decodeIntrusionV2JSON(all, &copy) != nil {
		return out, errors.New("临时保护完整模型不能封闭保存")
	}
	return copy, nil
}

func validateIntrusionStartupProtectionModel(p intrusionStartupProtectionModel) error {
	g, e := intrusionBackendGuardDecode(p.Guard)
	if e != nil {
		return e
	}
	expected, e := planIntrusionStartupProtection(g, p.Guard, p.Current, p.Spec, p.ModuleSHA256, p.Frame)
	if e != nil || !reflect.DeepEqual(p, expected) {
		return errors.New("临时保护模型与原完整票据、源码或范围不同")
	}
	return nil
}
