//go:build linux

package executor

import (
	"bytes"
	"context"
	"errors"
	"os"
	"reflect"
	"time"
)

// An immutable read of the three original records, not an authority to stop,
// restart, mutate nftables, promote a definition or close the migration guard.
type intrusionStartupTargetConsumptionRecords struct {
	Raw  [3][]byte
	Pins [3]intrusionRejoinPin
}

var intrusionStartupTargetRecordNames = [3]string{intrusionStartupTargetDecisionLeaf, intrusionStartupTargetAcceptedLeaf, intrusionStartupTargetLoadedLeaf}

func qualifyIntrusionStartupTargetConsumptionRecords(g intrusionBackendGuard, guard []byte, ledger intrusionStartupRestartLedger, r intrusionStartupTargetConsumptionRecords) (intrusionStartupTargetLoaded, error) {
	var loaded intrusionStartupTargetLoaded
	for i, raw := range r.Raw {
		p := r.Pins[i]
		if !p.Exists || p.Label != intrusionStartupTargetRecordNames[i] || p.Device == 0 || p.Inode == 0 || p.Mode != 0600 || p.UID != 0 || p.GID != 0 || p.Modified <= 0 || p.Changed <= 0 || p.Size != int64(len(raw)) || p.SHA256 != hardeningJournalDigest(raw) || len(raw) == 0 || len(raw) > 32<<10 {
			return loaded, errors.New("目标联合读取缺原完整安全记录身份")
		}
		for j := 0; j < i; j++ {
			if p.Device == r.Pins[j].Device && p.Inode == r.Pins[j].Inode {
				return loaded, errors.New("目标联合记录不是独立原文件")
			}
		}
	}
	d, err := intrusionStartupTargetDecisionDecode(r.Raw[0], g, guard)
	if err != nil {
		return loaded, err
	}
	if !intrusionStartupRestartScopeValid(ledger.Scope) || ledger.Scope != intrusionStartupHandoffIdentity(g, guard, ledger.Scope.ModelSHA, ledger.Scope.OriginSHA) {
		return loaded, errors.New("目标联合读取缺原完整交接范围")
	}
	var accepted intrusionStartupTargetAcceptance
	if decodeIntrusionV2JSON(r.Raw[1], &accepted) != nil || decodeIntrusionV2JSON(r.Raw[2], &loaded) != nil {
		return loaded, errors.New("目标联合消费或加载记录不完整")
	}
	for i, value := range []any{accepted, loaded} {
		raw, e := intrusionStartupTargetCanonical(value)
		if e != nil || !bytes.Equal(raw, r.Raw[i+1]) {
			return loaded, errors.New("目标联合消费或加载记录不是原规范字节")
		}
	}
	for i, a := range []intrusionStartupTargetAcceptance{accepted, loaded.intrusionStartupTargetAcceptance} {
		state, minimum := "accepted", d.CreatedBoottime
		if ledger.Restart.ArmedBoottime > minimum {
			minimum = ledger.Restart.ArmedBoottime
		}
		if i == 1 {
			state, minimum = "loaded", accepted.Boottime
		}
		if a.Format != 1 || a.State != state || a.DecisionSHA != r.Pins[0].SHA256 || a.ClaimSHA != ledger.ClaimPin.SHA256 || a.Identity != ledger.Claim || a.Boottime < minimum || a.Boottime >= d.Deadline || a.WallNS <= 0 {
			return loaded, errors.New("目标联合消费/加载不属于同一原决定和实际接收")
		}
	}
	if loaded.AcceptedSHA != r.Pins[1].SHA256 || loaded.Factory != d.Factory || loaded.RecipeSHA != d.RecipeSHA || loaded.WallNS < accepted.WallNS {
		return loaded, errors.New("目标联合加载缺原消费、时间或完整目标图像绑定")
	}
	return loaded, nil
}

func (s *Service) readIntrusionStartupTargetConsumptionRecords(g intrusionBackendGuard, guard []byte, ledger intrusionStartupRestartLedger) (out intrusionStartupTargetConsumptionRecords, err error) {
	_, previous, err := s.readIntrusionStartupTargetConsumption(g, guard, ledger)
	if err != nil {
		return out, err
	}
	root, _, err := s.intrusionStartupTargetRoot(g, false)
	if err != nil {
		return out, err
	}
	defer root.Close()
	if err = readIntrusionStartupTargetInventory(root); err != nil {
		return out, err
	}
	for i, name := range intrusionStartupTargetRecordNames {
		out.Raw[i], out.Pins[i], err = intrusionRejoinRead(root, name, name, 32<<10)
		if err != nil {
			return out, err
		}
	}
	if !bytes.Equal(previous, out.Raw[2]) {
		return out, errors.New("目标加载记录在本次读取期间改变")
	}
	_, err = qualifyIntrusionStartupTargetConsumptionRecords(g, guard, ledger, out)
	return out, err
}

// Format 4 has its own joint qualification. The format-3 observation remains
// unchanged and cannot certify a new-format target by omitting its load proof.
func qualifyIntrusionStartupLoadedTargetPair(g intrusionBackendGuard, guard []byte, ledger intrusionStartupRestartLedger,
	r intrusionStartupTargetConsumptionRecords, first, second intrusionStartupReplacementProof, a, b intrusionBackendPhaseLive,
	k1, k2 intrusionBackendKernelObservation, generation uint32) (out intrusionStartupTargetCoverage, err error) {
	loaded, err := qualifyIntrusionStartupTargetConsumptionRecords(g, guard, ledger, r)
	if err != nil {
		return out, err
	}
	if first.Boottime < loaded.Boottime || first.WallNS < loaded.WallNS {
		return out, errors.New("目标防护观察早于原实际加载记录")
	}
	out, err = qualifyIntrusionStartupTargetPairForFormat(g, guard, ledger, first, second, a, b, k1, k2, generation, 4)
	if err != nil {
		return out, err
	}
	out.State = "current_loaded_target_observed"
	out.DecisionSHA256, out.AcceptedSHA256, out.LoadedSHA256 = r.Pins[0].SHA256, r.Pins[1].SHA256, r.Pins[2].SHA256
	return out, nil
}

// One original GET, then current receipt/runtime/file/ticket/kernel reads.
// A lost reply leaves all original evidence and cannot cause another dispatch.
// The whole operation shares one fixed 30-second observation budget.
func (s *Service) observeIntrusionStartupLoadedTargetCoverage(ctx context.Context, lock *os.File, g intrusionBackendGuard, guard []byte,
	c *intrusionNftCAS, ledger intrusionStartupRestartLedger,
	readKernel func(context.Context, uint32) (intrusionBackendKernelObservation, error)) (out intrusionStartupTargetCoverage, err error) {
	if ctx.Err() != nil {
		return out, ctx.Err()
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	if g.Startup == nil || g.Startup.Format != 4 || g.Protection == nil || c == nil || readKernel == nil || c.ns != g.Protection.NetNS || c.ns != ledger.Scope.NetNS || c.ns != intrusionTargetNetNS() {
		return out, errors.New("目标加载联合观察缺固定原范围或完整读取")
	}
	if err = s.intrusionBackendGuardIdentity(lock, g, guard); err != nil {
		return out, err
	}
	if _, err = s.readIntrusionStartupLoadedTargetView(ctx, lock, g, guard, ledger); err != nil {
		return out, err
	}
	loaded, raw, err := s.queryIntrusionStartupTargetLoaded(ctx, lock, g, guard, ledger)
	if err != nil {
		return out, err
	}
	records, err := s.readIntrusionStartupTargetConsumptionRecords(g, guard, ledger)
	if err != nil || !bytes.Equal(records.Raw[2], raw) {
		return out, errors.New("目标加载查询与原文件读取不一致")
	}
	accepted, err := qualifyIntrusionStartupTargetConsumptionRecords(g, guard, ledger, records)
	if err != nil || !reflect.DeepEqual(accepted, loaded) {
		return out, errors.New("目标加载查询不是同一原记录")
	}
	return s.observeIntrusionStartupTargetCoverageWithLoad(ctx, lock, g, guard, c, ledger, readKernel, &records)
}
