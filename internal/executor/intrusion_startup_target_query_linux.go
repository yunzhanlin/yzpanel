//go:build linux

package executor

import (
	"bytes"
	"context"
	"errors"
	"os"
	"reflect"
)

// This type is only a read-only prefix for one bounded target-loaded GET.
// It is intentionally distinct from a fully loaded mutation/recovery ledger.
type intrusionStartupTargetQueryLedger struct {
	ledger intrusionStartupRestartLedger
	state  intrusionStartupTargetQueryState
}

type intrusionStartupTargetQueryState struct {
	Directory intrusionRejoinPin
	Decision  intrusionRejoinPin
	Accepted  intrusionRejoinPin
	Loaded    intrusionRejoinPin
}

func (s *Service) readIntrusionStartupTargetQueryState(g intrusionBackendGuard, guard []byte, ledger intrusionStartupRestartLedger) (out intrusionStartupTargetQueryState, err error) {
	canonical, err := intrusionBackendGuardEncode(g)
	if err != nil || g.Startup == nil || g.Startup.Format != 4 || !bytes.Equal(canonical, guard) ||
		!intrusionStartupRestartScopeValid(ledger.Scope) || ledger.Scope != intrusionStartupHandoffIdentity(g, guard, ledger.Scope.ModelSHA, ledger.Scope.OriginSHA) || !ledger.ClaimPin.Exists {
		return out, errors.New("首次目标查询缺原完整格式4接收范围")
	}
	root, _, err := s.intrusionStartupTargetRoot(g, false)
	if err != nil {
		return out, err
	}
	defer root.Close()
	out.Directory, err = intrusionStartupSteadyDirectoryPin(root, "target/")
	if err != nil {
		return out, err
	}
	if err = readIntrusionStartupTargetInventory(root); err != nil {
		return out, err
	}
	var decision intrusionStartupTargetDecision
	raw, pin, err := readIntrusionStartupTargetRecord(root, intrusionStartupTargetDecisionLeaf, &decision)
	out.Decision = pin
	if err != nil || !pin.Exists {
		return out, errors.Join(errors.New("首次目标查询缺原决定"), err)
	}
	if _, err = intrusionStartupTargetDecisionDecode(raw, g, guard); err != nil {
		return out, err
	}
	var accepted intrusionStartupTargetAcceptance
	_, out.Accepted, err = readIntrusionStartupTargetRecord(root, intrusionStartupTargetAcceptedLeaf, &accepted)
	minimum := decision.CreatedBoottime
	if ledger.Restart.ArmedBoottime > minimum {
		minimum = ledger.Restart.ArmedBoottime
	}
	if err != nil || !out.Accepted.Exists || accepted.Format != 1 || accepted.State != "accepted" || accepted.DecisionSHA != out.Decision.SHA256 ||
		accepted.ClaimSHA != ledger.ClaimPin.SHA256 || accepted.Identity != ledger.Claim || accepted.Boottime < minimum || accepted.Boottime >= decision.Deadline || accepted.WallNS <= 0 {
		return out, errors.Join(errors.New("首次目标查询未取得同一原决定及实际接收"), err)
	}
	current, err := s.readIntrusionStartupTargetFile(g)
	if err != nil || current != decision.Factory {
		return out, errors.Join(errors.New("首次目标查询的原目标文件已变"), err)
	}
	actual, err := s.readIntrusionStartupTargetFactory(g, guard)
	if err != nil || actual != decision.FactoryRecordsSHA {
		return out, errors.Join(errors.New("首次目标查询的原配置确认已变"), err)
	}
	// Only positively absent loaded.json admits the first GET. Any existing
	// partial, unsafe or invalid record must fail rather than be repaired.
	_, out.Loaded, err = intrusionRejoinRead(root, intrusionStartupTargetLoadedLeaf, intrusionStartupTargetLoadedLeaf, 32<<10)
	if err != nil {
		return out, err
	}
	if out.Loaded.Exists {
		if _, _, err = s.readIntrusionStartupTargetConsumption(g, guard, ledger); err != nil {
			return out, err
		}
	}
	for _, item := range []struct {
		name string
		pin  intrusionRejoinPin
	}{{intrusionStartupTargetDecisionLeaf, out.Decision}, {intrusionStartupTargetAcceptedLeaf, out.Accepted}, {intrusionStartupTargetLoadedLeaf, out.Loaded}} {
		_, pin, e := intrusionRejoinRead(root, item.name, item.name, 32<<10)
		if e != nil || pin != item.pin {
			return out, errors.Join(errors.New("首次目标查询的原记录读取期间改变"), e)
		}
	}
	directory, err := intrusionStartupSteadyDirectoryPin(root, "target/")
	if err != nil || directory != out.Directory {
		return out, errors.Join(errors.New("首次目标查询的原目标目录改变"), err)
	}
	return out, nil
}

func (c *intrusionStartupFileControl) readStartupTargetQueryLedger(definition, handoff *os.Root) (out intrusionStartupTargetQueryLedger, err error) {
	if c.g.Startup == nil || c.g.Startup.Format != 4 {
		return out, errors.New("首次目标查询账簿不属于格式4")
	}
	out.ledger, err = c.readStartupReplacementLedgerForPurpose(definition, handoff, true)
	if err != nil {
		return out, err
	}
	out.state, err = c.s.readIntrusionStartupTargetQueryState(c.g, c.guard, out.ledger)
	return out, err
}

func (c *intrusionStartupFileControl) confirmStartupTargetLoaded(ctx context.Context, definition, handoff *os.Root, original intrusionStartupTargetQueryLedger) (out intrusionStartupTargetConsumptionRecords, err error) {
	if err = ctx.Err(); err != nil {
		return out, err
	}
	if err = c.s.intrusionBackendGuardIdentity(c.lock, c.g, c.guard); err != nil {
		return out, err
	}
	current, err := c.readStartupTargetQueryLedger(definition, handoff)
	if err != nil || !reflect.DeepEqual(current.ledger, original.ledger) ||
		current.state.Directory != original.state.Directory || current.state.Decision != original.state.Decision || current.state.Accepted != original.state.Accepted ||
		original.state.Loaded.Exists && current.state.Loaded != original.state.Loaded {
		return out, errors.Join(errors.New("首次目标确认的原接收或决定改变"), err)
	}
	loadedPin := current.state.Loaded
	if !current.state.Loaded.Exists {
		// Exactly one GET; unknown response returns immediately. No action,
		// factory write, restart or second GET is available in this operation.
		if _, _, loadedPin, err = c.s.queryIntrusionStartupTargetLoadedPinned(ctx, c.lock, c.g, c.guard, current.ledger); err != nil {
			return out, err
		}
	}
	again, err := c.readStartupTargetQueryLedger(definition, handoff)
	if err != nil || !reflect.DeepEqual(again.ledger, current.ledger) || !again.state.Loaded.Exists ||
		again.state.Directory != original.state.Directory || again.state.Decision != original.state.Decision || again.state.Accepted != original.state.Accepted ||
		loadedPin != again.state.Loaded {
		return out, errors.Join(errors.New("首次目标确认回复后原账簿或目标记录改变"), err)
	}
	out, err = c.s.readIntrusionStartupTargetConsumptionRecords(c.g, c.guard, again.ledger)
	if err != nil || out.Pins[2] != again.state.Loaded {
		return out, errors.Join(errors.New("首次目标确认未取得同一完整加载原件"), err)
	}
	return out, ctx.Err()
}
