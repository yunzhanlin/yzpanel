//go:build linux

package executor

import (
	"context"
	"errors"
	"os"

	"local/panel/internal/core"
)

const (
	intrusionStartupSteadyLoadIntentLeaf   = "steady.load.intent.json"
	intrusionStartupSteadyLoadAckLeaf      = "steady.load.ack.json"
	intrusionStartupSteadyLoadObservedLeaf = "steady.load.observed.json"
)

type intrusionStartupSteadyLoadIntent struct {
	Format       int    `json:"format"`
	ClaimSHA     string `json:"claim_sha256"`
	FilesSHA     string `json:"files_sha256"`
	ManagerOwner string `json:"manager_owner"`
	At           string `json:"at"`
}

type intrusionStartupSteadyLoadRecords struct {
	intent   intrusionStartupSteadyLoadIntent
	pin      intrusionRejoinPin
	ack      intrusionRejoinPin
	observed intrusionRejoinPin
}

func readIntrusionStartupSteadyLoad(definition *os.Root, files intrusionRejoinPin, plan *intrusionStartupPlan, ledger intrusionStartupRestartLedger) (out intrusionStartupSteadyLoadRecords, err error) {
	raw, pin, err := intrusionStartupReadRestartRecord(definition, intrusionStartupSteadyLoadIntentLeaf, 8192)
	if err != nil {
		return out, err
	}
	out.pin = pin
	if pin.Exists && (!intrusionStartupRestartCanonical(raw, &out.intent) || out.intent.Format != 1 ||
		out.intent.FilesSHA != files.SHA256 || out.intent.ClaimSHA != ledger.ClaimPin.SHA256 ||
		out.intent.ManagerOwner != ledger.Restart.ManagerOwner || !hardeningCanonicalTime(out.intent.At)) {
		return out, errors.New("持久启动加载意图未绑定原文件和接收")
	}
	for i, name := range [2]string{intrusionStartupSteadyLoadAckLeaf, intrusionStartupSteadyLoadObservedLeaf} {
		raw, rpin, err := intrusionStartupReadRestartRecord(definition, name, 24<<10)
		if err != nil {
			return out, err
		}
		if !rpin.Exists {
			continue
		}
		state := [2]string{"ack", "observed"}[i]
		var r intrusionStartupDefinitionReceipt
		if !pin.Exists || !intrusionStartupRestartCanonical(raw, &r) || r.Format != 1 || r.IntentSHA != pin.SHA256 ||
			r.State != state || !hardeningCanonicalTime(r.At) || r.At < out.intent.At {
			return out, errors.New("持久启动加载回执未绑定原意图")
		}
		if i == 0 {
			if r.Properties != "" {
				return out, errors.New("持久启动加载确认含未知观察数据")
			}
			out.ack = rpin
			continue
		}
		view, err := decodeIntrusionStartupReplacementDefinition(r.Properties, plan, ledger.Claim, true)
		if err != nil || view.Kind != "steady" {
			return out, errors.Join(errors.New("持久启动观察不是原接收进程的永久定义"), err)
		}
		out.observed = rpin
	}
	return out, nil
}

// A saved intent permits only observation. If the reply was lost, the current
// permanent definition can close observation without manufacturing an ACK.
func loadIntrusionStartupSteadyDefinition(
	ctx context.Context, definition *os.Root, files intrusionRejoinPin, plan *intrusionStartupPlan,
	ledger intrusionStartupRestartLedger, inspect func(context.Context) (intrusionStartupDefinitionView, error),
	reload func(context.Context, string) error,
) error {
	if !files.Exists || !intrusionBackendDigestValid(files.SHA256) || !ledger.ClaimPin.Exists ||
		!intrusionStartupBusOwnerPattern.MatchString(ledger.Restart.ManagerOwner) || inspect == nil || reload == nil {
		return errors.New("持久启动加载缺原接收、文件或管理器")
	}
	read := func() (intrusionStartupSteadyLoadRecords, error) {
		return readIntrusionStartupSteadyLoad(definition, files, plan, ledger)
	}
	records, err := read()
	if err != nil {
		return err
	}
	var dispatchErr error
	if !records.pin.Exists {
		view, err := inspect(ctx)
		if err != nil || view.Kind != "owned" {
			return errors.Join(errors.New("持久启动加载前未观察到原临时定义"), err)
		}
		intent := intrusionStartupSteadyLoadIntent{1, ledger.ClaimPin.SHA256, files.SHA256, ledger.Restart.ManagerOwner, core.Now()}
		raw, err := writeIntrusionStartupRestartRecord(definition, intrusionStartupSteadyLoadIntentLeaf, intent)
		if err != nil {
			return err
		}
		view, err = inspect(ctx)
		if err != nil || view.Kind != "owned" {
			return errors.Join(errors.New("持久启动加载派发前原定义不同"), err)
		}
		records, err = read()
		if err != nil || records.pin.SHA256 != hardeningJournalDigest(raw) || records.ack.Exists || records.observed.Exists {
			return errors.Join(errors.New("持久启动加载派发前原记录改变"), err)
		}
		if err = ctx.Err(); err != nil {
			return err
		}
		dispatchErr = reload(ctx, intent.ManagerOwner)
		if dispatchErr == nil {
			ack := intrusionStartupDefinitionReceipt{1, records.pin.SHA256, "ack", "", core.Now()}
			if _, err = writeIntrusionStartupRestartRecord(definition, intrusionStartupSteadyLoadAckLeaf, ack); err != nil {
				return err
			}
		}
	}
	view, err := inspect(ctx)
	if err != nil || view.Kind != "steady" || view.Dirty {
		return errors.Join(errors.New("持久启动加载尚未确认，保留原意图"), dispatchErr, err)
	}
	again, err := read()
	if err != nil || again.pin != records.pin {
		return errors.Join(errors.New("持久启动观察期间原意图改变"), err)
	}
	if again.observed.Exists {
		return nil
	}
	observed := intrusionStartupDefinitionReceipt{1, again.pin.SHA256, "observed", view.Raw, core.Now()}
	_, err = writeIntrusionStartupRestartRecord(definition, intrusionStartupSteadyLoadObservedLeaf, observed)
	return err
}
