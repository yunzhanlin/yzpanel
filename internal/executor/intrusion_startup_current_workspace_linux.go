//go:build linux

package executor

import (
	"bytes"
	"errors"
	"os"
	"reflect"

	"local/panel/internal/core"
)

// Read-only original identity. Never call the EX writer's RequireLock from a
// workspace GET: even an attempted upgrade could release its shared lease.
func (s *Service) intrusionBackendWorkspacePendingCurrent(l *os.File, g intrusionBackendGuard, b []byte) error {
	if l == nil {
		return errors.New("目标工作区缺原共享观察锁")
	}
	if e := s.intrusionObservationLockCurrent(l); e != nil {
		return e
	}
	actual, raw, e := s.intrusionBackendGuardPending()
	if e != nil || !reflect.DeepEqual(actual, g) || !bytes.Equal(raw, b) {
		return errors.Join(errors.New("目标工作区原pending改变"), e)
	}
	if _, prepared, e := s.intrusionBackendPlanRead(g.ID); e != nil || !bytes.Equal(prepared, g.Preparation) {
		return errors.Join(errors.New("目标工作区缺原准备计划"), e)
	}
	return s.intrusionObservationLockCurrent(l)
}

// Historical view only. It deliberately makes no current process, ticket or
// native health claim and cannot grant RecoveryPermitted. Both private roots
// and the actual closing owner must qualify, not just the terminal filename.
func (s *Service) intrusionStartupCurrentTargetHistoryView(id string) (row intrusionTransactionObservation, err error) {
	image, err := s.intrusionBackendHistoryImageRead()
	if err != nil {
		return row, err
	}
	if err = intrusionBackendHistoryValidate(image); err != nil {
		return row, err
	}
	name := intrusionStartupTerminals + "/" + id + ".json"
	parsed, err := qualifyIntrusionStartupTargetTerminalHistory(image, image.Data[name], id)
	if err != nil {
		return row, err
	}
	pin := image.Pins[name]
	pin.Label = id + ".json"
	p := intrusionStartupPublishedCurrentTargetTerminal{parsed, pin}
	g, err := intrusionStartupCurrentPublishedGuard(p)
	if err != nil {
		return row, err
	}
	archive, err := decodeIntrusionStartupTargetArchiveProtocol(image.Data[intrusionStartupArchiveDirectory+"/"+parsed.record.Archive.Label])
	if err != nil {
		return row, err
	}
	a := intrusionStartupProtocolTargetArchive{archive, parsed.record.Archive}
	records, err := intrusionStartupClosureImage(image, parsed.record, g, false, nil)
	if err != nil || !records.ReceiptPin.Exists || records.Authorization.Format != 2 || !core.ValidID(records.Authorization.RecoveryJobID) {
		return row, errors.Join(errors.New("目标恢复历史缺实际关闭身份和完整同步回执"), err)
	}
	physical, first, err := s.openIntrusionRetiredFactoryWithOriginal(g, p, a)
	if err != nil {
		return row, err
	}
	physical.Close()
	again, pin, err := s.readIntrusionStartupTargetTerminal(id)
	if err != nil || pin != p.pin || !bytes.Equal(again.raw, p.candidate.raw) {
		return row, errors.Join(errors.New("目标恢复历史读取期间原终态改变"), err)
	}
	after, err := s.intrusionBackendHistoryImageRead()
	if err != nil || !reflect.DeepEqual(image, after) {
		return row, errors.Join(errors.New("目标恢复历史关闭原件改变"), err)
	}
	physical, second, err := s.openIntrusionRetiredFactoryWithOriginal(g, p, a)
	if err != nil {
		return row, err
	}
	physical.Close()
	if !reflect.DeepEqual(first, second) {
		return row, errors.New("目标恢复历史物理配置原件改变")
	}
	return intrusionTransactionObservation{
		ID: id, SHA256: p.candidate.record.Pending.SHA256, Action: "backend-migration",
		StartedAt: g.StartedAt, FinishedAt: records.Receipt.ClosedAt, State: intrusionStartupTargetTerminalState,
		BeforeSettings: map[string]int{}, TargetSettings: map[string]int{}, BeforePorts: []int{}, TargetPorts: []int{}, SSHObservedPorts: []int{},
		RecoveryJobID: records.Authorization.RecoveryJobID,
		Detail:        "目标后端恢复事务已闭合；这是历史回执，当前防护与软件安装状态须另行核对",
	}, nil
}
