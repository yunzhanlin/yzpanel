//go:build linux

package executor

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"reflect"

	"local/panel/internal/core"
)

const intrusionStartupTerminals = "intrusion-startup-terminals"
const intrusionStartupTerminalState = "previous_backend_recovered"

type intrusionStartupTerminal struct {
	Format        int                            `json:"format"`
	State         string                         `json:"state"`
	Guard         []byte                         `json:"guard"`
	RecoveryJobID string                         `json:"recovery_job_id"`
	Pending       intrusionRejoinPin             `json:"pending"`
	Archive       intrusionRejoinPin             `json:"archive"`
	Intent        intrusionRejoinPin             `json:"intent"`
	Retired       [3]intrusionRejoinPin          `json:"retired"`
	Original      [4]intrusionRejoinPin          `json:"original"`
	Manager       intrusionRejoinManagerIdentity `json:"manager"`
	Generation    uint32                         `json:"generation"`
	ActiveBans    int                            `json:"active_bans"`
	FinishedAt    string                         `json:"finished_at"`
}

func intrusionStartupTerminalDecode(raw []byte, id string) (t intrusionStartupTerminal, g intrusionBackendGuard, err error) {
	bad := errors.New("启动恢复终态缺完整原任务、退役或服务观察")
	if len(raw) == 0 || len(raw) > intrusionBackendArmBytes || !intrusionStartupRestartCanonical(raw, &t) ||
		t.Format != 1 || t.State != intrusionStartupTerminalState || !core.ValidID(t.RecoveryJobID) ||
		t.RecoveryJobID == id || !hardeningCanonicalTime(t.FinishedAt) || t.ActiveBans < 0 || t.ActiveBans > 512 {
		return t, g, bad
	}
	g, err = intrusionBackendGuardDecode(t.Guard)
	if err != nil || g.ID != id || g.Protection == nil || g.Startup == nil || g.Startup.Format != 3 ||
		t.Pending.Label != intrusionPendingName || !t.Pending.Exists || t.Pending.Mode != 0600 ||
		t.Pending.SHA256 != hardeningJournalDigest(t.Guard) || t.Pending.Size != int64(len(t.Guard)) ||
		t.Archive.Label != intrusionBackendOperationName(g)+".json" || t.Intent.Label != intrusionStartupRetirementIntentLeaf ||
		t.Manager.ControlGroup != g.Startup.Manager.ControlGroup || t.Manager.InvocationID == g.Startup.Manager.InvocationID ||
		t.Generation <= g.Protection.BeforeGeneration || t.FinishedAt < g.StartedAt {
		return t, g, errors.Join(bad, err)
	}
	var ob intrusionBackendObservation
	ob.Legacy.PID, ob.Legacy.ProcessStart = t.Manager.PID, t.Manager.Start
	if !intrusionRejoinManagerValid(t.Manager, ob) {
		return t, g, bad
	}
	for _, pin := range []intrusionRejoinPin{t.Pending, t.Archive, t.Intent} {
		if !pin.Exists || pin.UID != 0 || pin.GID != 0 || pin.Inode == 0 || pin.Mode != 0600 ||
			pin.Size < 1 || !intrusionBackendDigestValid(pin.SHA256) {
			return t, g, bad
		}
	}
	return t, g, nil
}

func (s *Service) intrusionStartupTerminalRead(id string) (intrusionStartupTerminal, []byte, error) {
	var t intrusionStartupTerminal
	if !core.ValidID(id) {
		return t, nil, errors.New("启动恢复终态缺原任务身份")
	}
	root, err := s.intrusionJournalRoot()
	if err != nil {
		return t, nil, err
	}
	defer root.Close()
	dir, _, err := intrusionBackendOpenPrivate(root, intrusionStartupTerminals, false)
	if err != nil {
		return t, nil, err
	}
	defer dir.Close()
	name := id + ".json"
	raw, pin, err := intrusionRejoinRead(dir, name, name, intrusionBackendArmBytes)
	if err != nil {
		return t, nil, err
	}
	if !pin.Exists {
		return t, nil, os.ErrNotExist
	}
	if pin.Mode != 0600 || !s.intrusionManifestAnchorCurrent(root) {
		return t, nil, errors.New("启动恢复终态路径或权限改变")
	}
	t, _, err = intrusionStartupTerminalDecode(raw, id)
	return t, raw, err
}

func intrusionStartupTerminalOriginalPaths(op string) [4]string {
	observer := intrusionBackendRecoveryDirectory + "/" + op + "/"
	return [4]string{intrusionBackendOperations + "/" + op + "/guard.json",
		observer + "arm.json", observer + "fence.json", observer + "observation.json"}
}

func publishIntrusionStartupTerminal(ctx context.Context, root *os.Root, g intrusionBackendGuard, t intrusionStartupTerminal, check func(context.Context) error) ([]byte, error) {
	raw, err := json.Marshal(t)
	if err != nil {
		return nil, err
	}
	raw = append(raw, '\n')
	if _, _, err = intrusionStartupTerminalDecode(raw, g.ID); err != nil {
		return nil, err
	}
	dir, _, err := intrusionBackendOpenPrivate(root, intrusionStartupTerminals, true)
	if err != nil {
		return nil, err
	}
	defer dir.Close()
	f, err := dir.Open(".")
	if err != nil {
		return nil, err
	}
	names, err := f.Readdirnames(intrusionStartupArchiveCount)
	f.Close()
	if err != nil && !errors.Is(err, io.EOF) || len(names) >= intrusionStartupArchiveCount {
		return nil, errors.New("启动恢复终态库存已满")
	}
	return raw, linkIntrusionStartupRecord(ctx, dir, g.ID+".json", raw, check)
}

// The historical terminal is durable before the original latch is removed.
// A prior publication only authorizes readback; current health is rechecked
// under the original lock before closing, even after a lost reply.
func (s *Service) closeIntrusionStartupRecovery(ctx context.Context, lock *os.File, g intrusionBackendGuard, guard []byte, recovery string,
	verified intrusionStartupVerifiedArchive, health intrusionStartupSteadyHealth) error {
	root, err := s.intrusionJournalRoot()
	if err != nil {
		return err
	}
	defer root.Close()
	pendingRaw, pending, err := intrusionRejoinRead(root, intrusionPendingName, intrusionPendingName, intrusionBackendGuardBytes)
	if err != nil || !pending.Exists || !bytes.Equal(pendingRaw, guard) {
		return errors.Join(errors.New("启动闭合缺原守卫inode"), err)
	}
	anchor := func(ctx context.Context) error {
		if err := s.intrusionStartupNoBackendDispatch(lock, g, guard); err != nil {
			return err
		}
		_, pin, err := intrusionRejoinRead(root, intrusionPendingName, intrusionPendingName, intrusionBackendGuardBytes)
		if err != nil || pin != pending || !s.intrusionManifestAnchorCurrent(root) {
			return errors.Join(errors.New("启动闭合期间原守卫身份改变"), err)
		}
		return ctx.Err()
	}
	t, terminalRaw, err := s.intrusionStartupTerminalRead(g.ID)
	if errors.Is(err, os.ErrNotExist) {
		image, err := s.intrusionBackendHistoryImageRead()
		if err != nil {
			return err
		}
		op := intrusionBackendOperationName(g)
		prefix := intrusionStartupRetiredDirectory + "/" + op + "/"
		intent := image.Pins[prefix+intrusionStartupRetirementIntentLeaf]
		intent.Label = intrusionStartupRetirementIntentLeaf
		t = intrusionStartupTerminal{
			Format: 1, State: intrusionStartupTerminalState, Guard: guard, RecoveryJobID: recovery,
			Pending: pending, Archive: verified.pin, Intent: intent, Manager: health.Manager,
			Generation: health.Generation, ActiveBans: health.ActiveBans, FinishedAt: core.Now(),
		}
		for i, name := range intrusionStartupArchiveRoots {
			t.Retired[i] = image.Pins[prefix+name+"/"]
		}
		for i, name := range intrusionStartupTerminalOriginalPaths(op) {
			t.Original[i] = image.Pins[name]
		}
		candidate, err := json.Marshal(t)
		if err != nil {
			return err
		}
		name := intrusionStartupTerminals + "/" + g.ID + ".json"
		image.Pins[intrusionStartupTerminals+"/"] = intrusionRejoinPin{Label: intrusionStartupTerminals + "/", Exists: true}
		image.Data[name] = append(candidate, '\n')
		image.Pins[name] = intrusionRejoinPin{Label: name, Exists: true, Size: int64(len(image.Data[name])), SHA256: hardeningJournalDigest(image.Data[name])}
		if err = intrusionBackendHistoryValidate(image); err != nil {
			return err
		}
		terminalRaw, err = publishIntrusionStartupTerminal(ctx, root, g, t, anchor)
		if err != nil {
			return err
		}
	} else if err != nil {
		return err
	}
	if !bytes.Equal(t.Guard, guard) || t.Pending != pending || t.Archive != verified.pin {
		return errors.New("启动闭合与原不可变终态冲突")
	}
	if err = s.intrusionBackendClosedHistoryAdmission(); err != nil {
		return err
	}
	fresh, err := s.withIntrusionStartupReplacementArchive(ctx, lock, g, guard, func(a intrusionStartupArchivedReplacement) error {
		var err error
		health, err = s.observeIntrusionStartupSteadyHealth(ctx, g, a)
		return err
	})
	if err != nil || fresh == nil || fresh.pin != verified.pin {
		return errors.Join(errors.New("启动闭合缺当前服务与原退役的再次核对"), err)
	}
	_, again, err := s.intrusionStartupTerminalRead(g.ID)
	if err != nil || !bytes.Equal(again, terminalRaw) {
		return errors.Join(errors.New("关闭前原启动终态改变"), err)
	}
	if err = anchor(ctx); err != nil {
		return err
	}
	if err = s.intrusionBackendClosedHistoryAdmission(); err != nil {
		return err
	}
	var current intrusionBackendObservation
	current.Legacy.PID, current.Legacy.ProcessStart = health.Manager.PID, health.Manager.Start
	manager, err := s.readIntrusionRejoinManager(ctx, current)
	if err != nil || manager != health.Manager {
		return errors.Join(errors.New("关闭前永久服务进程身份改变"), err)
	}
	channel, err := openIntrusionNftCAS()
	if err != nil {
		return err
	}
	defer channel.Close()
	generation, err := channel.generation(ctx)
	if err != nil || generation != health.Generation || ctx.Err() != nil {
		return errors.Join(errors.New("关闭前永久防护代次改变"), err, ctx.Err())
	}
	if err = root.Remove(intrusionPendingName); err != nil {
		return err
	}
	if err = hardeningJournalSync(root); err != nil {
		return err
	}
	return s.confirmIntrusionStartupClosed(t)
}

func (s *Service) confirmIntrusionStartupClosed(t intrusionStartupTerminal) error {
	g, err := intrusionBackendGuardDecode(t.Guard)
	if err != nil {
		return err
	}
	current, _, err := s.intrusionStartupTerminalRead(g.ID)
	if err != nil || !reflect.DeepEqual(current, t) {
		return errors.Join(errors.New("关闭后原启动终态无法核对"), err)
	}
	return s.intrusionPendingAdmission()
}
