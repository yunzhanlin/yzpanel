//go:build linux

package executor

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"reflect"
	"strconv"
	"time"

	"golang.org/x/sys/unix"
)

type intrusionStartupCurrentFinalCheck func(context.Context, intrusionStartupCurrentTargetHealth, func() error) error

func (s *Service) withIntrusionStartupCurrentFinalNative(ctx context.Context, g intrusionBackendGuard, h intrusionStartupCurrentTargetHealth, finish func() error) error {
	if finish == nil || g.Protection == nil || ctx.Err() != nil {
		return errors.Join(errors.New("关闭缺原范围或最终动作"), ctx.Err())
	}
	p, e := intrusionBackendPlanDecode(g.Preparation, g.ID)
	if e != nil {
		return e
	}
	boot, e := os.ReadFile(s.systemPath("/proc/sys/kernel/random/boot_id"))
	var host unix.Stat_t
	if e != nil || string(boot) != p.BootID+"\n" || unix.Stat("/proc/1/ns/net", &host) != nil || host.Ino != g.Protection.NetNS || intrusionTargetNetNS() != g.Protection.NetNS {
		return errors.New("最后关闭不是原boot与主网络命名空间")
	}
	pid, e := strconv.Atoi(h.Runtime.Manager.PID)
	if e != nil {
		return e
	}
	fd, e := unix.PidfdOpen(pid, 0)
	if e != nil {
		return e
	}
	defer unix.Close(fd)
	alive := func() error {
		poll := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}
		if _, e := unix.Poll(poll, 0); e != nil || poll[0].Revents != 0 {
			return errors.Join(errors.New("关闭前当前pidfd已结束或未知"), e)
		}
		return nil
	}
	if e = alive(); e != nil {
		return e
	}
	var ob intrusionBackendObservation
	ob.Legacy.PID, ob.Legacy.ProcessStart = h.Runtime.Manager.PID, h.Runtime.Manager.Start
	manager, e := s.readIntrusionRejoinManager(ctx, ob)
	if e != nil || manager != h.Runtime.Manager {
		return errors.Join(errors.New("关闭前当前服务完整身份改变"), e)
	}
	channel, e := openIntrusionNftCAS()
	if e != nil {
		return e
	}
	defer channel.Close()
	generation, e := channel.generation(ctx)
	if e != nil || generation != h.Runtime.Generation {
		return errors.Join(errors.New("关闭前完整防护代次改变"), e)
	}
	if e = alive(); e != nil {
		return e
	}
	if e = ctx.Err(); e != nil {
		return e
	}
	return finish()
}

func (s *Service) intrusionStartupClosureDir(root *os.Root, g intrusionBackendGuard, create bool) (*os.Root, error) {
	top, _, e := intrusionBackendOpenPrivate(root, intrusionStartupClosures, create)
	if e != nil {
		return nil, e
	}
	defer top.Close()
	dir, _, e := intrusionBackendOpenPrivate(top, intrusionBackendOperationName(g), create)
	return dir, e
}

// Only the exact current operation may be incomplete here; all retained
// foreign operations still require complete authorization and receipt.
func (s *Service) intrusionStartupClosingImage(g intrusionBackendGuard, p intrusionStartupPublishedCurrentTargetTerminal) (intrusionBackendHistoryImage, intrusionStartupClosureRecords, error) {
	return s.intrusionStartupClosingImageContext(context.Background(), g, p)
}

func (s *Service) intrusionStartupClosingImageContext(ctx context.Context, g intrusionBackendGuard, p intrusionStartupPublishedCurrentTargetTerminal) (intrusionBackendHistoryImage, intrusionStartupClosureRecords, error) {
	if e := ctx.Err(); e != nil {
		return intrusionBackendHistoryImage{}, intrusionStartupClosureRecords{}, e
	}
	var empty intrusionBackendHistoryImage
	var records intrusionStartupClosureRecords
	stored, pin, e := s.readIntrusionStartupTargetTerminal(g.ID)
	if e != nil || pin != p.pin || !bytes.Equal(stored.raw, p.candidate.raw) {
		return empty, records, errors.Join(errors.New("关闭原发布终态不同"), e)
	}
	image, e := s.intrusionBackendHistoryImageReadContext(ctx)
	if e != nil {
		return image, records, e
	}
	if e = intrusionBackendHistoryValidateClosingContext(ctx, image, g.ID); e != nil {
		return image, records, e
	}
	records, e = intrusionStartupClosureImage(image, stored.record, g, true, nil)
	return image, records, e
}

func intrusionStartupCurrentPublishedGuard(p intrusionStartupPublishedCurrentTargetTerminal) (intrusionBackendGuard, error) {
	g, e := intrusionBackendGuardDecode(p.candidate.record.Guard)
	if e != nil {
		return g, e
	}
	t, again, e := decodeIntrusionStartupTargetTerminal(p.candidate.raw, g.ID)
	if e != nil || t.Format != 3 || !reflect.DeepEqual(t, p.candidate.record) || !reflect.DeepEqual(g, again) || !intrusionStartupClosureFilePin(p.pin) || p.pin.Label != g.ID+".json" || p.pin.SHA256 != hardeningJournalDigest(p.candidate.raw) || p.pin.Size != int64(len(p.candidate.raw)) {
		return g, errors.Join(errors.New("关闭缺原完整发布值"), e)
	}
	return g, nil
}

// Strict, read-only historical confirmation. No native command or recursive
// pending/launch admission. Missing pending plus a merely published terminal
// is insufficient: the full authorization AND synced receipt must validate.
func (s *Service) intrusionStartupCurrentTargetHistoryClosed(id string) error {
	return s.intrusionStartupCurrentTargetHistoryClosedContext(context.Background(), id)
}

func (s *Service) intrusionStartupCurrentTargetHistoryClosedContext(ctx context.Context, id string) error {
	if e := ctx.Err(); e != nil {
		return e
	}
	stored, pin, e := s.readIntrusionStartupTargetTerminal(id)
	if e != nil {
		return e
	}
	p := intrusionStartupPublishedCurrentTargetTerminal{stored, pin}
	g, e := intrusionStartupCurrentPublishedGuard(p)
	if e != nil {
		return e
	}
	root, e := s.intrusionJournalRoot()
	if e != nil {
		return e
	}
	defer root.Close()
	absent := func() error {
		if !s.intrusionManifestAnchorCurrent(root) {
			return errors.New("闭合历史固定根改变")
		}
		if _, e := root.Lstat(intrusionPendingName); !errors.Is(e, os.ErrNotExist) {
			return errors.New("原或其他pending仍存在，未当作已关闭")
		}
		return nil
	}
	if e = absent(); e != nil {
		return e
	}
	if e = s.intrusionBackendClosedHistoryAdmissionContext(ctx); e != nil {
		return e
	}
	again, againPin, e := s.readIntrusionStartupTargetTerminal(g.ID)
	if e != nil || againPin != pin || !bytes.Equal(again.raw, stored.raw) {
		return errors.Join(errors.New("已闭合原终态读取期间改变"), e)
	}
	return absent()
}

func (s *Service) confirmIntrusionStartupCurrentTargetPendingClosed(p intrusionStartupPublishedCurrentTargetTerminal) error {
	g, e := intrusionStartupCurrentPublishedGuard(p)
	if e != nil {
		return e
	}
	actual, pin, e := s.readIntrusionStartupTargetTerminal(g.ID)
	if e != nil || pin != p.pin || !bytes.Equal(actual.raw, p.candidate.raw) {
		return errors.Join(errors.New("闭合后原终态身份改变"), e)
	}
	if e = s.intrusionStartupCurrentTargetHistoryClosed(g.ID); e != nil {
		return e
	}
	// This confirms only the security pending latch. The independent active
	// factory-transition gate remains closed until its own controlled retirement.
	// Never turn this record into permission to ignore that other gate.
	return nil
}

// This path may finish ONLY a durable authorization whose unlink outcome is
// unknown. It never reconstructs an authorization from absence, restores a
// pending latch, changes service/kernel state, or refreshes an old receipt.
func (s *Service) finishIntrusionStartupCurrentCloseReceipt(ctx context.Context, root *os.Root, g intrusionBackendGuard, p intrusionStartupPublishedCurrentTargetTerminal) error {
	absent := func() error {
		if e := ctx.Err(); e != nil {
			return e
		}
		if !s.intrusionManifestAnchorCurrent(root) {
			return errors.New("关闭回执根身份改变")
		}
		if _, e := root.Lstat(intrusionPendingName); !errors.Is(e, os.ErrNotExist) {
			return errors.New("关闭回执前仍有原或其他pending")
		}
		return nil
	}
	if e := absent(); e != nil {
		return e
	}
	image, records, e := s.intrusionStartupClosingImage(g, p)
	if e != nil {
		return e
	}
	if !records.AuthPin.Exists {
		return errors.New("pending缺失但没有原持久关闭授权，保留未知状态")
	}
	if e = intrusionStartupCloseOwnerCurrent(ctx, g, records); e != nil {
		return e
	}
	if e = hardeningJournalSync(root); e != nil {
		return e
	}
	if e = absent(); e != nil {
		return e
	}
	dir, e := s.intrusionStartupClosureDir(root, g, false)
	if e != nil {
		return e
	}
	defer dir.Close()
	if !records.ReceiptPin.Exists {
		archive, e := decodeIntrusionStartupTargetArchiveProtocol(image.Data[intrusionStartupArchiveDirectory+"/"+p.candidate.record.Archive.Label])
		if e != nil {
			return e
		}
		_, w, e := qualifyIntrusionStartupCurrentWitness(g, intrusionStartupProtocolTargetArchive{archive, p.candidate.record.Archive}, records.Authorization.Observed.Manager, records.Authorization.Observed.CurrentTickets, records.Authorization.Observed.At)
		if e != nil {
			return e
		}
		now := time.Now()
		if now.UnixNano() < w.RecordedWallNS {
			return errors.New("关闭回执时钟早于原授权，未改写授权或时钟")
		}
		receipt := intrusionStartupCloseReceipt{1, "pending-removed-synced", g.ID, g.Attempt, records.AuthPin, now.UTC().Format(time.RFC3339), now.UnixNano()}
		raw, e := json.Marshal(receipt)
		if e != nil {
			return e
		}
		raw = append(raw, '\n')
		before := func(ctx context.Context) error {
			if e := absent(); e != nil {
				return e
			}
			_, r, e := s.intrusionStartupClosingImage(g, p)
			if e != nil || r.AuthPin != records.AuthPin || !bytes.Equal(r.AuthRaw, records.AuthRaw) || r.ReceiptPin.Exists {
				return errors.Join(errors.New("关闭回执前原授权或记录改变"), e)
			}
			return intrusionFileRootCurrent(dir, dir.Name())
		}
		if e = linkIntrusionStartupRecord(ctx, dir, intrusionStartupCloseReceiptLeaf, raw, before); e != nil {
			return e
		}
	}
	if e = hardeningJournalSync(dir); e != nil {
		return e
	}
	if e = absent(); e != nil {
		return e
	}
	return s.confirmIntrusionStartupCurrentTargetPendingClosed(p)
}

func (s *Service) closeIntrusionStartupCurrentTargetPending(ctx context.Context, l *os.File, g intrusionBackendGuard, b []byte, a intrusionStartupRetiredTargetArchive, p intrusionStartupPublishedCurrentTargetTerminal) error {
	final := func(ctx context.Context, h intrusionStartupCurrentTargetHealth, finish func() error) error {
		return s.withIntrusionStartupCurrentFinalNative(ctx, g, h, finish)
	}
	return s.closeIntrusionStartupCurrentTargetPendingWithChecks(ctx, l, g, b, a, p, s.observeIntrusionStartupCurrentTargetHealth, final)
}

// Package-only component adapters; there is no request or Config bypass.
// The normal entry always uses fixed full current health plus the real final
// PIDFD/manager/network-namespace/generation gate.
func (s *Service) closeIntrusionStartupCurrentTargetPendingWithChecks(ctx context.Context, l *os.File, g intrusionBackendGuard, b []byte, a intrusionStartupRetiredTargetArchive, p intrusionStartupPublishedCurrentTargetTerminal,
	read func(context.Context, *os.File, intrusionBackendGuard, []byte, intrusionStartupProtocolTargetArchive, *os.Root) (intrusionStartupCurrentTargetHealth, error), final intrusionStartupCurrentFinalCheck,
) error {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	if read == nil || final == nil || intrusionStartupTicketProfile(g.Startup) != nil || g.Startup.Format != 4 || g.Startup.TicketMetadata != 1 {
		return errors.New("关闭只允许原明确能力和固定检查")
	}
	if e := s.intrusionJournalRequireLock(l); e != nil {
		return e
	}
	original, e := intrusionStartupCurrentPublishedGuard(p)
	if e != nil || !reflect.DeepEqual(original, g) || !bytes.Equal(p.candidate.record.Guard, b) {
		return errors.Join(errors.New("关闭不是原完整guard"), e)
	}
	root, e := s.intrusionJournalRoot()
	if e != nil {
		return e
	}
	defer root.Close()
	raw, pending, e := intrusionRejoinRead(root, intrusionPendingName, intrusionPendingName, intrusionBackendGuardBytes)
	if e != nil {
		return e
	}
	if !pending.Exists {
		return s.finishIntrusionStartupCurrentCloseReceipt(ctx, root, g, p)
	}
	if pending != p.candidate.record.Pending || !bytes.Equal(raw, b) {
		return errors.New("原pending身份不同，未接管其他事务")
	}
	anchor := func() error {
		if e := ctx.Err(); e != nil {
			return e
		}
		if e := s.intrusionStartupNoBackendDispatch(l, g, b); e != nil {
			return e
		}
		body, pin, e := intrusionRejoinRead(root, intrusionPendingName, intrusionPendingName, intrusionBackendGuardBytes)
		if e != nil || pin != pending || !bytes.Equal(body, b) || !s.intrusionManifestAnchorCurrent(root) {
			return errors.Join(errors.New("原pending或根改变"), e)
		}
		_, _, e = s.intrusionStartupClosingImage(g, p)
		return e
	}
	if e = anchor(); e != nil {
		return e
	}
	current, e := s.observeIntrusionStartupTargetTerminal(ctx, l, g, b, a, intrusionStartupCurrentTerminalReader(read))
	if e != nil {
		return e
	}
	if e = qualifyIntrusionStartupCurrentPublication(g, b, a, p.candidate, current); e != nil {
		return e
	}
	if e = intrusionBackendHistoryValidateClosing(current.Image, g.ID); e != nil {
		return e
	}
	after, e := s.intrusionBackendHistoryImageRead()
	if e != nil || !reflect.DeepEqual(after, current.Image) {
		return errors.Join(errors.New("关闭期间完整历史改变"), e)
	}
	records, e := intrusionStartupClosureImage(after, p.candidate.record, g, true, nil)
	if e != nil {
		return e
	}
	if e = intrusionStartupCloseOwnerCurrent(ctx, g, records); e != nil {
		return e
	}
	if records.AuthPin.Exists {
		if !intrusionStartupTerminalLifetimeFollows(records.Authorization.Observed.Manager, current.Health.Runtime.Manager) || current.Health.Runtime.Generation < records.Authorization.Observed.Generation {
			return errors.New("接续关闭的当前身份或代次早于原授权")
		}
	}
	if e = anchor(); e != nil {
		return e
	}
	called, removed := false, false
	var finishErr error
	finish := func() error {
		if called {
			return errors.New("同次关闭动作不能重放")
		}
		called = true
		finishErr = func() error {
			if e := anchor(); e != nil {
				return e
			}
			dir, e := s.intrusionStartupClosureDir(root, g, true)
			if e != nil {
				return e
			}
			defer dir.Close()
			if !records.AuthPin.Exists {
				owner, e := intrusionStartupRecoveryOwner(ctx, g)
				if e != nil {
					return e
				}
				body, e := intrusionStartupCloseAuthorizationBodyForRecovery(g, p, *current.Health.Current, owner)
				if e != nil {
					return e
				}
				var authorization intrusionStartupCloseAuthorization
				if !intrusionStartupRestartCanonical(body, &authorization) {
					return errors.New("新关闭授权不是完整规范字节")
				}
				if _, e = qualifyIntrusionStartupCloseAuthorization(authorization, p.candidate.record, g, p.pin, current.Image.Data[intrusionStartupArchiveDirectory+"/"+p.candidate.record.Archive.Label]); e != nil {
					return e
				}
				if e = linkIntrusionStartupRecord(ctx, dir, intrusionStartupCloseAuthorizationLeaf, body, func(context.Context) error { return anchor() }); e != nil {
					return e
				}
			}
			_, fresh, e := s.intrusionStartupClosingImage(g, p)
			if e != nil || !fresh.AuthPin.Exists {
				return errors.Join(errors.New("关闭授权发布后不能完整核对"), e)
			}
			if records.AuthPin.Exists && (fresh.AuthPin != records.AuthPin || !bytes.Equal(fresh.AuthRaw, records.AuthRaw)) {
				return errors.New("关闭接续原授权被替换")
			}
			// The same EX lock and the final process reference remain held here.
			if e = ctx.Err(); e != nil {
				return e
			}
			body, pin, e := intrusionRejoinRead(root, intrusionPendingName, intrusionPendingName, intrusionBackendGuardBytes)
			if e != nil || pin != pending || !bytes.Equal(body, b) || !s.intrusionManifestAnchorCurrent(root) {
				return errors.Join(errors.New("取消原pending前身份改变"), e)
			}
			if e = root.Remove(intrusionPendingName); e != nil {
				return e
			}
			removed = true
			return hardeningJournalSync(root)
		}()
		return finishErr
	}
	if e = final(ctx, *current.Health.Current, finish); e != nil {
		return e
	}
	if finishErr != nil {
		return finishErr
	}
	if !called || !removed {
		return errors.New("最终检查未完成原pending关闭，未报告成功")
	}
	return s.finishIntrusionStartupCurrentCloseReceipt(ctx, root, g, p)
}
