//go:build linux

package executor

import (
	"context"
	"errors"
	"os"
	"time"

	"local/panel/internal/core"
)

// This is the fixed startup prerequisite, not a backend migration or an
// install result. The returned original attempt remains recoverable after
// any ambiguous Arm/Save error. A repeated call cannot manufacture a new
// attempt past retained history; callers observe that original evidence.
type intrusionStartupPreparation struct {
	Guard intrusionBackendGuard
	Raw   []byte
	Arm   intrusionBackendArm
}

func (s *Service) prepareNativeIntrusionStartup(ctx context.Context, lock *os.File) (intrusionStartupPreparation, error) {
	var out intrusionStartupPreparation
	path, err := os.Executable()
	if err != nil {
		return out, err
	}
	program, err := intrusionBackendProgramRead(path, true)
	if err != nil {
		return out, err
	}
	return s.prepareIntrusionStartupAt(ctx, lock, program)
}

// The package-only program argument lets the owned Linux test use its exact
// test ELF. No RPC/CLI accepts an executable, root, paths or command adapter.
func (s *Service) prepareIntrusionStartupAt(ctx context.Context, lock *os.File, program intrusionBackendProgram) (out intrusionStartupPreparation, err error) {
	return s.prepareIntrusionStartupModeAt(ctx, lock, program, false, 1)
}

func (s *Service) prepareIntrusionStartupModeAt(ctx context.Context, lock *os.File, program intrusionBackendProgram, protected bool, startupFormat int) (out intrusionStartupPreparation, err error) {
	if startupFormat < 1 || startupFormat > 4 || !protected && startupFormat != 1 {
		return out, errors.New("启动格式不属于固定受保护交接协议")
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	if _, err = intrusionOriginalJob(ctx); err != nil {
		return out, err
	}
	if err = s.intrusionJournalRequireLock(lock); err != nil {
		return out, err
	}
	if err = ctx.Err(); err != nil {
		return out, err
	}
	actual, err := intrusionBackendProgramRead(program.Path, false)
	if err != nil || actual != program {
		return out, errors.New("启动准备程序不是原已核发布程序")
	}
	if err = s.intrusionJournalRequireClosed(); err != nil {
		return out, err
	}
	plan, prepared, err := s.prepareIntrusionBackendPlan(ctx, lock)
	if err != nil {
		return out, err
	}
	var native *intrusionNftCAS
	var generation uint32
	if protected {
		if s.Config.SystemRoot != "/" {
			return out, errors.New("受保护Startup准备只允许实际系统根")
		}
		native, err = openIntrusionNftCAS()
		if err != nil {
			return out, err
		}
		defer native.Close()
		generation, err = native.generation(ctx)
		if err != nil {
			return out, err
		}
	}
	kernel, err := s.readIntrusionBackendKernel(ctx, lock, plan, prepared)
	if err != nil {
		return out, err
	}
	out.Guard = intrusionBackendGuard{Format: 1, Kind: "legacy-iptables-to-nftables", ID: plan.ID, Attempt: core.ID(), StartedAt: core.Now(), Preparation: prepared, Kernel: kernel}
	out.Guard, err = s.prepareIntrusionStartup(ctx, lock, out.Guard)
	if err != nil {
		return out, err
	}
	if protected {
		again, e := native.generation(ctx)
		if e != nil || again != generation {
			return out, errors.New("受保护Startup完整初始读取期间内核代次改变")
		}
		clock, e := intrusionCurrentClock()
		if e != nil {
			return out, e
		}
		control := core.ID()
		out.Guard.Format = 2
		out.Guard.Protection = &intrusionStartupProtectionContract{1, "original-startup-native-protection-v1", control, "panel_startup_" + core.Hash(out.Guard.ID + ":" + out.Guard.Attempt + ":" + control)[:32], native.ns, generation, clock, clock + intrusionStartupProtectionRecoveryNS}
		if startupFormat != 1 {
			v := *out.Guard.Startup
			v.Format, v.HandoffRoot = startupFormat, s.Config.SecurityDir
			if startupFormat == 4 {
				v.TicketMetadata = 1
			}
			v, err = intrusionStartupDerive(out.Guard, v)
			if err != nil {
				return out, err
			}
			out.Guard.Startup = &v
		}
		out.Guard, err = intrusionBackendGuardDerive(out.Guard)
		if err != nil {
			return out, err
		}
		if err = intrusionStartupProtectedNamespace(out.Guard); err != nil {
			return out, err
		}
	}
	if startupFormat == 4 {
		reservationGuard, e := intrusionBackendGuardEncode(out.Guard)
		if e != nil {
			return out, e
		}
		if err = s.reserveIntrusionColdFactory(out.Guard, reservationGuard); err != nil {
			return out, err
		}
	}
	if _, err = s.intrusionStartupObserverWritablePaths(out.Guard); err != nil {
		return out, err
	}
	out.Raw, err = intrusionBackendGuardEncode(out.Guard)
	if err != nil {
		return out, err
	}
	out.Arm, err = s.armIntrusionBackendObserver(ctx, lock, out.Guard, program)
	if err != nil {
		return out, err
	}
	stored, err := s.intrusionBackendGuardStore(lock, out.Guard)
	if err != nil {
		return out, err
	}
	if hardeningJournalDigest(stored) != out.Arm.GuardSHA256 || hardeningJournalDigest(out.Raw) != out.Arm.GuardSHA256 {
		return out, errors.New("启动准备保存与原独立观察摘要不同，保留原尝试")
	}
	return out, nil
}
