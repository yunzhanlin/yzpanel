//go:build linux

package executor

import (
	"context"
	"errors"
	"os"
	"time"

	"golang.org/x/sys/unix"
	"local/panel/internal/core"
)

const intrusionStartupProtectionDirectory = "intrusion-startup-protection"

// Original timer delay plus its EXISTING maximum runtime. This cannot renew
// the 30s live lease, rearm the 45s timer or increase its 45s runtime.
const intrusionStartupProtectionRecoveryNS = int64(90 * time.Second)

type intrusionStartupProtectionContract struct {
	Format                     int    `json:"format"`
	Protocol                   string `json:"protocol"`
	Control                    string `json:"control"`
	Table                      string `json:"table"`
	NetNS                      uint64 `json:"netns"`
	BeforeGeneration           uint32 `json:"before_generation"`
	IssuedBoottimeNS           int64  `json:"issued_boottime_ns"`
	RecoveryDeadlineBoottimeNS int64  `json:"recovery_deadline_boottime_ns"`
}

func validateIntrusionStartupProtectionContract(g intrusionBackendGuard, p intrusionStartupProtectionContract) error {
	if g.Format != 2 || g.Startup == nil || p.Format != 1 || p.Protocol != "original-startup-native-protection-v1" || !core.ValidID(p.Control) || p.Control == g.ID || p.Control == g.Attempt || p.Table != "panel_startup_"+core.Hash(g.ID + ":" + g.Attempt + ":" + p.Control)[:32] || p.NetNS == 0 || p.BeforeGeneration == 0 || p.BeforeGeneration >= ^uint32(0)-2 || p.IssuedBoottimeNS <= 0 || p.IssuedBoottimeNS > 1<<63-1-intrusionStartupProtectionRecoveryNS || p.RecoveryDeadlineBoottimeNS-p.IssuedBoottimeNS != intrusionStartupProtectionRecoveryNS {
		return errors.New("受保护Startup契约不是固定完整原控制/内核窗口")
	}
	return intrusionNftTableKnownAbsent(g.Kernel.NftTables, p.Table)
}

func intrusionStartupProtectedNamespace(g intrusionBackendGuard) error {
	if g.Protection == nil {
		return errors.New("缺受保护Startup契约")
	}
	if e := validateIntrusionStartupProtectionContract(g, *g.Protection); e != nil {
		return e
	}
	var host unix.Stat_t
	if unix.Stat("/proc/1/ns/net", &host) != nil || host.Ino != g.Protection.NetNS || intrusionTargetNetNS() != host.Ino {
		return errors.New("受保护Startup仅允许原主机网络命名空间")
	}
	now, e := intrusionCurrentClock()
	if e != nil || now < g.Protection.IssuedBoottimeNS || now >= g.Protection.RecoveryDeadlineBoottimeNS {
		return errors.New("受保护Startup原恢复窗口已过，未续期")
	}
	return nil
}

func (s *Service) prepareProtectedIntrusionStartupAt(ctx context.Context, lock *os.File, program intrusionBackendProgram) (intrusionStartupPreparation, error) {
	return s.prepareIntrusionStartupModeAt(ctx, lock, program, true, 1)
}

func (s *Service) prepareNativeProtectedIntrusionStartup(ctx context.Context, lock *os.File) (intrusionStartupPreparation, error) {
	path, e := os.Executable()
	if e != nil {
		return intrusionStartupPreparation{}, e
	}
	program, e := intrusionBackendProgramRead(path, true)
	if e != nil {
		return intrusionStartupPreparation{}, e
	}
	// Public worker/queue qualification remains independently closed until
	// the whole installed native journey is accepted. New attempts use the
	// complete target protocol; original format-3 records are never rewritten.
	return s.prepareIntrusionStartupModeAt(ctx, lock, program, true, 4)
}
