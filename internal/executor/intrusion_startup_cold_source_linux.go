//go:build linux

package executor

import (
	"errors"
	"reflect"
	"slices"
	"strings"
)

// Compare a cold-target disk observation with its original legacy process.
// The caller retains the ACTUAL observation: neither preparation, capture nor
// model is rewritten to claim that the original disk image is still present.
// This pure check does not prove the current transaction's file custody.
func intrusionStartupSourceStaticEqual(g intrusionBackendGuard, current intrusionBackendObservation) bool {
	return qualifyIntrusionStartupSourceStatic(g, current) == nil
}

func qualifyIntrusionStartupSourceStatic(g intrusionBackendGuard, current intrusionBackendObservation) error {
	p, err := intrusionBackendPlanDecode(g.Preparation, g.ID)
	if err != nil {
		return err
	}
	if g.Startup == nil || g.Startup.Format != 4 {
		if !intrusionRejoinedStaticEqual(p.Observation, current) {
			return errors.New("原启动完整静态范围改变")
		}
		return nil
	}
	if !reflect.DeepEqual(current.FactoryFile, p.TargetFactoryFile) {
		return errors.New("冷目标基础配置不等于原确定图像")
	}
	if err = intrusionBackendPhaseTree(p, current.Configuration, "cold-target"); err != nil {
		return err
	}
	identity, err := intrusionColdTargetDiskIdentity(p, current.EffectiveDump, current.FilterMetadata, current.JournalMatch, current.Settings)
	if err != nil || identity != p.DiskProjectionSHA256 {
		return errors.Join(errors.New("冷目标完整磁盘流不等于原确定投影"), err)
	}
	comparison := current
	comparison.FactoryFile = p.Observation.FactoryFile
	comparison.Configuration = p.Observation.Configuration
	comparison.EffectiveDump = p.Observation.EffectiveDump
	// PID/start also remain original: a replacement cannot open the old lease.
	if intrusionBackendStaticObservationEqual(p.Observation, comparison) {
		return nil
	}
	different := []string{}
	for _, field := range []struct {
		name string
		a, b any
	}{{"legacy", p.Observation.Legacy, current.Legacy}, {"ports", p.Observation.SSHPorts, current.SSHPorts},
		{"settings", p.Observation.Settings, current.Settings}, {"maxmatches", p.Observation.MaxMatches, current.MaxMatches},
		{"journalmatch", p.Observation.JournalMatch, current.JournalMatch}, {"filter", p.Observation.FilterMetadata, current.FilterMetadata},
		{"managed-files", p.Observation.ManagedFiles, current.ManagedFiles}} {
		if !reflect.DeepEqual(field.a, field.b) {
			different = append(different, field.name)
		}
	}
	return errors.New("冷目标原运行范围改变：" + strings.Join(different, ","))
}

func intrusionColdTargetDiskIdentity(p intrusionBackendPlan, dump []byte, metadata intrusionFilterMetadata, journal string, settings map[string]int) (string, error) {
	values, err := intrusionStockActionValues(p.TargetPolicy, "nft", "<known/chain>")
	if err != nil {
		return "", err
	}
	values["banEpoch"] = "0"
	properties := []string{"ESCAPE_CRE", "ESCAPE_VN_CRE"}
	for name := range values {
		properties = append(properties, name)
	}
	slices.Sort(properties)
	recipe := intrusionActionRecipe{1, "nftables", properties, values}
	return intrusionBackendTargetDiskIdentity(dump, intrusionRuntimeState{Policy: p.TargetPolicy, Recipe: recipe, FilterMetadata: metadata, JournalMatch: journal}, settings)
}

// Join the pure source comparison to the original COMPLETE forward receipt
// and current file identity. No command, recovery, ACK or dispatch is issued.
func (s *Service) readIntrusionStartupColdSource(g intrusionBackendGuard, guard []byte, current *intrusionBackendObservation) (string, error) {
	if g.Startup == nil || g.Startup.Format != 4 || g.Protection == nil {
		return "", errors.New("冷目标租约缺原格式4保护契约")
	}
	before, err := s.readIntrusionStartupTargetFactory(g, guard)
	if err != nil {
		return "", err
	}
	if current != nil {
		if err := qualifyIntrusionStartupSourceStatic(g, *current); err != nil {
			return "", errors.Join(errors.New("冷目标租约实际静态范围不等于原确定投影"), err)
		}
		pin, err := s.readIntrusionFactoryFilePin("cold-lease-factory")
		entry, exists := current.Configuration.Entries["jail.d/"+intrusionFactoryBaseName]
		if err != nil || !exists || entry.Kind != "file" || entry.Device != pin.Device || entry.Inode != pin.Inode || entry.Mode != pin.Mode || entry.UID != pin.UID || entry.GID != pin.GID || entry.Size != pin.Size || entry.ModifiedNS != pin.Modified || entry.ChangedNS != pin.Changed || entry.SHA256 != pin.SHA256 {
			return "", errors.New("冷目标租约原文件与本次完整观察不一致")
		}
	}
	after, err := s.readIntrusionStartupTargetFactory(g, guard)
	if err != nil || before != after {
		return "", errors.New("冷目标租约读取期间原文件归属记录改变")
	}
	return before, nil
}
