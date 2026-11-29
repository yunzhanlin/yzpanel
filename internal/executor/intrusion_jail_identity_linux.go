//go:build linux

package executor

import (
	"errors"
	"path/filepath"
)

func intrusionFixedJailName(name string) bool {
	return name == intrusionLegacyJailFile || name == intrusionJailFile
}

// Format1 always means its original fixed panel-intrusion.local. Format2
// seals one of two known identities; no pathname or later manifest may select
// recovery's write domain. Omission never guesses the newer filename.
func intrusionJournalJailName(plan intrusionJournalPlan) (string, error) {
	if plan.Format == 1 && plan.JailName == "" {
		return intrusionLegacyJailFile, nil
	}
	if plan.Format == 2 && intrusionFixedJailName(plan.JailName) {
		return plan.JailName, nil
	}
	return "", errors.New("入侵防护原计划没有闭合的固定 Jail 身份")
}

func intrusionManifestJailName(manifest softwareManifest) (string, error) {
	// Retained signed Format1 manifests keep the original fixed filename.
	// Current Format2 plans still seal one explicit known filename separately.
	if intrusionManagedVersion(manifest.Version) {
		if len(manifest.Previous) == 0 {
			return intrusionLegacyJailFile, nil
		}
		if len(manifest.Previous) == 1 && intrusionFixedJailName(manifest.Previous["jail_file"]) {
			return manifest.Previous["jail_file"], nil
		}
		return "", errors.New("原签名入侵防护清单 Jail 身份不完整")
	}
	switch manifest.Version {
	case "1.0", "1.0.0":
		if len(manifest.Previous) == 0 {
			return intrusionLegacyJailFile, nil
		}
	case "1.1":
		if len(manifest.Previous) == 1 && intrusionFixedJailName(manifest.Previous["jail_file"]) {
			return manifest.Previous["jail_file"], nil
		}
	case intrusionTransactionVersion:
		if len(manifest.Previous) == 0 {
			return intrusionLegacyJailFile, nil // original Format1 installation
		}
		if len(manifest.Previous) == 1 && intrusionFixedJailName(manifest.Previous["jail_file"]) {
			return manifest.Previous["jail_file"], nil
		}
	}
	return "", errors.New("入侵防护原清单的版本和受管 Jail 身份不完整或未知")
}

func (s *Service) intrusionJournalBoundPaths(plan intrusionJournalPlan) ([]string, error) {
	name, err := intrusionJournalJailName(plan)
	if err != nil {
		return nil, err
	}
	return []string{s.intrusionJailPath(name), s.softwareManifestPath("intrusion-prevention"), filepath.Join(s.Config.SecurityDir, intrusionPolicyName)}, nil
}
