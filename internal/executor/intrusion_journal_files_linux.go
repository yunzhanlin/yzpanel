//go:build linux

package executor

import (
	"context"
	"errors"
	"path/filepath"
)

const intrusionPolicyName = "intrusion-policy.json"

// Original Format1 default and fixture helper. Format2 mutation/recovery use
// bound paths sealed by its original plan; observations remain no-create.
func (s *Service) intrusionJournalPaths() []string {
	return []string{s.systemPath("/etc/fail2ban/jail.d/panel-intrusion.local"), s.softwareManifestPath("intrusion-prevention"), filepath.Join(s.Config.SecurityDir, intrusionPolicyName)}
}

// Current-state selection is used only before preparation and in read-only
// status. A pending transaction always uses intrusionJournalBoundFiles instead.
func (s *Service) intrusionJournalCurrentFiles() ([]fileBackup, error) {
	files, err := s.intrusionJournalReadFiles(nil)
	return files, err
}

func (s *Service) intrusionJournalBoundFiles(plan intrusionJournalPlan) ([]fileBackup, error) {
	return s.intrusionJournalReadFiles(&plan)
}

func (s *Service) intrusionJournalReadFiles(bound *intrusionJournalPlan) ([]fileBackup, error) {
	root, err := s.intrusionJournalRoot()
	if err != nil {
		return nil, err
	}
	defer root.Close()
	paths := s.intrusionJournalPaths()
	private := []fileBackup{}
	for i, name := range []string{"intrusion-prevention.json", intrusionPolicyName} {
		var file fileBackup
		var err error
		if i == 0 {
			file, err = s.readIntrusionManifestBackup(root)
		} else {
			file, err = hardeningReadBackupLimit(root, name, paths[i+1], true, 16<<10)
		}
		if err != nil {
			return nil, err
		}
		private = append(private, file)
	}
	name := ""
	if bound != nil {
		name, err = intrusionJournalJailName(*bound)
		if err != nil {
			return nil, err
		}
	}
	if name == "" {
		name = intrusionLegacyJailFile
		if private[0].existed {
			manifest, err := intrusionJournalManifest(hardeningJournalFromBackup(private[0]))
			if err != nil {
				return nil, err
			}
			name, err = intrusionManifestJailName(manifest)
			if err != nil {
				return nil, err
			}
		}
	}
	if !intrusionFixedJailName(name) {
		return nil, errors.New("原 Jail 身份未闭合")
	}
	jail, err := s.intrusionConfigObservationAt(name)
	if err != nil {
		return nil, err
	}
	// New preparations/Format2 reject a second occupied identity. Historical
	// Format1 retains its complete original nonowned tree comparison: it must
	// not reinterpret or strand a previously valid immutable record.
	if bound == nil || bound.Format == 2 {
		for _, other := range []string{intrusionLegacyJailFile, intrusionJailFile} {
			if other == name {
				continue
			}
			unselected, err := s.intrusionConfigObservationAt(other)
			if err != nil || unselected.existed {
				return nil, errors.New("另一固定 Jail 名称存在或身份未知；未忽略、覆盖或删除")
			}
		}
	}
	// A selector is valid only while its source bytes and root remain current.
	for i, leaf := range []string{"intrusion-prevention.json", intrusionPolicyName} {
		var again fileBackup
		var err error
		if i == 0 {
			again, err = s.readIntrusionManifestBackup(root)
		} else {
			again, err = hardeningReadBackupLimit(root, leaf, paths[i+1], true, 16<<10)
		}
		if err != nil || !hardeningBackupSame(private[i], again) {
			return nil, errors.New("入侵防护原私有图像在读取期间改变")
		}
	}
	if !s.intrusionManifestAnchorCurrent(root) {
		return nil, errors.New("入侵防护私有文件根目录在读取期间改变")
	}
	return append([]fileBackup{jail}, private...), nil
}

func (s *Service) intrusionJournalMatchFiles(plan intrusionJournalPlan, files []fileBackup, state string) error {
	if err := intrusionJournalValidate(plan); err != nil {
		return err
	}
	if len(files) != 3 || state != "committed" && state != "rolled_back" && state != "mixed" {
		return errors.New("入侵防护文件核对状态或固定范围无效")
	}
	paths, err := s.intrusionJournalBoundPaths(plan)
	if err != nil {
		return err
	}
	for i, file := range files {
		before := hardeningBackupSame(file, plan.Files[i].Before.backup(paths[i]))
		after := hardeningBackupSame(file, plan.Files[i].After.backup(paths[i]))
		if state == "committed" && !after || state == "rolled_back" && !before || state == "mixed" && !before && !after {
			return errors.New("入侵防护文件不属于原事务完整前后状态；未创建、修复或覆盖外来对象")
		}
	}
	return nil
}

func (s *Service) intrusionJournalObserveFilesAndTree(ctx context.Context, plan intrusionJournalPlan, state string) ([]fileBackup, intrusionConfigurationTree, error) {
	var empty intrusionConfigurationTree
	if err := ctx.Err(); err != nil {
		return nil, empty, err
	}
	files, err := s.intrusionJournalBoundFiles(plan)
	if err != nil {
		return nil, empty, err
	}
	if err = s.intrusionJournalMatchFiles(plan, files, state); err != nil {
		return nil, empty, err
	}
	tree, err := s.readIntrusionConfigurationTree(ctx)
	if err != nil {
		return nil, empty, err
	}
	comparison, err := intrusionJournalTreeWithoutTemporary(plan, tree)
	if err != nil {
		return nil, empty, err
	}
	paths, err := s.intrusionJournalBoundPaths(plan)
	if err != nil {
		return nil, empty, err
	}
	jail := plan.Files[0].After
	if hardeningBackupSame(files[0], plan.Files[0].Before.backup(paths[0])) {
		jail = plan.Files[0].Before
	}
	if err := intrusionConfigurationTreeAfterJailAt(plan.ConfigurationBefore, comparison, jail, filepath.Base(paths[0])); err != nil {
		return nil, empty, err
	}
	return files, tree, nil
}
