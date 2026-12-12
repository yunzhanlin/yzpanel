//go:build linux

package executor

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"slices"
	"time"

	"local/panel/internal/core"
)

const phpScanExceptionLimit = 128

type phpScanFindingIdentity struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
	Rule   string `json:"rule"`
}

type phpScanException struct {
	phpScanFindingIdentity
	ReviewedAt string `json:"reviewed_at"`
}

type phpScanExceptionPolicy struct {
	SiteID   string             `json:"site_id"`
	Revision int64              `json:"revision"`
	Entries  []phpScanException `json:"entries"`
}

func (entry phpScanFindingIdentity) ruleIndex() int {
	return slices.IndexFunc(phpModuleRules, func(rule phpModuleRule) bool { return rule.name == entry.Rule })
}

func (entry phpScanFindingIdentity) valid() bool {
	return len(entry.Path) <= 4096 && phpValidPath(entry.Path) && phpValidSHA(entry.SHA256) && entry.ruleIndex() >= 0
}

func readPHPScanExceptionPolicy(dir *modulePrivateDirectory, site string) (phpScanExceptionPolicy, securityFileImage, error) {
	empty := phpScanExceptionPolicy{SiteID: site, Entries: []phpScanException{}}
	saved, err := readSecurityImage(dir.Root, "php-scan-exceptions-"+site+".json")
	if err != nil || !dir.current() {
		return empty, saved, errors.New("PHP 扫描例外文件身份无法核对")
	}
	if !saved.Exists {
		return empty, saved, nil
	}
	var result phpScanExceptionPolicy
	decoder := json.NewDecoder(bytes.NewReader(saved.Data))
	decoder.DisallowUnknownFields()
	bad := errors.New("PHP 扫描例外记录损坏，已保留原文件")
	if saved.Mode != 0600 || saved.GID != 0 || decoder.Decode(&result) != nil || result.SiteID != site ||
		result.Revision < 1 || result.Revision >= 1<<62 || result.Entries == nil || len(result.Entries) > phpScanExceptionLimit {
		return empty, saved, bad
	}
	formatted, err := json.Marshal(result)
	if err != nil || !bytes.Equal(formatted, saved.Data) {
		return empty, saved, bad
	}
	seen := make(map[phpScanFindingIdentity]bool, len(result.Entries))
	for _, entry := range result.Entries {
		_, timeErr := time.Parse(time.RFC3339Nano, entry.ReviewedAt)
		if !entry.valid() || timeErr != nil || seen[entry.phpScanFindingIdentity] {
			return empty, saved, bad
		}
		seen[entry.phpScanFindingIdentity] = true
	}
	return result, saved, nil
}

func (s *Service) phpScanExceptionSnapshot(site string) (phpScanExceptionPolicy, error) {
	if !core.ValidID(site) {
		return phpScanExceptionPolicy{}, errors.New("PHP 网站标识无效")
	}
	if s.Config.SecurityDir == "" {
		return phpScanExceptionPolicy{SiteID: site, Entries: []phpScanException{}}, nil
	}
	dir, err := s.moduleRecordDirectory(phpQuarantineModule)
	if errors.Is(err, os.ErrNotExist) {
		return phpScanExceptionPolicy{SiteID: site, Entries: []phpScanException{}}, nil
	}
	if err != nil {
		return phpScanExceptionPolicy{}, err
	}
	defer dir.Close()
	policy, _, err := readPHPScanExceptionPolicy(dir, site)
	return policy, err
}

// The module dispatcher holds the executor mutation gate across this check,
// publication and readback. The per-site lock serializes file manager writes.
func (s *Service) phpScanExceptions(ctx context.Context, action string, in core.AppModuleInput) (phpScanExceptionPolicy, error) {
	var empty phpScanExceptionPolicy
	if !core.ValidID(in.SiteID) {
		return empty, errors.New("请选择待核对的网站")
	}
	lock := fileMutex(in.SiteID)
	if err := lockWebMutex(ctx, lock); err != nil {
		return empty, err
	}
	defer lock.Unlock()
	site, err := s.openFiles(in.SiteID)
	if err != nil {
		return empty, err
	}
	defer site.Close()
	dir, err := s.moduleRecordDirectory(phpQuarantineModule)
	if err != nil {
		return empty, err
	}
	defer dir.Close()
	current, prior, err := readPHPScanExceptionPolicy(dir, in.SiteID)
	if err != nil || action == "scan-exceptions" {
		return current, err
	}
	if current.Revision != in.ExpectedRevision {
		return empty, errors.New("PHP 扫描例外已变化，请重新读取")
	}
	key := phpScanFindingIdentity{Path: in.Path, SHA256: in.ExpectedSHA, Rule: in.PHPScanRule}
	if !key.valid() {
		return empty, errors.New("需要准确的 PHP 文件路径、摘要和扫描规则")
	}
	index := slices.IndexFunc(current.Entries, func(entry phpScanException) bool {
		return entry.phpScanFindingIdentity == key
	})
	switch action {
	case "save-scan-exception":
		if index >= 0 {
			return current, nil
		}
		if len(current.Entries) >= phpScanExceptionLimit {
			return empty, errors.New("本站最多保留 128 条 PHP 扫描例外")
		}
		data, err := readModuleFile(site, key.Path)
		if err != nil || phpSHA(data) != key.SHA256 || !phpModulePatterns[key.ruleIndex()].Match(data) {
			return empty, errors.New("文件已变化或规则不再命中，请重新扫描")
		}
		current.Entries = append(current.Entries, phpScanException{key, core.Now()})
	case "remove-scan-exception":
		if index < 0 {
			return empty, errors.New("未找到要撤销的原扫描例外")
		}
		current.Entries = slices.Delete(current.Entries, index, index+1)
	default:
		return empty, errors.New("PHP 扫描例外操作无效")
	}
	current.Revision++
	raw, err := json.Marshal(current)
	if err != nil || len(raw) > 1<<20 {
		return empty, errors.New("PHP 扫描例外文件超过可核对范围")
	}
	leaf := "php-scan-exceptions-" + in.SiteID + ".json"
	latest, err := readSecurityImage(dir.Root, leaf)
	if err != nil || !dir.current() || !sameSecurityImage(latest, prior) || latest.Device != prior.Device || latest.Inode != prior.Inode {
		return empty, errors.New("写入前 PHP 扫描例外原身份已变化")
	}
	if err = ctx.Err(); err != nil {
		return empty, err
	}
	if err = securityWrite(dir.Root, leaf, raw, 0600, 0); err != nil {
		return empty, err
	}
	verified, result, err := readPHPScanExceptionPolicy(dir, in.SiteID)
	if err != nil || !bytes.Equal(result.Data, raw) {
		return empty, errors.New("保存后的 PHP 扫描例外无法核对，请重新读取")
	}
	return verified, nil
}
