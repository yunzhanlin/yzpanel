//go:build linux

package executor

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"local/panel/internal/core"
	"os"
	"strings"
	"syscall"
)

func hardeningManifestRecordInfo(info os.FileInfo) bool {
	if info == nil {
		return false
	}
	owner, ok := info.Sys().(*syscall.Stat_t)
	return ok && owner.Uid == uint32(os.Geteuid()) && owner.Nlink == 1 && info.Mode().IsRegular() &&
		info.Mode()&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky) == 0 &&
		(info.Mode().Perm() == 0600 || info.Mode().Perm() == 0640 && owner.Gid == uint32(os.Getegid()))
}

func (s *Service) hardeningManifestDirectory() (*os.Root, error) {
	if err := s.wafOwnedDirectory(s.Config.SecurityDir, false); err != nil {
		return nil, err
	}
	info, err := os.Lstat(s.Config.SecurityDir)
	if err != nil {
		return nil, err
	}
	root, err := os.OpenRoot(s.Config.SecurityDir)
	if err != nil {
		return nil, err
	}
	opened, err := root.Stat(".")
	if err != nil || !os.SameFile(info, opened) || !s.hardeningManifestAnchorCurrent(root) {
		root.Close()
		return nil, errors.New("加固私有目录打开期间身份变化")
	}
	return root, nil
}

func (s *Service) hardeningManifestAnchorCurrent(root *os.Root) bool {
	opened, err := root.Stat(".")
	visible, namedErr := os.Lstat(s.Config.SecurityDir)
	if err != nil || namedErr != nil || !os.SameFile(opened, visible) || !visible.IsDir() || visible.Mode()&os.ModeSymlink != 0 || visible.Mode().Perm()&0022 != 0 {
		return false
	}
	owner, ok := visible.Sys().(*syscall.Stat_t)
	return ok && owner.Uid == uint32(os.Geteuid())
}

// Private evidence rejects duplicate keys even when JSON escapes or case
// folding would otherwise hide them. Typed decode then rejects unknown fields.
func decodeHardeningPrivateJSON(raw []byte, out any, fields map[string]bool, maxNodes int) error {
	if len(raw) == 0 || len(raw) > hardeningJournalBytes || maxNodes < 1 {
		return errors.New("加固私有记录超过固定容量")
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	nodes := 0
	var walk func(int) error
	walk = func(depth int) error {
		nodes++
		if depth > 24 || nodes > maxNodes {
			return errors.New("加固私有记录结构超过固定容量")
		}
		token, err := d.Token()
		if err != nil {
			return err
		}
		mark, container := token.(json.Delim)
		if !container {
			if depth == 0 {
				return errors.New("加固私有记录必须是对象")
			}
			return nil
		}
		switch mark {
		case '{':
			seen := map[string]bool{}
			for d.More() {
				keyToken, err := d.Token()
				key, ok := keyToken.(string)
				if err != nil || !ok || seen[strings.ToLower(key)] || depth == 0 && fields != nil && !fields[key] {
					return errors.New("加固私有记录字段重复或未知")
				}
				seen[strings.ToLower(key)] = true
				if err := walk(depth + 1); err != nil {
					return err
				}
			}
		case '[':
			if depth == 0 {
				return errors.New("加固私有记录必须是对象")
			}
			for d.More() {
				if err := walk(depth + 1); err != nil {
					return err
				}
			}
		default:
			return errors.New("加固私有记录结构异常")
		}
		end, err := d.Token()
		if err != nil || mark == '{' && end != json.Delim('}') || mark == '[' && end != json.Delim(']') {
			return errors.New("加固私有记录不完整")
		}
		return nil
	}
	if err := walk(0); err != nil {
		return err
	}
	if _, err := d.Token(); err != io.EOF {
		return errors.New("加固私有记录有额外内容")
	}
	typed := json.NewDecoder(bytes.NewReader(raw))
	typed.DisallowUnknownFields()
	if err := typed.Decode(out); err != nil {
		return err
	}
	if typed.Decode(new(any)) != io.EOF {
		return errors.New("加固私有记录尾部异常")
	}
	return nil
}

func decodeHardeningJournalJSON(raw []byte, out any) error {
	return decodeHardeningPrivateJSON(raw, out, nil, 100000)
}

// Share the existing cross-process security lock, while retaining the old
// format's independent recovery. New journals never reinterpret old receipts.
func (s *Service) lockHardeningCompatibility() (func(), error) {
	tx, err := s.lockSecurityRecovery(true)
	if err != nil {
		return nil, err
	}
	if err = tx.s.intrusionPendingAdmission(); err == nil {
		err = tx.legacyAdmission()
	}
	if err != nil {
		tx.close()
		return nil, err
	}
	return tx.close, nil
}

func (s *Service) hardeningPendingAdmission() error {
	_, _, err := s.hardeningJournalPending()
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return errors.New("系统加固原事务无法核对，拒绝新修改或替换程序")
	}
	return errors.New("系统加固原事务尚待显式恢复，请先核对原任务与完整摘要")
}

func (s *Service) applyHardeningPendingPage(page *core.SecurityRecoveryPage) {
	if page.Blocked || page.State != "ready" {
		return
	}
	plan, _, err := s.hardeningJournalPending()
	if errors.Is(err, os.ErrNotExist) {
		return
	}
	page.Blocked = true
	if err != nil {
		page.State = "unavailable"
		page.Detail = "系统加固原事务无法核对；原证据保留，未执行恢复"
		return
	}
	page.State = "pending"
	page.Detail = "系统加固原事务尚未闭合；请打开加固工作台核验原任务及完整摘要后显式恢复"
	record := core.SecurityRecoveryRecord{ID: plan.ID, App: "system-hardening", Action: plan.Action, Phase: "prepared", UpdatedAt: plan.StartedAt}
	page.Current = &record
	page.Records = append([]core.SecurityRecoveryRecord{record}, page.Records...)
}
