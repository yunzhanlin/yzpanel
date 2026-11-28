//go:build linux

package executor

import (
	"context"
	"errors"
	"golang.org/x/sys/unix"
	"io"
	"local/panel/internal/core"
	"os"
	"os/exec"
	"path/filepath"
	"time"
)

type mysqlRehearsalCleanup struct {
	Format       int                          `json:"format"`
	AttemptID    string                       `json:"attempt_id"`
	Binding      string                       `json:"binding"`
	RecordSHA256 string                       `json:"record_sha256"`
	State        *mysqlRehearsalStateIdentity `json:"state_identity,omitempty"`
	Tree         []mysqlRehearsalTreeEntry    `json:"tree"`
	Credential   mysqlRehearsalTreeEntry      `json:"credential"`
	OriginalUnit map[string]string            `json:"original_unit"`
	Phase        string                       `json:"phase"`
	CreatedAt    string                       `json:"created_at"`
	UpdatedAt    string                       `json:"updated_at"`
}

func rehearsalPrivateBytes(dir, name string, limit int64) ([]byte, error) {
	root, e := importRoot(dir)
	if e != nil {
		return nil, e
	}
	defer root.Close()
	f, e := openImportFile(root, name)
	if e != nil {
		return nil, e
	}
	defer f.Close()
	b, e := io.ReadAll(io.LimitReader(f, limit+1))
	if e != nil {
		return nil, e
	}
	if int64(len(b)) > limit {
		return nil, errors.New("演练私有清单超限")
	}
	return b, nil
}
func readMySQLRehearsalCleanup(dir string, rec mysqlRehearsalRecord) (*mysqlRehearsalCleanup, error) {
	raw, e := rehearsalPrivateBytes(dir, "cleanup.json", 16<<20)
	if e != nil {
		return nil, e
	}
	var c mysqlRehearsalCleanup
	record, e := rehearsalPrivateBytes(dir, "record.json", 32768)
	if e != nil {
		return nil, e
	}
	if decodeNginxGuardObject(raw, &c) != nil || c.Format != 1 || c.AttemptID != rec.Request.AttemptID || c.Binding != rec.Binding || c.RecordSHA256 != core.Hash(string(record)) || rec.Phase != "stopped" {
		return nil, errors.New("演练清理记录与原停止意图不符")
	}
	if (c.State == nil) != (rec.StateIdentity == nil) || c.State != nil && *c.State != *rec.StateIdentity {
		return nil, errors.New("演练清理原目录身份被改变")
	}
	switch c.Phase {
	case "prepared", "detached", "removing", "removed", "completed":
	default:
		return nil, errors.New("演练清理阶段无效")
	}
	if c.State != nil {
		if e = rehearsalCleanupTreeValid(c.Tree, *c.State); e != nil {
			return nil, e
		}
	} else if len(c.Tree) != 0 {
		return nil, errors.New("未知目录来源不能附带清理清单")
	}
	if c.Credential.Name != "root.cnf" || c.Credential.Node.UID != 0 || c.Credential.Node.Mode&unix.S_IFMT != unix.S_IFREG || c.Credential.Node.Mode&0777 != 0600 || c.Credential.Bytes <= 0 || c.Credential.Bytes > 1024 || len(c.Credential.SHA256) != 64 {
		return nil, errors.New("原演练私有凭据清理身份异常")
	}
	p, _ := planMySQLRehearsal(rec.Request)
	if e = validateRehearsalTerminalSnapshot(p, c.OriginalUnit); e != nil {
		return nil, e
	}
	return &c, nil
}

func validateRehearsalTerminalSnapshot(p mysqlRehearsalPlan, props map[string]string) error {
	if props["LoadState"] == "not-found" {
		return nil
	}
	if props["LoadState"] != "loaded" || props["Description"] != p.Description || !core.ValidID(props["InvocationID"]) || props["MainPID"] != "0" || props["ControlPID"] != "0" || props["ActiveState"] != "inactive" && props["ActiveState"] != "failed" {
		return errors.New("演练单元尚未达到可清理的原终态")
	}
	return nil
}

func releaseRehearsalTerminalUnit(ctx context.Context, p mysqlRehearsalPlan, original map[string]string) error {
	props, e := mysqlRehearsalProperties(ctx, p)
	if e != nil {
		return e
	}
	if props["LoadState"] == "not-found" {
		return nil
	}
	if e = validateRehearsalTerminalSnapshot(p, props); e != nil {
		return e
	}
	if original["LoadState"] == "not-found" || props["InvocationID"] != original["InvocationID"] {
		return errors.New("原演练单元被重新创建，未释放或删除数据")
	}
	if props["ActiveState"] == "failed" {
		// The immutable cleanup intent already preserved the original failure.
		// Reset only this stopped transient unit, never its journal or job history.
		cmd := exec.CommandContext(ctx, "/usr/bin/systemctl", "reset-failed", p.Unit)
		cmd.Env = []string{"PATH=/usr/bin:/bin", "LANG=C", "LC_ALL=C"}
		cmd.Stdout, cmd.Stderr, cmd.WaitDelay = io.Discard, io.Discard, time.Second
		if e = cmd.Run(); e != nil {
			return errors.New("原终态单元释放结果未知，保留原清理意图")
		}
	}
	for n := 0; n < 25; n++ {
		props, e = mysqlRehearsalProperties(ctx, p)
		if e != nil {
			return e
		}
		if props["LoadState"] == "not-found" {
			return nil
		}
		if props["InvocationID"] != original["InvocationID"] {
			return errors.New("原演练单元代次变化")
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(100 * time.Millisecond):
		}
	}
	return errors.New("原演练单元尚未卸载，未清理状态目录")
}

func rehearsalCredentialEntry(dir string) (mysqlRehearsalTreeEntry, error) {
	var out mysqlRehearsalTreeEntry
	root, e := importRoot(dir)
	if e != nil {
		return out, e
	}
	defer root.Close()
	f, e := openImportFile(root, "root.cnf")
	if e != nil {
		return out, e
	}
	defer f.Close()
	n, e := rehearsalFDNode(f)
	if e != nil {
		return out, e
	}
	raw, e := io.ReadAll(io.LimitReader(f, 1025))
	if e != nil || len(raw) > 1024 {
		return out, errors.New("原演练私有凭据无法完整核对")
	}
	return mysqlRehearsalTreeEntry{Name: "root.cnf", Node: n, Bytes: int64(len(raw)), SHA256: core.Hash(string(raw))}, nil
}

func rehearsalAliasMatches(parent *os.File, name string, pin mysqlRehearsalStateIdentity, missing bool) error {
	n, e := rehearsalAtNode(parent, name)
	if errors.Is(e, os.ErrNotExist) && missing {
		return nil
	}
	if e != nil {
		return e
	}
	if n != pin.Alias {
		return errors.New("演练入口链接身份变化，未删除")
	}
	b := make([]byte, 4097)
	size, e := unix.Readlinkat(int(parent.Fd()), name, b)
	if e != nil || size >= len(b) || string(b[:size]) != pin.AliasTarget {
		return errors.New("演练入口目标变化，未删除")
	}
	return nil
}

func validateMySQLRehearsalCleanupAbsent(fs mysqlRehearsalCleanupFS, p mysqlRehearsalPlan, dir string, c mysqlRehearsalCleanup) error {
	for _, path := range []string{filepath.Join(fs.private, p.Name), filepath.Join(fs.private, rehearsalCleanupName(mysqlRehearsalRequest{AttemptID: c.AttemptID})), filepath.Join(fs.public, p.Name), filepath.Join(dir, "root.cnf")} {
		if _, e := os.Lstat(path); !errors.Is(e, os.ErrNotExist) {
			return errors.New("演练清理后有路径重新出现或不可核对，未声明完成")
		}
	}
	return nil
}

// No HTTP/CLI parameter supplies paths or fault controls. The callback is a
// private source-test checkpoint; native callers pass nil. The old record and
// cleanup evidence remain in the root-owned attempt directory after completion.
func cleanupMySQLRehearsalAt(ctx context.Context, base string, in mysqlRehearsalRequest, checkpoint func(string) error) (mysqlRehearsalCleanup, error) {
	return cleanupMySQLRehearsalFS(ctx, base, mysqlRehearsalNativeFS(), in, checkpoint)
}
func cleanupMySQLRehearsalFS(ctx context.Context, base string, fs mysqlRehearsalCleanupFS, in mysqlRehearsalRequest, checkpoint func(string) error) (mysqlRehearsalCleanup, error) {
	var c mysqlRehearsalCleanup
	p, e := planMySQLRehearsal(in)
	if e != nil {
		return c, e
	}
	// Unknown stop requests must not initialize another registry or attempt.
	dir := filepath.Join(base, in.AttemptID)
	rec, e := readMySQLRehearsal(dir, in)
	if e != nil {
		return c, e
	}
	runtimeLock, e := runtimeUseLock()
	if e != nil {
		return c, e
	}
	defer runtimeLock.Close()
	admission, e := waitMySQLRehearsalAdmission(ctx, base)
	if e != nil {
		return c, e
	}
	defer admission.Close()
	attempt, e := mysqlRehearsalLock(dir)
	if e != nil {
		return c, e
	}
	defer attempt.Close()
	rec, e = readMySQLRehearsal(dir, in)
	if e != nil {
		return c, e
	}
	if rec.Phase != "stopped" {
		return c, errors.New("先核对并明确停止原演练，再清理其私有目录")
	}
	props, e := mysqlRehearsalProperties(ctx, p)
	if e != nil {
		return c, e
	}
	if e = validateRehearsalTerminalSnapshot(p, props); e != nil {
		return c, e
	}
	if empty, err := mysqlRehearsalCgroupEmpty(ctx, p); err != nil || !empty {
		return c, errors.New("原演练控制组非空或不可核对，未清理")
	}
	old, e := readMySQLRehearsalCleanup(dir, rec)
	if e == nil {
		c = *old
	} else if errors.Is(e, os.ErrNotExist) {
		credential, err := rehearsalCredentialEntry(dir)
		if err != nil {
			return c, err
		}
		password, err := readMySQLRehearsalPassword(dir, p)
		if err != nil || core.Hash(password) != rec.CredentialSHA256 {
			return c, errors.New("原演练私有凭据变化，未开始清理")
		}
		record, err := rehearsalPrivateBytes(dir, "record.json", 32768)
		if err != nil {
			return c, err
		}
		c = mysqlRehearsalCleanup{Format: 1, AttemptID: in.AttemptID, Binding: rec.Binding, RecordSHA256: core.Hash(string(record)), State: rec.StateIdentity, Credential: credential, OriginalUnit: props, Phase: "prepared", CreatedAt: core.Now(), UpdatedAt: core.Now(), Tree: []mysqlRehearsalTreeEntry{}}
		if c.State == nil {
			for _, path := range []string{filepath.Join(fs.private, p.Name), filepath.Join(fs.private, rehearsalCleanupName(in)), filepath.Join(fs.public, p.Name)} {
				if _, err = os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
					return c, errors.New("旧演练未绑定目录身份且状态路径仍在，拒绝自动接管")
				}
			}
		} else {
			a, b, err := verifyMySQLRehearsalParents(fs, *c.State)
			if err != nil {
				return c, err
			}
			defer a.Close()
			defer b.Close()
			if err = rehearsalAliasMatches(b, p.Name, *c.State, false); err != nil {
				return c, err
			}
			state, err := rehearsalOpenChild(a, p.Name, true)
			if err != nil {
				return c, err
			}
			defer state.Close()
			if pin, err := rehearsalFDNode(state); err != nil || pin != c.State.State {
				return c, errors.New("原演练目录身份变化，未开始清理")
			}
			if _, err = rehearsalAtNode(a, rehearsalCleanupName(in)); !errors.Is(err, os.ErrNotExist) {
				return c, errors.New("演练清理隔离名已存在，拒绝覆盖")
			}
			c.Tree, err = snapshotRehearsalTree(ctx, state, c.State.State)
			if err != nil {
				return c, err
			}
		}
		if err = writeJSON(filepath.Join(dir, "cleanup.json"), c); err != nil {
			return c, err
		}
	} else {
		return c, e
	}
	save := func(phase string) error {
		c.Phase, c.UpdatedAt = phase, core.Now()
		return writeJSON(filepath.Join(dir, "cleanup.json"), c)
	}
	if c.Phase == "completed" {
		return c, validateMySQLRehearsalCleanupAbsent(fs, p, dir, c)
	}
	if e = releaseRehearsalTerminalUnit(ctx, p, c.OriginalUnit); e != nil {
		return c, e
	}
	if c.State != nil {
		a, b, err := verifyMySQLRehearsalParents(fs, *c.State)
		if err != nil {
			return c, err
		}
		defer a.Close()
		defer b.Close()
		tomb := rehearsalCleanupName(in)
		if c.Phase == "prepared" {
			if err = rehearsalAliasMatches(b, p.Name, *c.State, false); err != nil {
				return c, err
			}
			original, er := rehearsalAtNode(a, p.Name)
			retiring, et := rehearsalAtNode(a, tomb)
			if er == nil && original == c.State.State && errors.Is(et, os.ErrNotExist) {
				if err = unix.Renameat2(int(a.Fd()), p.Name, int(a.Fd()), tomb, unix.RENAME_NOREPLACE); err != nil {
					return c, err
				}
				if err = a.Sync(); err != nil {
					return c, err
				}
				if checkpoint != nil {
					if err = checkpoint("after-quarantine-rename"); err != nil {
						return c, err
					}
				}
			} else if !errors.Is(er, os.ErrNotExist) || et != nil || retiring != c.State.State {
				return c, errors.New("原演练或清理隔离目录缺失/被替换，未接管")
			}
			if err = save("detached"); err != nil {
				return c, err
			}
		}
		if c.Phase == "detached" || c.Phase == "removing" {
			state, err := rehearsalOpenChild(a, tomb, true)
			if errors.Is(err, os.ErrNotExist) && c.Phase == "removing" {
				if err = save("removed"); err != nil {
					return c, err
				}
			} else {
				if err != nil {
					return c, err
				}
				defer state.Close()
				if pin, err := rehearsalFDNode(state); err != nil || pin != c.State.State {
					return c, errors.New("原隔离清理目录已变化")
				}
				current, err := snapshotRehearsalTree(ctx, state, c.State.State)
				if err != nil {
					return c, err
				}
				if err = verifyRehearsalTreeSubset(c.Tree, current, c.Phase == "removing"); err != nil {
					return c, err
				}
				if err = save("removing"); err != nil {
					return c, err
				}
				if err = removeRehearsalEntries(ctx, state, a, tomb, c.Tree, checkpoint); err != nil {
					return c, err
				}
				if err = save("removed"); err != nil {
					return c, err
				}
			}
		}
		if c.Phase == "removed" {
			if err = rehearsalAliasMatches(b, p.Name, *c.State, true); err != nil {
				return c, err
			}
			if err = unix.Unlinkat(int(b.Fd()), p.Name, 0); err != nil && !errors.Is(err, os.ErrNotExist) {
				return c, err
			}
			if err = b.Sync(); err != nil {
				return c, err
			}
		}
	} else if c.Phase == "prepared" {
		if e = save("removed"); e != nil {
			return c, e
		}
	}
	if c.Phase != "removed" {
		return c, errors.New("演练清理未达到凭据释放阶段")
	}
	credential, err := rehearsalCredentialEntry(dir)
	if err == nil {
		if credential != c.Credential {
			return c, errors.New("原演练私有凭据文件被替换，未删除")
		}
		root, err := importRoot(dir)
		if err != nil {
			return c, err
		}
		defer root.Close()
		if err = root.Remove("root.cnf"); err != nil {
			return c, err
		}
		f, err := root.Open(".")
		if err != nil {
			return c, err
		}
		err = f.Sync()
		f.Close()
		if err != nil {
			return c, err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return c, err
	}
	if err = validateMySQLRehearsalCleanupAbsent(fs, p, dir, c); err != nil {
		return c, err
	}
	if checkpoint != nil {
		if err = checkpoint("before-cleanup-complete"); err != nil {
			return c, err
		}
	}
	err = save("completed")
	return c, err
}

func rehearsalCleanupPending(c *mysqlRehearsalCleanup) bool {
	return c != nil && c.Phase != "completed"
}
