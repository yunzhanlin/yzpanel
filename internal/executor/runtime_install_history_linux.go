//go:build linux

package executor

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"local/panel/internal/core"
	"os"
	"os/user"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"
)

type runtimeAttemptHistoryRow struct {
	RawState  string      `json:"record_state"`
	AttemptID string      `json:"attempt_id"`
	State     string      `json:"state"`
	Error     string      `json:"error"`
	Current   bool        `json:"current"`
	RawSHA    string      `json:"record_sha256"`
	Steps     []core.Step `json:"steps"`
	status    InstallStatus
}

func runtimeInstallHistory(ctx context.Context, id string) ([]runtimeAttemptHistoryRow, error) {
	lock, err := runtimeInstallObservationLock(ctx)
	if err != nil {
		return nil, err
	}
	if lock != nil {
		defer lock.Close()
	}
	raw, err := readRuntimeInstallRecordBytes(id)
	if err != nil {
		return nil, err
	}
	var current InstallStatus
	if json.Unmarshal(raw, &current) != nil || validateRuntimeInstallStatus(current, id) != nil {
		return nil, errors.New("当前安装原件身份不可核实")
	}
	sum := sha256.Sum256(raw)
	rows := []runtimeAttemptHistoryRow{{RawState: current.State, AttemptID: current.AttemptID, State: current.State, Error: current.Error, Current: true, RawSHA: hex.EncodeToString(sum[:]), Steps: current.Steps, status: current}}
	root, err := runtimeInstallRecordRoot()
	if err != nil {
		return nil, err
	}
	defer root.Close()
	info, err := root.Lstat("retained")
	if errors.Is(err, os.ErrNotExist) {
		return rows, nil
	}
	if err != nil || !runtimeInstallPrivateDirectory(info) {
		return nil, errors.New("历史原件目录身份异常")
	}
	retained, err := root.OpenRoot("retained")
	if err != nil {
		return nil, err
	}
	defer retained.Close()
	opened, err := retained.Stat(".")
	if err != nil || !os.SameFile(info, opened) {
		return nil, errors.New("历史原件目录在打开期间变化")
	}
	dir, err := retained.Open(".")
	if err != nil {
		return nil, err
	}
	defer dir.Close()
	names, readErr := dir.Readdirnames(4097)
	if readErr != nil && !errors.Is(readErr, io.EOF) || len(names) > 4096 {
		return nil, errors.New("历史原件超过核对限额")
	}
	sort.Strings(names)
	seen := map[string]bool{current.AttemptID: true}
	for _, name := range names {
		if !strings.HasPrefix(name, id+"-") {
			continue
		}
		if len(rows) >= 64 {
			return nil, errors.New("历史尝试超过核对限额")
		}
		data, err := readRuntimeInstallPrivateFile(retained, name)
		if err != nil {
			return nil, err
		}
		sum := sha256.Sum256(data)
		digest := hex.EncodeToString(sum[:])
		var old InstallStatus
		if name != id+"-"+digest+".json" || json.Unmarshal(data, &old) != nil || validateRuntimeInstallStatus(old, id) != nil || old.ReleaseID != current.ReleaseID || old.ExtensionID != current.ExtensionID || seen[old.AttemptID] {
			return nil, errors.New("历史原件摘要、身份或尝试编号不一致")
		}
		seen[old.AttemptID] = true
		state, detail := old.State, old.Error
		if state == "queued" || state == "running" {
			state = "needs_attention"
			detail = "此历史尝试缺少完成原件；源码、输出及日志保持原样"
		}
		rows = append(rows, runtimeAttemptHistoryRow{RawState: old.State, AttemptID: old.AttemptID, State: state, Error: detail, RawSHA: digest, Steps: old.Steps, status: old})
	}
	return rows, nil
}

func runtimeInstallLog(ctx context.Context, id, attempt string) (string, string, error) {
	if attempt != "" && attempt != "legacy" && !core.ValidID(attempt) {
		return "", "", errors.New("无效历史尝试编号")
	}
	rows, err := runtimeInstallHistory(ctx, id)
	if err != nil {
		return "", "", err
	}
	selected := -1
	for i, row := range rows {
		if attempt == "" && row.Current || attempt == row.AttemptID || attempt == "legacy" && row.AttemptID == "" {
			selected = i
			break
		}
	}
	if selected < 0 {
		return "", "", os.ErrNotExist
	}
	st := rows[selected].status
	path := filepath.Join(legacyRuntimeAttemptCache, id, "build.log")
	legacy := st.AttemptID == ""
	if !legacy {
		if st.Verification != nil {
			return "该尝试已核对已有安装并完成，没有重新编译的日志", "", nil
		}
		a, err := runtimeAttemptPaths(st)
		if err != nil {
			return "", "", err
		}
		if err = verifyRuntimeBuildAttempt(a); errors.Is(err, os.ErrNotExist) {
			return "该尝试尚未生成构建日志", "", nil
		} else if err != nil {
			return "", "", err
		}
		path = a.Log
	} else {
		if err = ownedRuntimePath(legacyRuntimeAttemptCache, true); err != nil {
			return "", "", err
		}
		entry, err := os.Lstat(filepath.Dir(path))
		if errors.Is(err, os.ErrNotExist) {
			return "旧尝试没有构建日志", "", nil
		}
		if err != nil {
			return "", "", err
		}
		identity, ok := entry.Sys().(*syscall.Stat_t)
		builder, lookupErr := user.Lookup("panel-build")
		buildUID := -1
		if lookupErr == nil {
			buildUID, _ = strconv.Atoi(builder.Uid)
		}
		if !ok || !entry.IsDir() || entry.Mode()&os.ModeSymlink != 0 || entry.Mode().Perm()&0022 != 0 || (identity.Uid != 0 && int(identity.Uid) != buildUID) {
			return "", "", errors.New("旧日志目录身份异常，未修复原目录")
		}
	}
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if errors.Is(err, os.ErrNotExist) {
		return "构建日志尚未生成", "", nil
	}
	if err != nil {
		return "", "", err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return "", "", err
	}
	identity, ok := info.Sys().(*syscall.Stat_t)
	valid := ok && info.Mode().IsRegular() && identity.Nlink == 1 && info.Mode().Perm()&0022 == 0 && info.Size() <= 65<<20
	if !legacy {
		valid = valid && runtimeInstallPrivateFile(info)
	} else if ok && identity.Uid != 0 {
		builder, err := user.Lookup("panel-build")
		uid := -1
		if err == nil {
			uid, _ = strconv.Atoi(builder.Uid)
		}
		valid = valid && int(identity.Uid) == uid
	}
	if !valid {
		return "", "", errors.New("构建日志类型、权限、链接或容量异常，原件保持")
	}
	if info.Size() > 49152 {
		if _, err = f.Seek(-49152, io.SeekEnd); err != nil {
			return "", "", err
		}
	}
	data, err := io.ReadAll(io.LimitReader(f, 49152))
	return string(data), path, err
}
