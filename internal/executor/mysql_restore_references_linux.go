//go:build linux

package executor

import (
	"errors"
	"local/panel/internal/core"
	"os"
	"strings"
)

func mysqlReplacementReferencesAt(base, release string) ([]core.RuntimeReference, error) {
	out := []core.RuntimeReference{}
	root, e := importRoot(base)
	if errors.Is(e, os.ErrNotExist) {
		return out, nil
	}
	if e != nil {
		return nil, e
	}
	root.Close()
	entries, e := os.ReadDir(base)
	if e != nil {
		return nil, e
	}
	if len(entries) > 10000 {
		return nil, errors.New("数据库恢复记录过多，无法完整核对引用")
	}
	for _, entry := range entries {
		name := entry.Name()
		if !strings.HasSuffix(name, ".json") || strings.HasSuffix(name, ".credential.json") {
			continue
		}
		id := strings.TrimSuffix(name, ".json")
		if !core.ValidID(id) {
			return nil, errors.New("数据库恢复目录含未知记录")
		}
		j, e := readOverwriteJournal(base, id)
		if e != nil {
			return nil, e
		}
		if overwriteRecoveryAction(j.Phase) != "none" && (release == "" || j.Operation.Server.ReleaseID == release) {
			out = append(out, core.RuntimeReference{Kind: "mysql_recovery_guard", ID: id, Name: j.Operation.Database.Name + " · " + j.Operation.Action, State: j.Phase})
		}
	}
	return out, nil
}
