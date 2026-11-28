//go:build linux

package executor

import (
	"encoding/json"
	"errors"
	"local/panel/internal/core"
	"reflect"
	"strconv"
	"strings"
)

// Paths are fixed by the original job/attempt, never supplied by the request.
type mysqlRehearsalPrivilegeReference struct {
	Format         int    `json:"format"`
	ContextBinding string `json:"context_binding"`
	GraphSHA256    string `json:"graph_sha256"`
	Administrator  string `json:"administrator"`
}

func validMySQLPrivilegeSHA(s string) bool {
	return len(s) == 64 && core.ValidID(s[:32]) && core.ValidID(s[32:])
}

func validMySQLRehearsalPrivilegeReference(r *mysqlRehearsalPrivilegeReference) bool {
	return r != nil && r.Format == 1 && validMySQLPrivilegeSHA(r.ContextBinding) && validMySQLPrivilegeSHA(r.GraphSHA256) && len(r.Administrator) == 27 && r.Administrator[:3] == "pr_" && strings.Trim(r.Administrator[3:], "0123456789abcdef") == ""
}

// A context cannot contain its own reference. The final request binding (unit,
// record and guard) still includes the immutable reference in full.
func mysqlRehearsalPrivilegeRequestBinding(in mysqlRehearsalRequest) string {
	in.Privileges = nil
	return mysqlRehearsalBinding(in)
}

func mysqlRehearsalAdministrator(in mysqlRehearsalRequest, c mysqlRehearsalPrivilegeContext) (string, error) {
	for i := 0; i < 32; i++ {
		name := "pr_" + core.Hash(in.AttemptID + ":" + c.GraphSHA256 + ":" + strconv.Itoa(i))[:24]
		collision := false
		for _, node := range c.Graph.Nodes {
			if node.Account.User == name && node.Account.Host == "localhost" {
				collision = true
				break
			}
		}
		if !collision {
			return name, nil
		}
	}
	return "", errors.New("私有管理员名称与原权限主体冲突，未换用原账号")
}

func mysqlRehearsalPrivilegeReferenceFor(in mysqlRehearsalRequest, c mysqlRehearsalPrivilegeContext) (*mysqlRehearsalPrivilegeReference, error) {
	if err := validateMySQLRehearsalPrivileges(in, c); err != nil {
		return nil, err
	}
	name, err := mysqlRehearsalAdministrator(in, c)
	if err != nil {
		return nil, err
	}
	return &mysqlRehearsalPrivilegeReference{Format: 1, ContextBinding: c.Binding, GraphSHA256: c.GraphSHA256, Administrator: name}, nil
}

func verifyMySQLRehearsalPrivilegeReference(in mysqlRehearsalRequest, c mysqlRehearsalPrivilegeContext) error {
	if !validMySQLRehearsalPrivilegeReference(in.Privileges) {
		return errors.New("演练缺少有效原权限上下文引用")
	}
	if err := validateMySQLRehearsalPrivileges(in, c); err != nil {
		return err
	}
	want, err := mysqlRehearsalPrivilegeReferenceFor(in, c)
	if err != nil || *want != *in.Privileges {
		return errors.New("演练权限摘要、管理员或原尝试已变化")
	}
	return nil
}

// Written before the small plan. If publication is interrupted, the entire
// original plan and context are recovered together, without recapture/new IDs.
type mysqlRestorePrivilegeEnvelope struct {
	Format  int                            `json:"format"`
	Plan    mysqlRestoreRehearsalPlan      `json:"plan"`
	Context mysqlRehearsalPrivilegeContext `json:"context"`
}

const mysqlPrivilegeEnvelopeLimit = (8 << 20) + (64 << 10)

func readMySQLRestorePrivilegeEnvelopeAt(base, id string) (mysqlRestorePrivilegeEnvelope, error) {
	var e mysqlRestorePrivilegeEnvelope
	if !core.ValidID(id) {
		return e, errors.New("原权限计划身份无效")
	}
	raw, err := rehearsalPrivateBytes(base, id+".privileges.json", mysqlPrivilegeEnvelopeLimit)
	if err != nil {
		return e, err
	}
	if decodeNginxGuardObject(raw, &e) != nil || e.Format != 1 || e.Plan.Format != 3 || e.Plan.Operation.JobID != id || !validRestoreRehearsalPlan(e.Plan) || verifyMySQLRehearsalPrivilegeReference(e.Plan.Request, e.Context) != nil || !reflect.DeepEqual(e.Plan.CurrentTargetAuthorization, e.Context.SourceAuthorization) {
		return e, errors.New("原完整权限上下文与恢复计划不符")
	}
	return e, nil
}

func readMySQLRehearsalPrivilegeContext(dir string, in mysqlRehearsalRequest) (mysqlRehearsalPrivilegeContext, error) {
	var c mysqlRehearsalPrivilegeContext
	raw, err := rehearsalPrivateBytes(dir, "privileges.json", 8<<20)
	if err != nil {
		return c, err
	}
	if decodeNginxGuardObject(raw, &c) != nil {
		return c, errors.New("原演练权限上下文格式无效")
	}
	return c, verifyMySQLRehearsalPrivilegeReference(in, c)
}

func sameMySQLRehearsalPrivilegeContext(a, b mysqlRehearsalPrivilegeContext) bool {
	x, _ := json.Marshal(a)
	y, _ := json.Marshal(b)
	return string(x) == string(y)
}
