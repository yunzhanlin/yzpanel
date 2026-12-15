//go:build linux

package executor

import (
	"context"
	"encoding/json"
	"errors"
	"local/panel/internal/core"
	"local/panel/internal/runtimecatalog"
	"os"
	"path/filepath"
	"reflect"
	"strings"
)

const mysqlWholeCandidateMaxBytes = 1 << 20

// Names/columns are current execution evidence, never archive provenance. The
// exact before image and validated private record already have independent
// seals; this inventory is covered by the immutable candidate file digest.
type mysqlWholeRestoreViews struct {
	Format   int                       `json:"format"`
	Before   mysqlRehearsalValidation  `json:"before_image"`
	Original []mysqlRestoreViewColumns `json:"original"`
	Selected []mysqlRestoreViewColumns `json:"selected"`
}

func validMySQLRestoreViewColumns(v []mysqlRestoreViewColumns, count int64) bool {
	if v == nil || count < 0 || int64(len(v)) != count || len(v) > mysqlRestoreViewMetadataRows {
		return false
	}
	rows := 0
	for i, view := range v {
		if !validMySQLRestoreObjectIdentifier(view.Name) || i > 0 && v[i-1].Name >= view.Name || len(view.Columns) == 0 {
			return false
		}
		seen := map[string]bool{}
		for _, c := range view.Columns {
			if !validMySQLRestoreObjectIdentifier(c) || seen[c] {
				return false
			}
			seen[c] = true
			rows++
			if rows > mysqlRestoreViewMetadataRows {
				return false
			}
		}
	}
	return true
}

func validMySQLWholeCandidateViewFormat(c mysqlWholeRestoreCandidate, p mysqlRestoreRehearsalPlan) bool {
	if c.Format == 1 {
		return c.Views == nil // Old files cannot acquire new rollback permissions.
	}
	v := c.Views
	if c.Format != 2 || v == nil || v.Format != 1 || c.Record.Validation == nil {
		return false
	}
	r := c.Record
	if r.RunIsolationFormat != 1 || r.PID <= 1 || r.StartTime == 0 || r.UID == 0 || !core.ValidID(r.InvocationID) || r.StateIdentity == nil {
		return false
	}
	b := v.Before
	if b.Database != p.Operation.Database.Name || b.Version != runtimecatalog.MySQLReportedVersion(p.Operation.Backup.Version) || !mysqlSchemaOption.MatchString(b.CharacterSet) || !mysqlSchemaOption.MatchString(b.Collation) || b.BaseTables < 0 || b.NonTransactionalTables < 0 || b.NonTransactionalTables > b.BaseTables || b.Rows < 0 || b.Routines < 0 || b.Triggers < 0 || b.Events < 0 || !validMySQLPrivilegeSHA(b.RowSum) || !validMySQLPrivilegeSHA(b.DefinitionSHA256) {
		return false
	}
	return validMySQLRestoreViewColumns(v.Original, b.Views) && validMySQLRestoreViewColumns(v.Selected, c.Record.Validation.Views)
}

func readMySQLWholeRestoreCandidateAt(plans string, j mysqlOverwriteJournal) (mysqlWholeRestoreCandidate, error) {
	empty := mysqlWholeRestoreCandidate{}
	if j.Restore == nil || j.Restore.Data == nil || j.Restore.Data.Format != 2 {
		return empty, errors.New("原完整数据候选依据缺失")
	}
	raw, e := rehearsalPrivateBytes(plans, j.Operation.JobID+".candidate.json", mysqlWholeCandidateMaxBytes)
	var c mysqlWholeRestoreCandidate
	if e != nil || core.Hash(string(raw)) != j.Restore.Data.CandidateSHA || decodeNginxGuardObject(raw, &c) != nil || !validMySQLWholeRestoreCandidate(c, j.Restore.Plan) || j.Restore.Validation == nil || *c.Record.Validation != *j.Restore.Validation || c.Format == 1 && len(raw) > 64<<10 || c.Format == 2 && c.Views.Before != j.Restore.Data.Before {
		return empty, errors.New("原独立候选验证依据缺失或变化，未重建或改用当前目标")
	}
	return c, nil
}

// The existing candidate is observation-only, including after its private
// instance has been cleaned up. No current view metadata can replace its seal.
func readExistingMySQLWholeCandidateViewsAt(plans string, p mysqlRestoreRehearsalPlan, r mysqlRehearsalRecord, before mysqlRehearsalValidation) (string, bool, error) {
	raw, e := rehearsalPrivateBytes(plans, p.Operation.JobID+".candidate.json", mysqlWholeCandidateMaxBytes)
	if errors.Is(e, os.ErrNotExist) {
		return "", false, nil
	}
	var c mysqlWholeRestoreCandidate
	if e != nil || decodeNginxGuardObject(raw, &c) != nil || !validMySQLWholeRestoreCandidate(c, p) || c.Format != 2 || !reflect.DeepEqual(c.Record, r) || c.Views.Before != before {
		return "", true, errors.New("原候选视图依据存在但不同或不完整，未覆盖或补采")
	}
	return core.Hash(string(raw)), true, nil
}

func verifyMySQLWholeCandidateCredentialAt(dir string, plan mysqlRehearsalPlan, expected string) error {
	// CredentialSHA256 has always hashed the decoded original secret, not the
	// whole root.cnf. Its reader also pins the exact user/socket and private file.
	credential, e := readMySQLRehearsalPassword(dir, plan)
	if e != nil || core.Hash(credential) != expected {
		return errors.New("原候选私有认证凭据摘要变化")
	}
	return nil
}

func saveMySQLWholeCandidateViewsUsing(ctx context.Context, plans, registry string, p mysqlRestoreRehearsalPlan, observed mysqlRehearsalRecord, before mysqlRehearsalValidation, original, selected mysqlAuthorizationQuery, attest func(context.Context) error) (string, error) {
	legacy := mysqlWholeRestoreCandidate{Format: 1, PlanBinding: p.Binding, Record: observed}
	if !validMySQLWholeRestoreCandidate(legacy, p) {
		return "", errors.New("原独立候选尚未完整验证")
	}
	if h, exists, e := readExistingMySQLWholeCandidateViewsAt(plans, p, observed, before); exists || e != nil {
		return h, e
	}
	if attest == nil || original == nil || selected == nil {
		return "", errors.New("原候选视图清单缺少真实来源及身份核对")
	}
	check := func() error {
		if e := ctx.Err(); e != nil {
			return e
		}
		r, e := readMySQLRehearsal(filepath.Join(registry, p.Request.AttemptID), p.Request)
		if e != nil || !reflect.DeepEqual(r, observed) {
			return errors.New("读取视图清单期间原演练记录变化")
		}
		return attest(ctx)
	}
	if e := check(); e != nil {
		return "", e
	}
	a, e := readMySQLRestoreViewColumns(p.Operation.Database.Name, before.Views, original)
	if e != nil {
		return "", e
	}
	b, e := readMySQLRestoreViewColumns(p.Operation.Database.Name, observed.Validation.Views, selected)
	if e != nil {
		return "", e
	}
	if e = check(); e != nil {
		return "", e
	}
	c := mysqlWholeRestoreCandidate{Format: 2, PlanBinding: p.Binding, Record: observed, Views: &mysqlWholeRestoreViews{Format: 1, Before: before, Original: a, Selected: b}}
	if !validMySQLWholeRestoreCandidate(c, p) {
		return "", errors.New("原候选或视图依据未完整核对")
	}
	raw, e := json.Marshal(c)
	if e != nil || len(raw)+1 > mysqlWholeCandidateMaxBytes {
		return "", errors.New("原完整候选视图依据超过保存上限")
	}
	// Recheck absence under the caller's original instance/admission locks. An
	// uncertain prior publication is never overwritten by fresh observations.
	if _, e = rehearsalPrivateBytes(plans, p.Operation.JobID+".candidate.json", mysqlWholeCandidateMaxBytes); !errors.Is(e, os.ErrNotExist) {
		return "", errors.New("原候选在采集期间出现或不明，未替换")
	}
	raw = append(raw, '\n')
	if e = atomicWrite(filepath.Join(plans, p.Operation.JobID+".candidate.json"), raw, 0600); e != nil {
		return "", e
	}
	return core.Hash(string(raw)), nil
}

func saveMySQLWholeRestoreCandidateViewsAt(ctx context.Context, fs mysqlWholeRestoreLifecycleFS, p mysqlRestoreRehearsalPlan, observed mysqlRehearsalRecord, client mysqlBackupClient) (string, error) {
	if client.query == nil || client.command == nil || client.maintenance == nil || client.maintenance.phase != "quiescent" || client.maintenance.rollback != nil {
		return "", errors.New("原候选视图采集没有已持有的完整静止客户端")
	}
	envelope, e := readMySQLRestorePrivilegeEnvelopeAt(fs.Data.Plans, p.Operation.JobID)
	if e != nil || envelope.Plan.Binding != p.Binding || envelope.Context.Environment == nil || envelope.Context.Maintenance == nil || client.maintenance == nil || !client.maintenance.matches(envelope.Context.Maintenance) {
		return "", errors.New("原候选视图来源没有同一密封完整环境")
	}
	var before mysqlRehearsalValidation
	found := false
	for _, s := range envelope.Context.Environment.Schemas {
		if s.Image.Database == p.Operation.Database.Name {
			if found {
				return "", errors.New("原目标图像重复")
			}
			before, found = s.Image, true
		}
	}
	if !found {
		return "", errors.New("原目标图像缺失")
	}
	plan, e := planMySQLRehearsal(p.Request)
	if e != nil {
		return "", e
	}
	attest := func(c context.Context) error {
		if e := client.maintenance.fence(c); e != nil {
			return e
		}
		actual, e := observeMySQLRehearsal(c, plan, observed)
		if e != nil || !reflect.DeepEqual(actual, observed) {
			return errors.New("原候选程序、进程、目录或运行代次变化")
		}
		return verifyMySQLWholeCandidateCredentialAt(filepath.Join(fs.Registry, p.Request.AttemptID), plan, observed.CredentialSHA256)
	}
	private := func(sql string) (string, error) {
		// Only this metadata capture uses the inventory's explicit bound; do not
		// enlarge all private SQL query limits or truncate a large view list.
		out := &boundedBuffer{max: mysqlRestoreViewMetadataBytes}
		e := mysqlRehearsalCommand(ctx, filepath.Join(fs.Registry, p.Request.AttemptID), plan, "mysql", true, []string{"--batch", "--skip-column-names", "--raw", "--binary-mode", "--local-infile=0", "--connect-timeout=2"}, strings.NewReader(sql), out)
		if e != nil || out.truncated {
			return "", errors.New("原候选完整视图列读取失败或超限")
		}
		return strings.TrimSpace(out.String()), nil
	}
	return saveMySQLWholeCandidateViewsUsing(ctx, fs.Data.Plans, fs.Registry, p, observed, before, client.query, private, attest)
}
