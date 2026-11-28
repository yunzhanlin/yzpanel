//go:build linux

package executor

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"

	"local/panel/internal/core"
)

const intrusionBackendPlanDirectory = "intrusion-backend-plans"
const intrusionFactoryBaseName = "panel-sshd.local"

// A sealed preparation observation, NOT a pending mutation/recovery guard.
// It cannot grant permission to execute a recorded recipe or restore tickets.
// A future writer must separately admit the CURRENT complete kernel policy,
// establish its durable pending/independent recovery protocol, then re-observe.
type intrusionBackendObservation struct {
	Legacy         intrusionLegacyActionObservation `json:"legacy"`
	Timing         intrusionLiveBanWire             `json:"timing"`
	SSHPorts       []int                            `json:"ssh_ports"`
	Settings       map[string]int                   `json:"settings"`
	MaxMatches     int                              `json:"max_matches"`
	JournalMatch   string                           `json:"journal_match"`
	FilterMetadata intrusionFilterMetadata          `json:"filter_metadata"`
	Configuration  intrusionConfigurationTree       `json:"configuration"`
	FactoryFile    hardeningJournalFile             `json:"factory_file"`
	ManagedFiles   []hardeningJournalFile           `json:"managed_files"`
	EffectiveDump  []byte                           `json:"effective_dump"`
}

type intrusionBackendPlan struct {
	Format               int                         `json:"format"`
	ID                   string                      `json:"id"`
	StartedAt            string                      `json:"started_at"`
	BootID               string                      `json:"boot_id"`
	Observation          intrusionBackendObservation `json:"observation"`
	TargetPolicy         intrusionManagedPolicy      `json:"target_policy"`
	TargetFactoryFile    hardeningJournalFile        `json:"target_factory_file"`
	DiskProjectionSHA256 string                      `json:"disk_projection_sha256"`
	MutationAuthorized   bool                        `json:"mutation_authorized"`
}

// Project ONLY the already-validated legacy action declarations into the fixed
// stock nft shape so the existing common filter/limits/backend parser is reused.
// This is a PURE comparison projection; it is neither observed nft runtime nor
// an executable stream. Original dump bytes remain in the immutable plan.
func intrusionBackendDiskProjection(ob intrusionBackendObservation, target intrusionManagedPolicy) (string, error) {
	var dump intrusionEffectiveDump
	if len(ob.EffectiveDump) == 0 || len(ob.EffectiveDump) > 32<<10 || decodeIntrusionV2JSON(ob.EffectiveDump, &dump) != nil || dump.Format != 1 {
		return "", errors.New("旧动作磁盘观察不是完整有界原配置")
	}
	expected := maps.Clone(ob.Legacy.Recipe.Values)
	for _, key := range []string{"banEpoch", "actionreban", "actionreload", "actionrepair", "timeout"} {
		delete(expected, key)
	}
	nft, err := intrusionStockActionValues(target, "nft", "<known/chain>")
	if err != nil {
		return "", err
	}
	keys := make([]string, 0, len(nft))
	for key := range nft {
		if !slices.Contains([]string{"actionreban", "actionreload", "actionrepair", "timeout"}, key) {
			keys = append(keys, key)
		}
	}
	slices.Sort(keys)
	pairs := make([]any, 0, len(keys))
	for _, key := range keys {
		pairs = append(pairs, []any{key, nft[key]})
	}
	addSeen, actionSeen := false, false
	for i, cmd := range dump.Commands {
		if len(cmd) < 3 || cmd[1] != "sshd" {
			continue
		}
		if cmd[2] == "addaction" {
			if addSeen || len(cmd) != 4 || cmd[0] != "set" || cmd[3] != intrusionLegacyAction {
				return "", errors.New("旧磁盘动作身份不唯一或不完整")
			}
			addSeen = true
			cmd[3] = target.Action
		}
		if cmd[2] == "action" {
			if actionSeen || len(cmd) != 5 || cmd[0] != "multi-set" || cmd[3] != intrusionLegacyAction {
				return "", errors.New("旧磁盘完整动作声明未知")
			}
			actual := map[string]string{}
			rows, ok := cmd[4].([]any)
			if !ok || len(rows) != len(expected) {
				return "", errors.New("旧磁盘完整动作字段缺失或超限")
			}
			for _, row := range rows {
				p, ok := row.([]any)
				if !ok || len(p) != 2 {
					return "", errors.New("旧磁盘动作字段格式未知")
				}
				key, keyOK := p[0].(string)
				value, valueOK := p[1].(string)
				if !keyOK || !valueOK {
					return "", errors.New("旧磁盘动作字段不是完整文本")
				}
				if _, exists := actual[key]; exists {
					return "", errors.New("旧磁盘动作字段重复")
				}
				actual[key] = value
			}
			if !reflect.DeepEqual(actual, expected) {
				return "", errors.New("旧磁盘完整动作与实际原动作不符")
			}
			actionSeen = true
			dump.Commands[i] = []any{"multi-set", "sshd", "action", target.Action, pairs}
		}
	}
	if !addSeen || !actionSeen {
		return "", errors.New("旧磁盘观察缺少原完整动作")
	}
	nft["banEpoch"] = "0"
	propertyNames := []string{"ESCAPE_CRE", "ESCAPE_VN_CRE"}
	for key := range nft {
		propertyNames = append(propertyNames, key)
	}
	slices.Sort(propertyNames)
	comparison := intrusionRuntimeState{Policy: target, JournalMatch: ob.JournalMatch, FilterMetadata: ob.FilterMetadata, Recipe: intrusionActionRecipe{Format: 1, Action: target.Action, Properties: propertyNames, Values: nft}}
	raw, err := json.Marshal(dump)
	if err != nil {
		return "", err
	}
	parsed, err := intrusionEffectiveConfigurationDecode(raw, comparison, ob.Settings)
	return parsed.Identity, err
}

func intrusionBackendPlanDerive(plan intrusionBackendPlan) (intrusionBackendPlan, error) {
	if plan.Format != 1 || !core.ValidID(plan.ID) || !hardeningCanonicalTime(plan.StartedAt) || !hardeningBootID.MatchString(plan.BootID) || plan.MutationAuthorized {
		return plan, errors.New("旧动作观察计划身份无效，或试图把准备记录当写入授权")
	}
	ob := plan.Observation
	raw, err := json.Marshal(ob.Legacy)
	if err != nil {
		return plan, err
	}
	if _, err = intrusionLegacyActionDecode(raw, ob.Legacy.PID, ob.Legacy.ProcessStart); err != nil {
		return plan, err
	}
	if !slices.Equal(ob.Legacy.Actions, []string{intrusionLegacyAction}) {
		return plan, errors.New("新准备只接受原唯一旧动作，混合中间态须读原事务")
	}
	ports, err := intrusionLegacyRecipeValidate(ob.Legacy.Recipe)
	if err != nil || !slices.Equal(ports, ob.SSHPorts) {
		return plan, errors.New("旧防护端口与实际SSH完整监听不一致")
	}
	if ob.MaxMatches < 1 || ob.MaxMatches > 1024 || !intrusionFilterMetadataValid(ob.FilterMetadata) || ob.FilterMetadata.Version != ob.Legacy.Version {
		return plan, errors.New("旧防护实际匹配容量或过滤器元数据未闭合")
	}
	if _, err := intrusionJournalSettings(ob.Settings); err != nil {
		return plan, err
	}
	if _, err := intrusionRuntimeJournalMatch("Current match filter:\n" + ob.JournalMatch + "\n"); err != nil {
		return plan, err
	}
	timing, err := json.Marshal(ob.Timing)
	if err != nil || ob.Timing.Version != ob.Legacy.Version {
		return plan, errors.New("原计时与动作的服务版本不一致")
	}
	if _, err := intrusionLiveBansDecode(timing, ob.Legacy.PID, ob.Legacy.ProcessStart); err != nil {
		return plan, err
	}
	if len(ob.ManagedFiles) != 3 {
		return plan, errors.New("新基础迁移缺少三项受管文件的已知缺失观察")
	}
	for _, file := range ob.ManagedFiles {
		if file.Exists || hardeningJournalStoredFile(file, true) != nil {
			return plan, errors.New("已有面板受管安装，不能作为新基础迁移接管")
		}
	}
	if err := intrusionConfigurationTreeValidateAt(ob.Configuration, hardeningJournalFile{}, intrusionJailFile); err != nil {
		return plan, err
	}
	if _, exists := ob.Configuration.Entries["jail.d/"+intrusionLegacyJailFile]; exists {
		return plan, errors.New("另一个固定面板Jail存在，未接管")
	}
	labels := make([]string, len(ports))
	for i, port := range ports {
		labels[i] = strconv.Itoa(port)
	}
	before := []byte("[sshd]\nbackend = systemd\nport = " + strings.Join(labels, ",") + "\n")
	factory := ob.FactoryFile
	if !factory.Exists || hardeningJournalStoredFile(factory, false) != nil || factory.Mode != 0644 || !bytes.Equal(factory.Data, before) {
		return plan, errors.New("原基础文件不是固定安装器的完整旧配置")
	}
	entry, ok := ob.Configuration.Entries["jail.d/"+intrusionFactoryBaseName]
	if !ok || entry.Kind != "file" || entry.Mode != factory.Mode || entry.UID != factory.Owner.UID || entry.GID != factory.Owner.GID || entry.Size != int64(len(before)) || entry.SHA256 != core.Hash(string(before)) {
		return plan, errors.New("固定基础文件不属于完整原目录观察")
	}
	plan.TargetPolicy = intrusionManagedPolicy{Format: 1, Action: "nftables", Name: "sshd", Table: "f2b-table", Chain: "f2b-chain", IPv4Set: "addr-set-sshd", IPv6Set: "addr6-set-sshd", Ports: slices.Clone(ports), MaxMatches: ob.MaxMatches}
	owner := *factory.Owner
	plan.TargetFactoryFile = hardeningJournalFile{Exists: true, Mode: factory.Mode, Owner: &owner, Data: []byte(fmt.Sprintf("[sshd]\nbackend = systemd\nbanaction = nftables\nport = %s\n", strings.Join(labels, ",")))}
	plan.DiskProjectionSHA256, err = intrusionBackendDiskProjection(ob, plan.TargetPolicy)
	return plan, err
}

type intrusionBackendPlanShape struct {
	id      string
	raw     []byte
	subject [2]int
}

var intrusionBackendPlanShapeLast atomic.Pointer[intrusionBackendPlanShape]

func intrusionBackendPlanDecode(raw []byte, id string) (intrusionBackendPlan, error) {
	// One previously validated canonical byte image; callers still read the
	// original plan from disk and check current process/boot/guard state.
	subject := intrusionBackendDecodeSubject()
	if known := intrusionBackendPlanShapeLast.Load(); known != nil && known.subject == subject && known.id == id && bytes.Equal(known.raw, raw) {
		var plan intrusionBackendPlan
		err := json.Unmarshal(raw, &plan)
		return plan, err
	}
	plan, err := intrusionBackendPlanDecodeUncached(raw, id)
	if err == nil && intrusionBackendDecodeSubject() == subject {
		intrusionBackendPlanShapeLast.Store(&intrusionBackendPlanShape{id, bytes.Clone(raw), subject})
	}
	return plan, err
}

func intrusionBackendPlanDecodeUncached(raw []byte, id string) (intrusionBackendPlan, error) {
	var plan intrusionBackendPlan
	if len(raw) == 0 || len(raw) > intrusionJournalBytes || decodeIntrusionV2JSON(raw, &plan) != nil || plan.ID != id {
		return plan, errors.New("旧动作原计划格式、容量或任务不符")
	}
	derived, err := intrusionBackendPlanDerive(plan)
	if err != nil {
		return plan, err
	}
	canonical, err := intrusionJournalEncode(derived)
	if err != nil || !bytes.Equal(canonical, raw) {
		return plan, errors.New("旧动作原计划不含完整确定目标，未修补或重解释")
	}
	return plan, nil
}
