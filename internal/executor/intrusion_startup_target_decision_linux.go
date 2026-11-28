//go:build linux

package executor

import (
	"bytes"
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path"
	"reflect"
	"time"

	"local/panel/internal/core"
)

const intrusionStartupTargetDirectory = "target"
const intrusionStartupTargetCredential = "panel-target-cutover"
const intrusionStartupTargetDecisionLeaf = "decision.json"
const intrusionStartupTargetAcceptedLeaf = "accepted.json"
const intrusionStartupTargetLoadedLeaf = "loaded.json"

//go:embed intrusion_startup_target_proof.py
var intrusionStartupTargetProofScript string

type intrusionStartupTargetSpec struct {
	ID             string            `json:"id"`
	Attempt        string            `json:"attempt"`
	PreparationSHA string            `json:"preparation_sha256"`
	FactorySHA     string            `json:"factory_sha256"`
	FactoryMode    uint32            `json:"factory_mode"`
	FactorySize    int64             `json:"factory_size"`
	FactoryUID     uint32            `json:"factory_uid"`
	FactoryGID     uint32            `json:"factory_gid"`
	PolicySHA      string            `json:"policy_sha256"`
	Recipe         map[string]string `json:"recipe"`
	RecipeSHA      string            `json:"recipe_sha256"`
	Version        string            `json:"version"`
}

type intrusionStartupTargetFile struct {
	ChangedNS  int64  `json:"changed_ns"`
	Device     uint64 `json:"device"`
	GID        uint32 `json:"gid"`
	Inode      uint64 `json:"inode"`
	Mode       uint32 `json:"mode"`
	ModifiedNS int64  `json:"modified_ns"`
	SHA256     string `json:"sha256"`
	Size       int64  `json:"size"`
	UID        uint32 `json:"uid"`
}

type intrusionStartupTargetDecision struct {
	Format            int                        `json:"format"`
	Kind              string                     `json:"kind"`
	ID                string                     `json:"id"`
	Attempt           string                     `json:"attempt"`
	GuardSHA          string                     `json:"guard_sha256"`
	PreparationSHA    string                     `json:"preparation_sha256"`
	FactoryRecordsSHA string                     `json:"factory_records_sha256"`
	Factory           intrusionStartupTargetFile `json:"factory"`
	PolicySHA         string                     `json:"policy_sha256"`
	RecipeSHA         string                     `json:"recipe_sha256"`
	Boot              string                     `json:"boot_id"`
	NetNS             uint64                     `json:"netns"`
	CreatedBoottime   int64                      `json:"created_boottime_ns"`
	Deadline          int64                      `json:"deadline_boottime_ns"`
}

type intrusionStartupTargetAcceptance struct {
	Format      int                          `json:"format"`
	State       string                       `json:"state"`
	DecisionSHA string                       `json:"decision_sha256"`
	ClaimSHA    string                       `json:"claim_sha256"`
	Identity    intrusionStartupRestartClaim `json:"identity"`
	Boottime    int64                        `json:"observed_boottime_ns"`
	WallNS      int64                        `json:"observed_wall_ns"`
}

type intrusionStartupTargetLoaded struct {
	intrusionStartupTargetAcceptance
	AcceptedSHA string                     `json:"accepted_sha256"`
	Factory     intrusionStartupTargetFile `json:"factory"`
	RecipeSHA   string                     `json:"recipe_sha256"`
}

// Sorted recursively, exact integer precision and no HTML escaping: identical
// to the fixed Python handoff encoder. This is new-format data only.
func intrusionStartupTargetCanonical(value any) ([]byte, error) {
	raw, err := json.Marshal(value)
	if err != nil {
		return nil, err
	}
	var tree any
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	if err = d.Decode(&tree); err != nil {
		return nil, err
	}
	var b bytes.Buffer
	e := json.NewEncoder(&b)
	e.SetEscapeHTML(false)
	if err = e.Encode(tree); err != nil {
		return nil, err
	}
	if b.Len() > 32<<10 {
		return nil, errors.New("目标消费记录超出固定容量")
	}
	return b.Bytes(), nil
}

func intrusionStartupTargetSpecFor(g intrusionBackendGuard) (out intrusionStartupTargetSpec, err error) {
	if g.Startup == nil || g.Startup.Format != 4 || g.Format != 2 || g.Protection == nil {
		return out, errors.New("目标加载需要独立格式4原任务")
	}
	p, err := intrusionBackendPlanDecode(g.Preparation, g.ID)
	if err != nil {
		return out, err
	}
	values, err := intrusionStockActionValues(p.TargetPolicy, "nft", "<known/chain>")
	if err != nil {
		return out, err
	}
	values["banEpoch"] = "0"
	policy, err := intrusionStartupTargetCanonical(p.TargetPolicy)
	if err != nil {
		return out, err
	}
	recipe, err := intrusionStartupTargetCanonical(values)
	if err != nil {
		return out, err
	}
	f := p.TargetFactoryFile
	return intrusionStartupTargetSpec{g.ID, g.Attempt, hardeningJournalDigest(g.Preparation), hardeningJournalDigest(f.Data), f.Mode, int64(len(f.Data)), f.Owner.UID, f.Owner.GID, hardeningJournalDigest(policy), values, hardeningJournalDigest(recipe), p.Observation.Legacy.Version}, nil
}

func intrusionStartupTargetDecisionDecode(raw []byte, g intrusionBackendGuard, guard []byte) (out intrusionStartupTargetDecision, err error) {
	spec, err := intrusionStartupTargetSpecFor(g)
	if err != nil {
		return out, err
	}
	stored, err := intrusionBackendGuardDecode(guard)
	if err != nil || !reflect.DeepEqual(stored, g) {
		return out, errors.New("目标决定缺原完整守卫")
	}
	if len(raw) > 32<<10 || decodeIntrusionV2JSON(raw, &out) != nil {
		return out, errors.New("目标决定不完整")
	}
	encoded, err := intrusionStartupTargetCanonical(out)
	f := out.Factory
	if err != nil || !bytes.Equal(raw, encoded) || out.Format != 1 || out.Kind != "load-original-nftables-target-v1" ||
		out.ID != g.ID || out.Attempt != g.Attempt || out.GuardSHA != hardeningJournalDigest(guard) || out.PreparationSHA != spec.PreparationSHA ||
		!intrusionBackendDigestValid(out.FactoryRecordsSHA) || out.PolicySHA != spec.PolicySHA || out.RecipeSHA != spec.RecipeSHA ||
		out.Boot != g.Startup.BootID || out.NetNS != g.Protection.NetNS || out.Deadline != g.Protection.RecoveryDeadlineBoottimeNS ||
		out.CreatedBoottime < g.Protection.IssuedBoottimeNS || out.CreatedBoottime >= out.Deadline ||
		f.Device == 0 || f.Inode == 0 || f.Mode != spec.FactoryMode || f.UID != spec.FactoryUID || f.GID != spec.FactoryGID || f.SHA256 != spec.FactorySHA || f.Size != spec.FactorySize || f.Size <= 0 || f.Size > 16<<10 || f.ModifiedNS <= 0 || f.ChangedNS <= 0 {
		return out, errors.New("目标决定未绑定原任务、固定目标文件或保护期限")
	}
	return out, nil
}

func (s *Service) readIntrusionStartupTargetFile(g intrusionBackendGuard) (out intrusionStartupTargetFile, err error) {
	spec, err := intrusionStartupTargetSpecFor(g)
	if err != nil {
		return out, err
	}
	parent := s.systemPath("/etc/fail2ban/jail.d")
	if err = s.wafOwnedDirectory(parent, false); err != nil {
		return out, err
	}
	root, err := os.OpenRoot(parent)
	if err != nil {
		return out, err
	}
	defer root.Close()
	f, _, err := intrusionConfigurationReadFileData(root, intrusionFactoryBaseName)
	if err != nil {
		return out, err
	}
	if f.Mode != spec.FactoryMode || f.UID != spec.FactoryUID || f.GID != spec.FactoryGID || f.SHA256 != spec.FactorySHA {
		return out, errors.New("当前文件不是原完整目标图像")
	}
	if err = intrusionFileRootCurrent(root, parent); err != nil {
		return out, err
	}
	return intrusionStartupTargetFile{f.ChangedNS, f.Device, f.GID, f.Inode, f.Mode, f.ModifiedNS, f.SHA256, f.Size, f.UID}, nil
}

func (s *Service) intrusionStartupTargetRoot(g intrusionBackendGuard, create bool) (*os.Root, bool, error) {
	if _, err := intrusionStartupTargetSpecFor(g); err != nil {
		return nil, false, err
	}
	files, _, err := s.intrusionStartupFileRoot(g, false)
	if err != nil {
		return nil, false, err
	}
	defer files.Close()
	def, _, err := intrusionBackendOpenPrivate(files, intrusionStartupDefinitionDirectory, false)
	if err != nil {
		return nil, false, err
	}
	defer def.Close()
	return intrusionBackendOpenPrivate(def, intrusionStartupTargetDirectory, create)
}

func readIntrusionStartupTargetRecord(root *os.Root, leaf string, out any) ([]byte, intrusionRejoinPin, error) {
	raw, pin, err := intrusionRejoinRead(root, leaf, leaf, 32<<10)
	if err != nil || !pin.Exists {
		return raw, pin, err
	}
	if pin.Mode != 0600 || decodeIntrusionV2JSON(raw, out) != nil {
		return nil, pin, errors.New("目标消费记录未知或不完整")
	}
	canonical, err := intrusionStartupTargetCanonical(out)
	if err != nil || !bytes.Equal(raw, canonical) {
		return nil, pin, errors.New("目标消费记录不是原规范字节")
	}
	return raw, pin, nil
}

// Private preparation only: no service dispatch, arbitrary path or public API.
// The real producer must supply its full protection/runtime boundary. A lost
// write reserves this attempt permanently; a second call cannot rebuild it.
func (s *Service) prepareIntrusionStartupTargetDecision(ctx context.Context, lock *os.File, g intrusionBackendGuard, guard []byte, check func(context.Context) error) error {
	if check == nil || ctx.Err() != nil {
		return errors.New("目标决定缺原受控边界")
	}
	id, err := intrusionOriginalJob(ctx)
	if err != nil || id != g.ID {
		return errors.New("目标决定不属于原迁移任务")
	}
	if err = s.intrusionBackendGuardIdentity(lock, g, guard); err != nil {
		return err
	}
	spec, err := intrusionStartupTargetSpecFor(g)
	if err != nil {
		return err
	}
	if err = check(ctx); err != nil {
		return err
	}
	files, _, err := s.intrusionStartupFileRoot(g, false)
	if err != nil {
		return err
	}
	defer files.Close()
	def, _, err := intrusionBackendOpenPrivate(files, intrusionStartupDefinitionDirectory, false)
	if err != nil {
		return err
	}
	defer def.Close()
	if _, err = def.Lstat(intrusionStartupStopLeaf); !errors.Is(err, os.ErrNotExist) {
		return errors.New("原停止已准备或未知，不能补写目标决定")
	}
	handoff, _, he := intrusionBackendOpenPrivate(def, intrusionStartupHandoffDirectory, false)
	if he == nil {
		defer handoff.Close()
		for _, leaf := range []string{intrusionStartupRestartLeaf, intrusionStartupClaimLeaf} {
			if _, e := handoff.Lstat(leaf); !errors.Is(e, os.ErrNotExist) {
				return errors.New("原交接已派发或未知，不能补写目标决定")
			}
		}
	} else if !errors.Is(he, os.ErrNotExist) {
		return he
	}
	file, err := s.readIntrusionStartupTargetFile(g)
	if err != nil {
		return err
	}
	fingerprint, err := s.readIntrusionStartupTargetFactory(g, guard)
	if err != nil {
		return err
	}
	now, err := intrusionCurrentClock()
	if err != nil {
		return err
	}
	d := intrusionStartupTargetDecision{1, "load-original-nftables-target-v1", g.ID, g.Attempt, hardeningJournalDigest(guard), spec.PreparationSHA, fingerprint, file, spec.PolicySHA, spec.RecipeSHA, g.Startup.BootID, g.Protection.NetNS, now, g.Protection.RecoveryDeadlineBoottimeNS}
	raw, err := intrusionStartupTargetCanonical(d)
	if err != nil {
		return err
	}
	if _, err = intrusionStartupTargetDecisionDecode(raw, g, guard); err != nil {
		return err
	}
	if err = check(ctx); err != nil {
		return err
	}
	again, err := s.readIntrusionStartupTargetFile(g)
	if err != nil || again != file {
		return errors.New("目标决定准备期间实际目标文件改变")
	}
	other, err := s.readIntrusionStartupTargetFactory(g, guard)
	if err != nil || other != fingerprint {
		return errors.New("目标决定准备期间原配置确认改变")
	}
	if err = s.intrusionBackendGuardIdentity(lock, g, guard); err != nil {
		return err
	}
	clock, err := intrusionCurrentClock()
	if err != nil || clock >= d.Deadline || ctx.Err() != nil {
		return errors.New("目标决定保护窗口已过期")
	}
	root, created, err := s.intrusionStartupTargetRoot(g, true)
	if err != nil {
		return err
	}
	defer root.Close()
	if !created {
		return errors.New("原目标决定已存在或部分写入，未重放")
	}
	return intrusionBackendExclusiveWrite(root, intrusionStartupTargetDecisionLeaf, raw)
}

func readIntrusionStartupTargetInventory(root *os.Root) error {
	f, err := root.Open(".")
	if err != nil {
		return err
	}
	defer f.Close()
	entries, err := f.ReadDir(4)
	if err != nil && !errors.Is(err, io.EOF) || len(entries) == 0 || len(entries) > 3 {
		return errors.New("目标决定库存未知或部分写入")
	}
	hasDecision, hasAccepted, hasLoaded := false, false, false
	for _, e := range entries {
		switch e.Name() {
		case intrusionStartupTargetDecisionLeaf:
			hasDecision = true
		case intrusionStartupTargetAcceptedLeaf:
			hasAccepted = true
		case intrusionStartupTargetLoadedLeaf:
			hasLoaded = true
		default:
			return errors.New("目标决定库存含未知记录")
		}
		raw, pin, e := intrusionRejoinRead(root, e.Name(), e.Name(), 32<<10)
		if e != nil || !pin.Exists || pin.Mode != 0600 {
			return errors.New("目标决定库存含不安全或部分记录")
		}
		var object map[string]json.RawMessage
		if decodeIntrusionV2JSON(raw, &object) != nil {
			return errors.New("目标决定库存含不完整记录")
		}
		canonical, e := intrusionStartupTargetCanonical(object)
		if e != nil || !bytes.Equal(canonical, raw) {
			return errors.New("目标决定库存不是原规范记录")
		}
	}
	if !hasDecision || hasLoaded && !hasAccepted {
		return errors.New("目标决定或消费前序记录缺失")
	}
	return nil
}

func (s *Service) readIntrusionStartupTargetConsumption(g intrusionBackendGuard, guard []byte, ledger intrusionStartupRestartLedger) (intrusionStartupTargetLoaded, []byte, error) {
	loaded, raw, _, err := s.readIntrusionStartupTargetConsumptionPinned(g, guard, ledger)
	return loaded, raw, err
}

func (s *Service) readIntrusionStartupTargetConsumptionPinned(g intrusionBackendGuard, guard []byte, ledger intrusionStartupRestartLedger) (intrusionStartupTargetLoaded, []byte, intrusionRejoinPin, error) {
	var loaded intrusionStartupTargetLoaded
	root, _, err := s.intrusionStartupTargetRoot(g, false)
	if err != nil {
		return loaded, nil, intrusionRejoinPin{}, err
	}
	defer root.Close()
	if err = readIntrusionStartupTargetInventory(root); err != nil {
		return loaded, nil, intrusionRejoinPin{}, err
	}
	var d intrusionStartupTargetDecision
	draw, dp, err := readIntrusionStartupTargetRecord(root, intrusionStartupTargetDecisionLeaf, &d)
	if err != nil || !dp.Exists {
		return loaded, nil, intrusionRejoinPin{}, errors.New("缺原目标决定")
	}
	if _, err = intrusionStartupTargetDecisionDecode(draw, g, guard); err != nil {
		return loaded, nil, intrusionRejoinPin{}, err
	}
	var accepted intrusionStartupTargetAcceptance
	_, ap, err := readIntrusionStartupTargetRecord(root, intrusionStartupTargetAcceptedLeaf, &accepted)
	if err != nil || !ap.Exists {
		return loaded, nil, intrusionRejoinPin{}, errors.New("缺新启动的目标消费凭据")
	}
	raw, lp, err := readIntrusionStartupTargetRecord(root, intrusionStartupTargetLoadedLeaf, &loaded)
	if err != nil || !lp.Exists {
		return loaded, nil, intrusionRejoinPin{}, errors.New("目标动作尚未实际加载确认")
	}
	for i, a := range []intrusionStartupTargetAcceptance{accepted, loaded.intrusionStartupTargetAcceptance} {
		state := "accepted"
		minimum := d.CreatedBoottime
		if ledger.Restart.ArmedBoottime > minimum {
			minimum = ledger.Restart.ArmedBoottime
		}
		if i == 1 {
			state = "loaded"
			minimum = accepted.Boottime
		}
		if a.Format != 1 || a.State != state || a.DecisionSHA != dp.SHA256 || a.ClaimSHA != ledger.ClaimPin.SHA256 || a.Identity != ledger.Claim || a.Boottime < minimum || a.Boottime >= d.Deadline || a.WallNS <= 0 {
			return loaded, nil, intrusionRejoinPin{}, errors.New("目标消费凭据不属于原决定和实际新接收进程")
		}
	}
	if loaded.AcceptedSHA != ap.SHA256 || loaded.Factory != d.Factory || loaded.RecipeSHA != d.RecipeSHA {
		return loaded, nil, intrusionRejoinPin{}, errors.New("目标加载未绑定原消费和完整目标文件/动作")
	}
	current, err := s.readIntrusionStartupTargetFile(g)
	if err != nil || current != d.Factory {
		return loaded, nil, intrusionRejoinPin{}, errors.New("目标加载后的实际文件已变")
	}
	currentSHA, err := s.readIntrusionStartupTargetFactory(g, guard)
	if err != nil || currentSHA != d.FactoryRecordsSHA {
		return loaded, nil, intrusionRejoinPin{}, errors.New("目标加载后的原配置确认已变")
	}
	return loaded, raw, lp, nil
}

// One bounded GET can create only the server's own observation receipt. A
// missing/lost reply is unknown, never a second GET inside this operation or
// permission to reapply a configuration/action. A later explicit read observes
// the same server receipt, whose first timestamp is not refreshed.
func (s *Service) queryIntrusionStartupTargetLoaded(ctx context.Context, lock *os.File, g intrusionBackendGuard, guard []byte, ledger intrusionStartupRestartLedger) (intrusionStartupTargetLoaded, []byte, error) {
	loaded, raw, _, err := s.queryIntrusionStartupTargetLoadedPinned(ctx, lock, g, guard, ledger)
	return loaded, raw, err
}

func (s *Service) queryIntrusionStartupTargetLoadedPinned(ctx context.Context, lock *os.File, g intrusionBackendGuard, guard []byte, ledger intrusionStartupRestartLedger) (intrusionStartupTargetLoaded, []byte, intrusionRejoinPin, error) {
	var empty intrusionStartupTargetLoaded
	if _, err := intrusionStartupTargetSpecFor(g); err != nil {
		return empty, nil, intrusionRejoinPin{}, err
	}
	if s.Config.Inspect == nil || ctx.Err() != nil {
		return empty, nil, intrusionRejoinPin{}, errors.New("缺原目标加载只读通道")
	}
	if err := s.intrusionBackendGuardIdentity(lock, g, guard); err != nil {
		return empty, nil, intrusionRejoinPin{}, err
	}
	if ledger.Scope != intrusionStartupHandoffIdentity(g, guard, ledger.Scope.ModelSHA, ledger.Scope.OriginSHA) {
		return empty, nil, intrusionRejoinPin{}, errors.New("目标加载查询不属于原交接范围")
	}
	files, _, err := s.intrusionStartupFileRoot(g, false)
	if err != nil {
		return empty, nil, intrusionRejoinPin{}, err
	}
	defer files.Close()
	def, _, err := intrusionBackendOpenPrivate(files, intrusionStartupDefinitionDirectory, false)
	if err != nil {
		return empty, nil, intrusionRejoinPin{}, err
	}
	defer def.Close()
	handoff, _, err := intrusionBackendOpenPrivate(def, intrusionStartupHandoffDirectory, false)
	if err != nil {
		return empty, nil, intrusionRejoinPin{}, err
	}
	defer handoff.Close()
	fresh, err := readIntrusionStartupRestartLedger(def, handoff, ledger.Scope, ledger.CapsulePin.SHA256, ledger.Restart.ManagerOwner)
	if err != nil || !reflect.DeepEqual(fresh, ledger) {
		return empty, nil, intrusionRejoinPin{}, errors.New("目标加载查询的原交接记录已变")
	}
	target, _, err := s.intrusionStartupTargetRoot(g, false)
	if err != nil {
		return empty, nil, intrusionRejoinPin{}, err
	}
	defer target.Close()
	var decision intrusionStartupTargetDecision
	draw, dp, err := readIntrusionStartupTargetRecord(target, intrusionStartupTargetDecisionLeaf, &decision)
	if err != nil || !dp.Exists {
		return empty, nil, intrusionRejoinPin{}, errors.New("目标加载查询缺原决定")
	}
	if _, err = intrusionStartupTargetDecisionDecode(draw, g, guard); err != nil {
		return empty, nil, intrusionRejoinPin{}, err
	}
	nonce := core.ID()
	bounded, cancel := context.WithTimeout(ctx, 4*time.Second)
	reply, err := s.Config.Inspect(bounded, "/usr/bin/fail2ban-client", "get", "sshd", "panel-target-loaded", ledger.ClaimPin.SHA256, dp.SHA256, nonce)
	timedOut := bounded.Err() != nil
	cancel()
	if err != nil || timedOut {
		return empty, nil, intrusionRejoinPin{}, errors.New("原目标加载查询回复未知，未重发")
	}
	var result struct {
		Format      int    `json:"format"`
		Nonce       string `json:"nonce"`
		ClaimSHA    string `json:"claim_sha256"`
		DecisionSHA string `json:"decision_sha256"`
		AcceptedSHA string `json:"accepted_sha256"`
		LoadedSHA   string `json:"loaded_sha256"`
	}
	if len(reply) > 2048 || decodeIntrusionV2JSON([]byte(reply), &result) != nil {
		return empty, nil, intrusionRejoinPin{}, errors.New("目标加载回复不完整")
	}
	loaded, raw, pin, err := s.readIntrusionStartupTargetConsumptionPinned(g, guard, ledger)
	if err != nil {
		return empty, nil, intrusionRejoinPin{}, err
	}
	if result.Format != 1 || result.Nonce != nonce || result.ClaimSHA != ledger.ClaimPin.SHA256 || result.DecisionSHA != dp.SHA256 || result.AcceptedSHA != loaded.AcceptedSHA || result.LoadedSHA != hardeningJournalDigest(raw) {
		return empty, nil, intrusionRejoinPin{}, errors.New("目标加载回复未绑定原消费记录")
	}
	if err = s.intrusionBackendGuardIdentity(lock, g, guard); err != nil {
		return empty, nil, intrusionRejoinPin{}, err
	}
	again, err := readIntrusionStartupRestartLedger(def, handoff, ledger.Scope, ledger.CapsulePin.SHA256, ledger.Restart.ManagerOwner)
	if err != nil || !reflect.DeepEqual(again, ledger) {
		return empty, nil, intrusionRejoinPin{}, errors.New("目标加载查询期间原交接记录改变，未接受旧回复")
	}
	records, err := s.readIntrusionStartupTargetConsumptionRecords(g, guard, ledger)
	if err != nil || records.Pins[2] != pin || !bytes.Equal(records.Raw[2], raw) {
		return empty, nil, intrusionRejoinPin{}, errors.Join(errors.New("目标加载查询期间原加载文件身份改变"), err)
	}
	return loaded, raw, pin, ctx.Err()
}

func intrusionStartupTargetRender(g intrusionBackendGuard, p intrusionStartupPlan, base string) (string, string, error) {
	if err := intrusionStartupTicketProfile(&p); err != nil {
		return "", "", err
	}
	g.Startup = &p // Render the proposed sub-plan without changing the original guard.
	spec, err := intrusionStartupTargetSpecFor(g)
	if err != nil {
		return "", "", err
	}
	raw, err := intrusionStartupTargetCanonical(spec)
	if err != nil {
		return "", "", err
	}
	literal, _ := json.Marshal(string(raw))
	directory, _ := json.Marshal(p.handoffDirectory())
	job, _ := json.Marshal(p.ID)
	attempt, _ := json.Marshal(p.Attempt)
	probe, install := "", ""
	if p.TicketMetadata == 1 {
		probe, install = "\n\n"+intrusionCurrentTicketProbeScript, "    install_current_ticket_metadata_query()\n"
	}
	launcher := base + "\n\n" + intrusionStartupTicketHandoffScript + "\n\n" + intrusionStartupHandoffLaunchScript + "\n\n" + intrusionStartupReplacementProofScript + "\n\n" + intrusionStartupTargetProofScript + probe +
		"\n\nif __name__ == \"__main__\":\n" + install + "    rows, captured_at = claim_startup_ticket_handoff(" + string(directory) + ", " + string(job) + ", " + string(attempt) + ", \"fail2ban.service\")\n" +
		"    install_exact_ticket_handoff(rows, captured_at, database_path=\"" + intrusionStartupHandoffDB + "\")\n" +
		"    enable_startup_replacement_proof(" + string(directory) + ", " + string(job) + ", " + string(attempt) + ", \"fail2ban.service\")\n" +
		"    enable_startup_target_proof(" + string(directory) + ", json.loads(" + string(literal) + "))\n    start_managed_server()\n"
	extra := "LoadCredential=" + intrusionStartupHandoffCredential + ":" + path.Join(p.handoffDirectory(), "capsule.json") + "\n" +
		"LoadCredential=" + intrusionStartupTargetCredential + ":" + path.Join(path.Dir(p.handoffDirectory()), intrusionStartupTargetDirectory, intrusionStartupTargetDecisionLeaf) + "\nRestart=no\n"
	return launcher, extra, nil
}
