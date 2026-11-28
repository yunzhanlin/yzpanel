//go:build linux

package executor

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"syscall"
)

type intrusionTargetCommon struct {
	Format       int    `json:"format"`
	ID           string `json:"id"`
	Attempt      string `json:"attempt"`
	GuardSHA256  string `json:"guard_sha256"`
	ModuleSHA256 string `json:"module_sha256"`
}
type intrusionTargetNative struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
}
type intrusionTargetCreate struct {
	intrusionTargetCommon
	Operation    string                `json:"operation"`
	Table        string                `json:"table"`
	Before       string                `json:"before"`
	BeforeSHA256 string                `json:"before_sha256"`
	Native       intrusionTargetNative `json:"native"`
	NetNS        uint64                `json:"netns"`
	Boot         string                `json:"boot"`
	PID          string                `json:"pid"`
	Start        string                `json:"start"`
}
type intrusionTargetOrigin struct {
	intrusionTargetCommon
	CreateIntentSHA256 string `json:"create_intent_sha256"`
	Image              string `json:"image"`
	ImageSHA256        string `json:"image_sha256"`
}
type intrusionTargetReady struct {
	intrusionTargetCommon
	OriginSHA256 string `json:"origin_sha256"`
	Image        string `json:"image"`
	ImageSHA256  string `json:"image_sha256"`
}
type intrusionTargetOriginEvidence struct {
	CreateSHA256, OriginSHA256, ReadySHA256 string
	TableHandle                             uint64
}

func intrusionTargetCommonValid(c intrusionTargetCommon, g intrusionBackendGuard, binding intrusionTicketBinding) bool {
	return c.Format == 1 && c.ID == g.ID && c.Attempt == g.Attempt && c.GuardSHA256 == binding.GuardSHA256 && c.ModuleSHA256 == binding.ModuleSHA256
}

// Validate the actual exclusive-create result, never infer ownership from a
// matching name. No captured address is an input for a mutation or replay.
func intrusionTargetCreatedHandle(raw []byte, p intrusionManagedPolicy) (uint64, error) {
	var doc map[string][]map[string]json.RawMessage
	if len(raw) == 0 || len(raw) > 24<<10 || decodeIntrusionV2JSON(raw, &doc) != nil || len(doc) != 1 || doc["nftables"] == nil || len(doc["nftables"]) > 2 {
		return 0, errors.New("原排他创建图像未知")
	}
	var handle uint64
	meta := false
	for _, object := range doc["nftables"] {
		if len(object) != 1 {
			return 0, errors.New("原排他创建对象不唯一")
		}
		if _, ok := object["metainfo"]; ok {
			if meta {
				return 0, errors.New("原创建元数据重复")
			}
			meta = true
			continue
		}
		table, ok := object["table"]
		if !ok || handle != 0 || !intrusionReceiptExactKeys(table, "family", "name", "handle") {
			return 0, errors.New("原排他创建并非单一空表")
		}
		var row struct {
			Family, Name string
			Handle       uint64
		}
		if decodeIntrusionV2JSON(table, &row) != nil || row.Family != "inet" || row.Name != p.Table || row.Handle == 0 || row.Handle > 1<<53-1 {
			return 0, errors.New("原创建表身份或句柄未知")
		}
		handle = row.Handle
	}
	if handle == 0 {
		return 0, errors.New("原排他创建缺少表")
	}
	return handle, nil
}

func intrusionTargetReadyScope(raw []byte, p intrusionManagedPolicy) (intrusionNftScope, map[string]bool, error) {
	var doc map[string][]map[string]json.RawMessage
	if len(raw) == 0 || len(raw) > 24<<10 || decodeIntrusionV2JSON(raw, &doc) != nil {
		return intrusionNftScope{}, nil, errors.New("原目标完整图像未知")
	}
	addresses := []netip.Addr{}
	families := map[string]bool{}
	for _, object := range doc["nftables"] {
		if data, ok := object["set"]; ok {
			var set struct {
				Family, Table, Name, Type string
				Handle                    uint64
				Elem                      []string
			}
			if decodeIntrusionV2JSON(data, &set) != nil {
				return intrusionNftScope{}, nil, errors.New("原目标集合未知")
			}
			families[set.Name] = true
			for _, label := range set.Elem {
				ip, e := netip.ParseAddr(label)
				if e != nil || ip.String() != label || ip.Is4In6() || ip.Zone() != "" || len(addresses) >= 512 {
					return intrusionNftScope{}, nil, errors.New("原目标地址证据超限或未知")
				}
				addresses = append(addresses, ip)
			}
		}
	}
	bans, err := intrusionBackendTargetBans(raw, p, addresses)
	if err != nil {
		return intrusionNftScope{}, nil, err
	}
	return intrusionPolicyScope(p, bans), families, nil
}

func intrusionTargetTableHandle(raw []byte, p intrusionManagedPolicy) (uint64, error) {
	var doc map[string][]map[string]json.RawMessage
	if decodeIntrusionV2JSON(raw, &doc) != nil {
		return 0, errors.New("目标当前表图像未知")
	}
	var handle uint64
	for _, obj := range doc["nftables"] {
		if data, ok := obj["table"]; ok {
			var row struct {
				Family, Name string
				Handle       uint64
			}
			if handle != 0 || !intrusionReceiptExactKeys(data, "family", "name", "handle") || decodeIntrusionV2JSON(data, &row) != nil || row.Family != "inet" || row.Name != p.Table || row.Handle == 0 || row.Handle > 1<<53-1 {
				return 0, errors.New("目标当前表身份未知")
			}
			handle = row.Handle
		}
	}
	if handle == 0 {
		return 0, errors.New("目标当前表缺失")
	}
	return handle, nil
}

func intrusionTargetNetNS() uint64 {
	st, e := os.Stat("/proc/self/ns/net")
	if e != nil {
		return 0
	}
	v, ok := st.Sys().(*syscall.Stat_t)
	if !ok {
		return 0
	}
	return v.Ino
}

func (s *Service) readIntrusionTargetOrigin(module *os.Root, g intrusionBackendGuard, binding intrusionTicketBinding, current intrusionBackendPhaseObservation) (intrusionTargetOriginEvidence, error) {
	return s.readIntrusionTargetOriginRecords(module, g, binding, &current)
}

// nil current validates historical creation/ready evidence only. It NEVER
// claims that the original table is still present or authorizes deletion.
func (s *Service) readIntrusionTargetOriginRecords(module *os.Root, g intrusionBackendGuard, binding intrusionTicketBinding, current *intrusionBackendPhaseObservation) (intrusionTargetOriginEvidence, error) {
	var out intrusionTargetOriginEvidence
	p, err := intrusionBackendPlanDecode(g.Preparation, g.ID)
	if err != nil {
		return out, err
	}
	base := filepath.Join(s.Config.SecurityDir, intrusionBackendTicketDirectory, intrusionBackendOperationName(g))
	records := map[string]fileBackup{}
	for _, leaf := range []string{"target-create.intent.json", "target-origin.json", "target-ready.json"} {
		f, e := hardeningReadBackupLimit(module, leaf, filepath.Join(base, leaf), true, 128<<10)
		if e != nil || !f.existed || f.mode != 0600 {
			return out, errors.New("目标缺少原完整排他创建与就绪证据；未按同名接管")
		}
		records[leaf] = f
	}
	var create intrusionTargetCreate
	var origin intrusionTargetOrigin
	var ready intrusionTargetReady
	if decodeIntrusionV2JSON(records["target-create.intent.json"].data, &create) != nil || decodeIntrusionV2JSON(records["target-origin.json"].data, &origin) != nil || decodeIntrusionV2JSON(records["target-ready.json"].data, &ready) != nil || !intrusionTargetCommonValid(create.intrusionTargetCommon, g, binding) || !intrusionTargetCommonValid(origin.intrusionTargetCommon, g, binding) || !intrusionTargetCommonValid(ready.intrusionTargetCommon, g, binding) {
		return out, errors.New("原目标归属记录身份不一致")
	}
	var exactCreate map[string]json.RawMessage
	if decodeIntrusionV2JSON(records["target-create.intent.json"].data, &exactCreate) != nil || !intrusionReceiptExactKeys(exactCreate["native"], "path", "sha256") {
		return out, errors.New("原目标原生程序字段不完整或别名")
	}
	common := []string{"format", "id", "attempt", "guard_sha256", "module_sha256"}
	if !intrusionReceiptExactKeys(records["target-create.intent.json"].data, append(append([]string{}, common...), "operation", "table", "before", "before_sha256", "native", "netns", "boot", "pid", "start")...) || !intrusionReceiptExactKeys(records["target-origin.json"].data, append(append([]string{}, common...), "create_intent_sha256", "image", "image_sha256")...) || !intrusionReceiptExactKeys(records["target-ready.json"].data, append(append([]string{}, common...), "origin_sha256", "image", "image_sha256")...) {
		return out, errors.New("原目标归属字段不完整或别名")
	}
	if create.Operation != "exclusive-create-table" || create.Table != p.TargetPolicy.Table || create.Boot != p.BootID || create.PID != p.Observation.Legacy.PID || create.Start != p.Observation.Legacy.ProcessStart || create.BeforeSHA256 != hardeningJournalDigest([]byte(create.Before)) || create.Native.Path != "/usr/sbin/nft" || !intrusionBackendDigestValid(create.Native.SHA256) {
		return out, errors.New("原目标排他创建条件不匹配")
	}
	if err = intrusionNftTableKnownAbsent([]byte(create.Before), p.TargetPolicy.Table); err != nil {
		return out, err
	}
	currentNS := intrusionTargetNetNS()
	if currentNS == 0 || currentNS != create.NetNS {
		return out, errors.New("原目标网络命名空间改变")
	}
	native, err := intrusionBackendProgramRead(s.systemPath(create.Native.Path), false)
	if err != nil || native.SHA256 != create.Native.SHA256 {
		return out, errors.New("原目标原生命令程序改变")
	}
	out.CreateSHA256 = hardeningJournalDigest(records["target-create.intent.json"].data)
	out.OriginSHA256 = hardeningJournalDigest(records["target-origin.json"].data)
	out.ReadySHA256 = hardeningJournalDigest(records["target-ready.json"].data)
	if origin.CreateIntentSHA256 != out.CreateSHA256 || ready.OriginSHA256 != out.OriginSHA256 || origin.ImageSHA256 != hardeningJournalDigest([]byte(origin.Image)) || ready.ImageSHA256 != hardeningJournalDigest([]byte(ready.Image)) {
		return out, errors.New("原目标创建/就绪完整图像摘要不符")
	}
	out.TableHandle, err = intrusionTargetCreatedHandle([]byte(origin.Image), p.TargetPolicy)
	if err != nil {
		return out, err
	}
	readyHandle, e := intrusionTargetTableHandle([]byte(ready.Image), p.TargetPolicy)
	if e != nil || readyHandle != out.TableHandle {
		return out, errors.New("原创建与首次就绪表身份不匹配")
	}
	if current != nil {
		currentHandle, ce := intrusionTargetTableHandle(current.Kernel.targetImage, p.TargetPolicy)
		if !current.Kernel.TargetPresent || ce != nil || currentHandle != out.TableHandle {
			return out, errors.New("原尝试目标表已被替换；未按同名表接管")
		}
	}
	originalScope, families, e := intrusionTargetReadyScope([]byte(ready.Image), p.TargetPolicy)
	if e != nil {
		return out, e
	}
	oldID, e := intrusionNftRetainedPolicyIdentity([]byte(ready.Image), originalScope, len(originalScope.Banned) == 0, families)
	if e != nil {
		return out, e
	}
	if current != nil {
		newID, e := intrusionNftRetainedPolicyIdentity(current.Kernel.targetImage, intrusionPolicyScope(p.TargetPolicy, current.Kernel.TargetBans), len(current.Kernel.TargetBans) == 0, families)
		if e != nil || newID != oldID {
			return out, errors.New("原目标已存在对象、句柄或完整策略改变")
		}
	}
	for leaf, before := range records {
		after, e := hardeningReadBackupLimit(module, leaf, filepath.Join(base, leaf), true, 128<<10)
		if e != nil || !hardeningBackupSame(before, after) || !bytes.Equal(before.data, after.data) {
			return out, errors.New("恢复期间原目标归属文件改变")
		}
	}
	return out, nil
}
