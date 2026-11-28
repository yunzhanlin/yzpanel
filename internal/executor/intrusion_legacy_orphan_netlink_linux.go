//go:build linux

package executor

import (
	"context"
	"errors"
	"net/netip"
	"strconv"
)

// Distinct from intrusionLegacyRemovalSetValid. No fake retain handle is
// invented for an orphan. The canonical original references cannot overlap
// a duplicate group's address, dropped handle or retained current protection.
func intrusionLegacyRetirementSetValid(p intrusionLegacyOrphanPlan, duplicates []intrusionLegacyRuleRemoval) bool {
	if p.Format != 1 || !intrusionBackendDigestValid(p.OriginalRulesetSHA256) || !intrusionBackendDigestValid(p.OriginalDirectorySHA256) || len(p.Removals) == 0 || len(p.Removals)+len(duplicates) > intrusionLegacyDuplicateLimit || len(duplicates) > 0 && !intrusionLegacyRemovalSetValid(duplicates) {
		return false
	}
	seen := map[string]bool{}
	addresses := map[string]bool{}
	tables := map[string][2]uint64{}
	for i, r := range p.Removals {
		ip, e := netip.ParseAddr(r.Address)
		if e != nil || ip.String() != r.Address || ip.Is4In6() || ip.Zone() != "" || r.Family != "ip" && r.Family != "ip6" || ip.Is4() != (r.Family == "ip") || !intrusionBackendDigestValid(r.OriginalRuleSHA256) {
			return false
		}
		for _, h := range []uint64{r.Handle, r.TableHandle, r.ChainHandle} {
			if h == 0 || h > 1<<53-1 {
				return false
			}
		}
		if i > 0 {
			prev := p.Removals[i-1]
			if prev.Family > r.Family || prev.Family == r.Family && prev.Handle >= r.Handle {
				return false
			}
		}
		key := r.Family + ":" + strconv.FormatUint(r.Handle, 10)
		address := r.Family + ":" + r.Address
		scope := [2]uint64{r.TableHandle, r.ChainHandle}
		if seen[key] || addresses[address] || tables[r.Family] != ([2]uint64{}) && tables[r.Family] != scope {
			return false
		}
		seen[key], addresses[address], tables[r.Family] = true, true, scope
	}
	for _, r := range duplicates {
		if addresses[r.Family+":"+r.Address] || seen[r.Family+":"+strconv.FormatUint(r.Handle, 10)] || seen[r.Family+":"+strconv.FormatUint(r.Retain, 10)] {
			return false
		}
	}
	return true
}

func intrusionNftLegacyRetirementDeleteBatch(generation uint32, p intrusionLegacyOrphanPlan, duplicates []intrusionLegacyRuleRemoval, seq, port uint32) ([]byte, map[uint32][]byte, error) {
	if !intrusionLegacyRetirementSetValid(p, duplicates) {
		return nil, nil, errors.New("旧残留事务缺原完整归属或与当前保护交叉")
	}
	refs := make([]intrusionLegacyHandleRef, 0, len(p.Removals)+len(duplicates))
	for _, r := range p.Removals {
		refs = append(refs, intrusionLegacyHandleRef{r.Family, r.Handle})
	}
	for _, r := range duplicates {
		refs = append(refs, intrusionLegacyHandleRef{r.Family, r.Handle})
	}
	return intrusionNftLegacyHandleBatch(generation, refs, seq, port)
}
func (c *intrusionNftCAS) deleteLegacyRetirement(ctx context.Context, generation uint32, p intrusionLegacyOrphanPlan, duplicates []intrusionLegacyRuleRemoval) (uint32, error) {
	return c.deleteLegacyBatch(ctx, generation, len(p.Removals)+len(duplicates), func(seq, port uint32) ([]byte, map[uint32][]byte, error) {
		return intrusionNftLegacyRetirementDeleteBatch(generation, p, duplicates, seq, port)
	})
}
