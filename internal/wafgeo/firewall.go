package wafgeo

import (
	"errors"
	"net/netip"
	"slices"
)

func Countries() ([]string, error) {
	db, err := open()
	if err != nil {
		return nil, err
	}
	seen := map[[2]byte]bool{}
	for _, rows := range [][]addressRange{db.v4, db.v6} {
		for _, r := range rows {
			seen[r.country] = true
		}
	}
	var out []string
	for code := range seen {
		if string(code[:]) != "ZZ" {
			out = append(out, string(code[:]))
		}
	}
	slices.Sort(out)
	return out, nil
}

// Coalesce adjacent source ranges before passing them to nft interval sets.
func FirewallRanges(ids []string, limit int) ([]string, []string, error) {
	db, err := open()
	if err != nil {
		return nil, nil, err
	}
	countries := map[[2]byte]bool{}
	var regions []string
	for _, id := range ids {
		if CountryCode(id) && id != "ZZ" {
			countries[[2]byte([]byte(id))] = false
		} else {
			regions = append(regions, id)
		}
	}
	slices.Sort(regions)
	if err = db.validateSelection(regions); err != nil {
		return nil, nil, err
	}
	selected := map[uint32]bool{}
	for _, id := range regions {
		for _, ref := range db.regionRanges[id] {
			selected[ref] = true
		}
	}
	var out [2][]string
	for family, rows := range [][]addressRange{db.v4, db.v6} {
		var lo, hi netip.Addr
		flush := func() {
			if !lo.IsValid() {
				return
			}
			item := lo.String()
			if hi != lo {
				item += "-" + hi.String()
			}
			out[family] = append(out[family], item)
			limit--
		}
		for i, r := range rows {
			ref := uint32(i)
			if family == 1 {
				ref |= ipv6RangeBit
			}
			if _, ok := countries[r.country]; ok {
				countries[r.country] = true
			} else if !selected[ref] {
				continue
			}
			if hi.IsValid() && hi.Next() == r.first {
				hi = r.last
				continue
			}
			flush()
			if limit <= 0 {
				return nil, nil, errors.New("所选地区网段过多")
			}
			lo, hi = r.first, r.last
		}
		flush()
	}
	for _, present := range countries {
		if !present {
			return nil, nil, errors.New("未知国家或地区代码")
		}
	}
	if len(out[0])+len(out[1]) == 0 {
		return nil, nil, errors.New("地区无可用网段")
	}
	return out[0], out[1], nil
}
