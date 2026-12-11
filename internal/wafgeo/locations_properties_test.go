package wafgeo

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"
)

// This models 32 independently labelled addresses across both families,
// including the last address of each family. The CSV interleaves the families.
func FuzzRegionalPrefixesExactUnion(f *testing.F) {
	for _, labels := range []uint64{0, 0x5555555555555555, 0xaaaaaaaaaaaaaaaa, 0xffffffffffffffff, 0xe4e4e4e4e4e4e4e4} {
		for selection := uint8(0); selection < 8; selection++ {
			f.Add(labels, selection)
		}
	}
	f.Fuzz(func(t *testing.T, labels uint64, selection uint8) {
		var csv strings.Builder
		choice := selection & 7
		type area struct{ province, city string }
		provinces := []area{{"Beijing", ""}, {"Beijing", "Alpha"}, {"Beijing", "Beta"}}
		expected := map[netip.Addr]bool{}
		write := func(ip netip.Addr, label uint64) {
			if label == 0 {
				fmt.Fprintf(&csv, "%s,%s,US,,\n", ip, ip)
				return
			}
			a := provinces[label-1]
			fmt.Fprintf(&csv, "%s,%s,CN,%s,%s\n", ip, ip, a.province, a.city)
			if choice&1 != 0 || choice&(1<<(label-1)) != 0 {
				expected[ip] = true
			}
		}
		// Ensure the catalogue contains all three IDs for every generated case.
		write(netip.MustParseAddr("192.0.2.1"), 1)
		write(netip.MustParseAddr("192.0.2.2"), 2)
		write(netip.MustParseAddr("2001:db8::3"), 3)
		v4 := netip.MustParseAddr("255.255.255.240")
		v6 := netip.MustParseAddr("ffff:ffff:ffff:ffff:ffff:ffff:ffff:fff0")
		for range 16 {
			write(v6, labels&3)
			write(v4, (labels>>2)&3)
			labels >>= 4
			v4, v6 = v4.Next(), v6.Next()
		}

		db, err := readDatabase(strings.NewReader(csv.String()))
		if err != nil {
			t.Fatal(err)
		}
		var ids []string
		for _, region := range db.regions {
			for i, selected := range provinces {
				if region.City == selected.city && choice&(1<<i) != 0 {
					ids = append(ids, region.ID)
				}
			}
		}
		slices.Sort(ids)
		got, err := db.prefixes(ids, len(expected))
		if err != nil || got == nil {
			t.Fatalf("selection %v: %v", ids, err)
		}

		remaining := len(expected)
		var previous netip.Prefix
		for _, prefix := range got {
			if prefix != prefix.Masked() || previous.IsValid() &&
				(previous.Addr().Compare(prefix.Addr()) >= 0 || previous.Overlaps(prefix)) {
				t.Fatalf("unsorted, noncanonical or overlapping prefixes: %v", got)
			}
			hosts := prefix.Addr().BitLen() - prefix.Bits()
			if hosts > 5 {
				t.Fatalf("prefix is larger than any generated contiguous interval: %v", prefix)
			}
			matched := 0
			for ip := range expected {
				if prefix.Contains(ip) {
					matched++
				}
			}
			if matched != 1<<hosts {
				t.Fatalf("prefix %v widened coverage: covered %d expected addresses", prefix, matched)
			}
			if previous.IsValid() && prefix.Bits() > 0 && previous.Bits() == prefix.Bits() &&
				previous.Addr().BitLen() == prefix.Addr().BitLen() &&
				netip.PrefixFrom(previous.Addr(), prefix.Bits()-1).Masked() ==
					netip.PrefixFrom(prefix.Addr(), prefix.Bits()-1).Masked() {
				t.Fatalf("adjacent siblings were not combined: %v and %v", previous, prefix)
			}
			remaining -= matched
			previous = prefix
		}
		if remaining != 0 {
			t.Fatalf("selection lost %d addresses", remaining)
		}
		exact, err := db.prefixes(ids, len(got))
		if err != nil || !slices.Equal(exact, got) {
			t.Fatalf("exact budget changed output: %v, %v", exact, err)
		}
		if len(got) > 0 {
			partial, err := db.prefixes(ids, len(got)-1)
			if err == nil || partial != nil {
				t.Fatalf("short budget returned usable partial prefixes: %v, %v", partial, err)
			}
		}
	})
}

// Compare the production bit arithmetic with an independent per-address-width
// greedy search. The reference sets individual host bits and never subtracts
// either endpoint, so a word-boundary carry or alignment defect is observable.
func FuzzRegionalCIDRMatchesReference(f *testing.F) {
	for _, pair := range [][2]string{
		{"0.0.0.0", "255.255.255.255"},
		{"192.0.2.5", "192.0.2.14"},
		{"255.255.255.255", "255.255.255.255"},
		{"::", "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"},
		{"::", "::ffff:ffff:ffff:ffff"},
		{"::", "0:0:0:1::"},
		{"2001:db8::ffff:ffff:ffff:fffb", "2001:db8:0:1::5"},
		{"::ffff:0.0.0.0", "::ffff:255.255.255.255"},
	} {
		low, high := netip.MustParseAddr(pair[0]), netip.MustParseAddr(pair[1])
		f.Add(low.AsSlice(), high.AsSlice(), low.Is4())
	}
	f.Fuzz(func(t *testing.T, start, end []byte, v4 bool) {
		address := func(data []byte) netip.Addr {
			if v4 {
				var raw [4]byte
				copy(raw[:], data)
				return netip.AddrFrom4(raw)
			}
			var raw [16]byte
			copy(raw[:], data)
			return netip.AddrFrom16(raw)
		}
		low, high := address(start), address(end)
		if high.Less(low) {
			low, high = high, low
		}
		var want []netip.Prefix
		for cursor := low; cursor.IsValid() && !high.Less(cursor); {
			prefix := netip.PrefixFrom(cursor, cursor.BitLen())
			last := cursor
			for length := cursor.BitLen() - 1; length >= 0; length-- {
				candidate := netip.PrefixFrom(cursor, length).Masked()
				if candidate.Addr() != cursor {
					break
				}
				raw := cursor.AsSlice()
				for bit := length; bit < cursor.BitLen(); bit++ {
					raw[bit/8] |= 0x80 >> (bit % 8)
				}
				end, _ := netip.AddrFromSlice(raw)
				if high.Less(end) {
					break
				}
				prefix, last = candidate, end
			}
			want = append(want, prefix)
			cursor = last.Next()
		}
		got, err := appendPrefixes(nil, low, high, len(want))
		if err != nil || !slices.Equal(got, want) {
			t.Fatalf("%v through %v: got %v (%v), want %v", low, high, got, err, want)
		}
		partial, err := appendPrefixes(nil, low, high, len(want)-1)
		if err == nil || partial != nil {
			t.Fatalf("insufficient budget yielded %v, %v", partial, err)
		}
	})
}
