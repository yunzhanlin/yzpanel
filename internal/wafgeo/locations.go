// Package wafgeo supplies the immutable, attributed network location data
// embedded in the signed panel build. It performs no network calls at runtime.
package wafgeo

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	_ "embed"
	"encoding/binary"
	"encoding/csv"
	"encoding/hex"
	"errors"
	"io"
	"math/bits"
	"net/netip"
	"slices"
	"sort"
	"strings"
	"sync"
)

const Release = "2026-12"
const SourceSHA256 = "2abbd3e236894e0ac2e4c618da9a9eb107409a9a672dc6cdb23537bb08882584"

// IP Geolocation by DB-IP Lite, CC BY 4.0. From the 2026-12 City Lite CSV,
// retain only IP ranges, countries and mainland Chinese regional names. The
// input SHA-256 and reproducible transformation are documented by the preparer.
//
//go:embed dbip-city-lite-2026-12.networks.csv.gz
var compressed []byte

type Region struct {
	ID       string `json:"id"`
	Province string `json:"province"`
	City     string `json:"city,omitempty"`
	Parent   string `json:"parent,omitempty"`
}

type addressRange struct {
	first, last netip.Addr
	country     [2]byte
}

type database struct {
	v4, v6       []addressRange
	regions      []Region
	index        map[string]Region
	regionRanges map[string][]uint32
}

// Range references sort in the same order as the IPv4 and IPv6 tables. The
// loader accepts at most two million rows, so their indices fit below this bit.
const ipv6RangeBit uint32 = 1 << 31

var open = sync.OnceValues(func() (*database, error) {
	reader, err := gzip.NewReader(bytes.NewReader(compressed))
	if err != nil {
		return nil, err
	}
	defer reader.Close()
	return readDatabase(reader)
})

var provinceNames = map[string]string{
	"Anhui": "安徽", "Beijing": "北京", "Chongqing": "重庆", "Fujian": "福建",
	"Gansu": "甘肃", "Guangdong": "广东", "Guangxi": "广西", "Guizhou": "贵州",
	"Hainan": "海南", "Hebei": "河北", "Heilongjiang": "黑龙江", "Henan": "河南",
	"Hubei": "湖北", "Hunan": "湖南", "Inner Mongolia": "内蒙古", "Jiangsu": "江苏",
	"Jiangxi": "江西", "Jilin": "吉林", "Liaoning": "辽宁", "Ningxia": "宁夏",
	"Qinghai": "青海", "Shaanxi": "陕西", "Shandong": "山东", "Shanghai": "上海",
	"Shanxi": "山西", "Sichuan": "四川", "Tianjin": "天津", "Tibet": "西藏",
	"Xinjiang": "新疆", "Yunnan": "云南", "Zhejiang": "浙江",
}

func readDatabase(reader io.Reader) (*database, error) {
	db := &database{
		index:        make(map[string]Region),
		regionRanges: make(map[string][]uint32),
	}
	input := csv.NewReader(reader)
	input.FieldsPerRecord = 5
	input.ReuseRecord = true
	for rowCount := 0; ; rowCount++ {
		row, err := input.Read()
		if err == io.EOF {
			break
		}
		if err != nil || rowCount >= 2_000_000 {
			return nil, errors.New("签名程序内的地区数据不完整")
		}
		first, firstErr := netip.ParseAddr(row[0])
		last, lastErr := netip.ParseAddr(row[1])
		if firstErr != nil || lastErr != nil || first.Zone() != "" || last.Zone() != "" ||
			first.BitLen() != last.BitLen() || first.Compare(last) > 0 ||
			len(row[2]) != 2 || row[2][0] < 'A' || row[2][0] > 'Z' || row[2][1] < 'A' || row[2][1] > 'Z' {
			return nil, errors.New("地区数据网段或国家代码无效")
		}
		target := &db.v6
		if first.Is4() {
			target = &db.v4
		}
		if n := len(*target); n > 0 && (*target)[n-1].last.Compare(first) >= 0 {
			return nil, errors.New("地区数据的网段顺序或边界冲突")
		}
		record := addressRange{first: first, last: last, country: [2]byte{row[2][0], row[2][1]}}
		if row[2] == "CN" && row[3] != "" {
			province := provinceNames[row[3]]
			if province == "" {
				province = row[3]
			}
			ref := uint32(len(*target))
			if !first.Is4() {
				ref |= ipv6RangeBit
			}
			provinceID := addRegion(db, row[3], "", province, "")
			db.regionRanges[provinceID] = append(db.regionRanges[provinceID], ref)
			if row[4] != "" {
				cityID := addRegion(db, row[3], row[4], province, provinceID)
				if cityID != provinceID {
					db.regionRanges[cityID] = append(db.regionRanges[cityID], ref)
				}
			}
		}
		*target = append(*target, record)
	}
	if len(db.v4) == 0 || len(db.v6) == 0 || len(db.index) == 0 {
		return nil, errors.New("地区数据缺少地址或省市覆盖")
	}
	for _, refs := range db.regionRanges {
		slices.Sort(refs)
	}
	for _, region := range db.index {
		db.regions = append(db.regions, region)
	}
	sort.Slice(db.regions, func(i, j int) bool {
		a, b := db.regions[i], db.regions[j]
		return a.Province+"\x00"+a.City+"\x00"+a.ID < b.Province+"\x00"+b.City+"\x00"+b.ID
	})
	return db, nil
}

func addRegion(db *database, sourceProvince, city, displayProvince, parent string) string {
	hash := sha256.Sum256([]byte(sourceProvince + "\x00" + city))
	id := hex.EncodeToString(hash[:8])
	if _, exists := db.index[id]; !exists {
		db.index[id] = Region{ID: id, Province: displayProvince, City: city, Parent: parent}
	}
	return id
}

func Catalogue() ([]Region, error) {
	db, err := open()
	if err != nil {
		return nil, err
	}
	return append([]Region(nil), db.regions...), nil
}

func Country(raw string) (string, error) {
	ip, err := netip.ParseAddr(raw)
	if err != nil || ip.Zone() != "" {
		return "", nil
	}
	ip = ip.Unmap()
	db, err := open()
	if err != nil {
		return "", err
	}
	rows := db.v6
	if ip.Is4() {
		rows = db.v4
	}
	i := sort.Search(len(rows), func(i int) bool { return rows[i].last.Compare(ip) >= 0 })
	if i == len(rows) || rows[i].first.Compare(ip) > 0 || rows[i].country == [2]byte{'Z', 'Z'} {
		return "", nil
	}
	return string(rows[i].country[:]), nil
}

func ValidateSelection(ids []string) error {
	db, err := open()
	if err != nil {
		return err
	}
	return db.validateSelection(ids)
}

func (db *database) validateSelection(ids []string) error {
	for index, id := range ids {
		if _, ok := db.index[id]; !ok || (index != 0 && id <= ids[index-1]) {
			return errors.New("所选省市须来自当前签名数据且不得重复")
		}
	}
	return nil
}

// Prefixes returns the exact union of selected regional ranges, including
// both address families. A selected province subsumes its available cities.
func Prefixes(ids []string, limit int) ([]netip.Prefix, error) {
	db, err := open()
	if err != nil {
		return nil, err
	}
	return db.prefixes(ids, limit)
}

func (db *database) prefixes(ids []string, limit int) ([]netip.Prefix, error) {
	if err := db.validateSelection(ids); err != nil {
		return nil, err
	}
	out := []netip.Prefix{}
	if len(ids) == 0 {
		return out, nil
	}
	refs := db.regionRanges[ids[0]]
	if len(ids) > 1 {
		// A range can belong to both its province and its city. Work on a
		// private slice so concurrent requests never reorder the catalogue.
		refs = nil
		for _, id := range ids {
			refs = append(refs, db.regionRanges[id]...)
		}
		slices.Sort(refs)
		refs = slices.Compact(refs)
	}
	var low, high netip.Addr
	for _, ref := range refs {
		var record addressRange
		if ref&ipv6RangeBit == 0 {
			record = db.v4[ref]
		} else {
			record = db.v6[ref&^ipv6RangeBit]
		}
		if high.IsValid() && high.Next() == record.first {
			high = record.last
			continue
		}
		var err error
		out, err = appendPrefixes(out, low, high, limit)
		if err != nil {
			return nil, err
		}
		low, high = record.first, record.last
	}
	return appendPrefixes(out, low, high, limit)
}

func appendPrefixes(out []netip.Prefix, low, high netip.Addr, limit int) ([]netip.Prefix, error) {
	for low.IsValid() && low.Compare(high) <= 0 {
		if len(out) >= limit {
			return nil, errors.New("所选地区超过本次可渲染的网段容量")
		}
		prefix := netip.PrefixFrom(low, low.BitLen()-rangeHostBits(low, high))
		out = append(out, prefix)
		low = endOfPrefix(prefix).Next()
	}
	return out, nil
}

// An aligned block of size 2^n fits exactly when n is no greater than
// both the trailing zero count of the start and floor(log2(high-low+1)).
func rangeHostBits(low, high netip.Addr) int {
	if low.Is4() {
		lowBytes, highBytes := low.As4(), high.As4()
		start := binary.BigEndian.Uint32(lowBytes[:])
		length := uint64(binary.BigEndian.Uint32(highBytes[:])) - uint64(start) + 1
		return min(bits.TrailingZeros32(start), bits.Len64(length)-1)
	}

	lowBytes, highBytes := low.As16(), high.As16()
	startHigh := binary.BigEndian.Uint64(lowBytes[:8])
	startLow := binary.BigEndian.Uint64(lowBytes[8:])
	deltaLow, borrow := bits.Sub64(binary.BigEndian.Uint64(highBytes[8:]), startLow, 0)
	deltaHigh, _ := bits.Sub64(binary.BigEndian.Uint64(highBytes[:8]), startHigh, borrow)
	lengthLow, carry := bits.Add64(deltaLow, 1, 0)
	lengthHigh, carry := bits.Add64(deltaHigh, 0, carry)
	if carry != 0 {
		return 128 // The complete IPv6 family has size 2^128.
	}
	alignment := bits.TrailingZeros64(startLow)
	if startLow == 0 {
		alignment += bits.TrailingZeros64(startHigh)
	}
	lengthBits := bits.Len64(lengthLow) - 1
	if lengthHigh != 0 {
		lengthBits = 64 + bits.Len64(lengthHigh) - 1
	}
	return min(alignment, lengthBits)
}

func endOfPrefix(prefix netip.Prefix) netip.Addr {
	raw := prefix.Addr().AsSlice()
	bits := prefix.Bits()
	if remainder := bits % 8; remainder != 0 {
		raw[bits/8] |= 0xff >> remainder
	}
	for index := (bits + 7) / 8; index < len(raw); index++ {
		raw[index] = 0xff
	}
	end, _ := netip.AddrFromSlice(raw)
	return end
}

func CountryCode(name string) bool {
	return len(name) == 2 && strings.IndexFunc(name, func(r rune) bool { return r < 'A' || r > 'Z' }) < 0
}
