// Package wafgeo supplies the immutable, attributed network location data
// embedded in the signed panel build. It performs no network calls at runtime.
package wafgeo

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	_ "embed"
	"encoding/csv"
	"encoding/hex"
	"errors"
	"io"
	"net/netip"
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
	province    string
	city        string
}

type database struct {
	v4, v6  []addressRange
	regions []Region
	index   map[string]Region
}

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
	db := &database{index: make(map[string]Region)}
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
			record.province = addRegion(db, row[3], "", province, "")
			if row[4] != "" {
				record.city = addRegion(db, row[3], row[4], province, record.province)
			}
		}
		*target = append(*target, record)
	}
	if len(db.v4) == 0 || len(db.v6) == 0 || len(db.index) == 0 {
		return nil, errors.New("地区数据缺少地址或省市覆盖")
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
	if err := ValidateSelection(ids); err != nil {
		return nil, err
	}
	db, _ := open()
	chosen := make(map[string]bool, len(ids))
	for _, id := range ids {
		chosen[id] = true
	}
	out := []netip.Prefix{}
	for _, family := range [][]addressRange{db.v4, db.v6} {
		var low, high netip.Addr
		for _, record := range family {
			if !chosen[record.province] && !chosen[record.city] {
				continue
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
		var err error
		out, err = appendPrefixes(out, low, high, limit)
		if err != nil {
			return nil, err
		}
	}
	return out, nil
}

func appendPrefixes(out []netip.Prefix, low, high netip.Addr, limit int) ([]netip.Prefix, error) {
	for low.IsValid() && low.Compare(high) <= 0 {
		bits := low.BitLen()
		prefix := netip.PrefixFrom(low, bits)
		last := low
		for bits > 0 {
			next := netip.PrefixFrom(low, bits-1).Masked()
			if next.Addr() != low {
				break
			}
			end := endOfPrefix(next)
			if end.Compare(high) > 0 {
				break
			}
			prefix, last, bits = next, end, bits-1
		}
		if len(out) >= limit {
			return nil, errors.New("所选地区超过本次可渲染的网段容量")
		}
		out = append(out, prefix)
		low = last.Next()
	}
	return out, nil
}

func endOfPrefix(prefix netip.Prefix) netip.Addr {
	address := prefix.Addr()
	raw := address.AsSlice()
	for bit := prefix.Bits(); bit < address.BitLen(); bit++ {
		raw[bit/8] |= 0x80 >> (bit % 8)
	}
	end, _ := netip.AddrFromSlice(raw)
	return end
}

func CountryCode(name string) bool {
	return len(name) == 2 && strings.IndexFunc(name, func(r rune) bool { return r < 'A' || r > 'Z' }) < 0
}
