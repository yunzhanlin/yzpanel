package executor

import (
	"bufio"
	"encoding/binary"
	"encoding/hex"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"local/panel/internal/core"
	"local/panel/internal/loadbalancestream"
)

func streamMetricKey(proto, id, rev string) string {
	return "stream:" + proto + ":" + id + ":" + rev + ":"
}
func (c *balanceCollector) ingestStream(body string) {
	f := strings.Split(strings.TrimSpace(body), "|")
	if len(f) != 12 || len(f[1]) != 20 || (f[0] != "tcp" && f[0] != "udp") {
		return
	}
	code, e := strconv.Atoi(f[3])
	end, duration := balanceMS(f[4]), balanceMS(f[5])
	if e != nil || code < 100 || code > 599 || end <= 0 || duration < 0 {
		return
	}
	bytes := func(v string) int64 {
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil || n < 0 {
			return 0
		}
		return n
	}
	key := streamMetricKey(f[0], f[1], f[2])
	addrs, times := strings.Split(f[6], ", "), strings.Split(f[7], ", ")
	sent, received := strings.Split(f[10], ", "), strings.Split(f[11], ", ")
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.since == 0 {
		return
	}
	total := int64(-1)
	record := func(k string, status int, ms, in, out int64) {
		c.record(k, status, end, duration, ms)
		row := c.series[k]
		row.Received += in
		row.Sent += out
		if status >= 400 && status < 499 {
			row.Errors++
		}
	}
	if len(addrs) == len(times) && len(times) == len(sent) && len(sent) == len(received) {
		for i, a := range addrs {
			if _, err := netip.ParseAddrPort(a); err != nil {
				continue
			}
			ms := balanceMS(times[i])
			if ms >= 0 {
				if total < 0 {
					total = 0
				}
				total += ms
			}
			status := code
			if i < len(addrs)-1 {
				status = 502
			}
			record(key+a, status, ms, bytes(sent[i]), bytes(received[i]))
		}
	}
	record(key, code, total, bytes(f[8]), bytes(f[9]))
}
func (s *Service) readStreamMetrics(w http.ResponseWriter, r *http.Request) {
	state, e := observeLoadBalanceStreamWorkspace(r.Context())
	if e != nil || !state.Available || !state.ConfigurationVerified && state.State != "empty" {
		respond(w, 409, map[string]string{"error": "TCP/UDP 当前代次未核对"})
		return
	}
	result := core.BalanceMonitor{State: state.State, Since: s.balanceStats.started(), Rows: []core.BalanceMetric{}}
	for _, v := range state.Entries {
		if v.Removed {
			continue
		}
		key := streamMetricKey(v.Protocol, loadbalancestream.ID(v.Name), strconv.FormatInt(v.Revision, 10))
		row := core.BalanceMetric{Domain: v.Name, Protocol: v.Protocol, Port: v.Port, Revision: v.Revision, Enabled: v.Metrics && result.Since > 0, BalanceCounters: s.balanceStats.snapshot(key)}
		result.Rows = append(result.Rows, row)
		for _, node := range v.Nodes {
			row.Address = node.Address
			row.BalanceCounters = s.balanceStats.snapshot(key + node.Address)
			result.Rows = append(result.Rows, row)
		}
	}
	if state.State == "running" && state.RetiringWorkers == 0 {
		attachActive(result.Rows)
	}
	respond(w, 200, result)
}

// Match connected upstream sockets to workers holding the configured listener.
// Ambiguous endpoints shared by multiple entries are not counted twice.
func procEndpoint(raw string) string {
	host, p, ok := strings.Cut(raw, ":")
	if !ok {
		return ""
	}
	b, e := hex.DecodeString(host)
	if e != nil || len(b) != 4 && len(b) != 16 {
		return ""
	}
	for i := 0; i < len(b); i += 4 {
		binary.BigEndian.PutUint32(b[i:], binary.NativeEndian.Uint32(b[i:]))
	}
	ip, _ := netip.AddrFromSlice(b)
	port, e := strconv.ParseUint(p, 16, 16)
	if e != nil {
		return ""
	}
	return netip.AddrPortFrom(ip.Unmap(), uint16(port)).String()
}
func attachActive(rows []core.BalanceMetric) {
	if len(rows) == 0 {
		return
	}
	type key struct{ proto, addr string }
	listeners, targets := map[key]bool{}, map[key]int{}
	proto := func(r core.BalanceMetric) string {
		if r.Protocol == "udp" {
			return "udp"
		}
		return "tcp"
	}
	local := func(r core.BalanceMetric) key { return key{proto(r), "127.0.0.1:" + strconv.Itoa(r.Port)} }
	for _, r := range rows {
		listeners[local(r)] = true
		if r.Address != "" {
			targets[key{proto(r), r.Address}]++
		}
	}
	inbound, outbound := map[string]key{}, map[string]key{}
	for _, table := range []string{"tcp", "tcp6", "udp", "udp6"} {
		protocol := table[:3]
		file, err := os.Open("/proc/net/" + table)
		if os.IsNotExist(err) && len(table) == 4 {
			continue
		}
		if err != nil {
			return
		}
		defer file.Close()
		scanner := bufio.NewScanner(file)
		for i := 0; scanner.Scan(); i++ {
			if i >= 100000 {
				return
			}
			f := strings.Fields(scanner.Text())
			if len(f) < 10 || f[9] == "0" {
				continue
			}
			if protocol == "tcp" && f[3] == "0A" || protocol == "udp" && f[3] == "07" {
				k := key{protocol, procEndpoint(f[1])}
				if listeners[k] {
					inbound[f[9]] = k
				}
			} else if f[3] == "01" {
				k := key{protocol, procEndpoint(f[2])}
				if targets[k] > 0 {
					outbound[f[9]] = k
				}
			}
		}
		if scanner.Err() != nil {
			return
		}
	}
	dirs, err := os.ReadDir("/proc")
	if err != nil || len(dirs) > 32768 {
		return
	}
	counts := map[key]map[key]int{}
	for _, d := range dirs {
		if _, err := strconv.Atoi(d.Name()); err != nil {
			continue
		}
		base := "/proc/" + d.Name()
		exe, err := os.Readlink(base + "/exe")
		if err != nil || filepath.Base(exe) != "nginx" {
			continue
		}
		fds, err := os.ReadDir(base + "/fd")
		if err != nil || len(fds) > 65536 {
			return
		}
		held := map[key]bool{}
		connected := map[key]int{}
		for _, fd := range fds {
			link, err := os.Readlink(base + "/fd/" + fd.Name())
			if err != nil || !strings.HasPrefix(link, "socket:[") {
				continue
			}
			inode := strings.TrimSuffix(link[8:], "]")
			if k, ok := inbound[inode]; ok {
				held[k] = true
			}
			if k, ok := outbound[inode]; ok {
				connected[k]++
			}
		}
		for l := range held {
			if counts[l] == nil {
				counts[l] = map[key]int{}
			}
			for k, n := range connected {
				counts[l][k] += n
			}
		}
	}
	for i := range rows {
		row := &rows[i]
		connections := counts[local(*row)]
		if connections == nil {
			continue
		}
		if row.Address != "" {
			k := key{proto(*row), row.Address}
			if targets[k] == 1 {
				n := connections[k]
				row.Active = &n
			}
		}
	}
	for i := range rows {
		if rows[i].Address != "" {
			continue
		}
		n := 0
		valid := false
		for j := i + 1; j < len(rows) && rows[j].Address != ""; j++ {
			if rows[j].Active == nil {
				valid = false
				break
			}
			valid = true
			n += *rows[j].Active
		}
		if valid {
			rows[i].Active = &n
		}
	}
}
