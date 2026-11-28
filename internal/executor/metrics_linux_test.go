//go:build linux

package executor

import (
	"net"
	"os"
	"path/filepath"
	"reflect"
	"syscall"
	"testing"
)

func TestNetworkAddressesNormalizeAndExcludeLocalOnlyAddresses(t *testing.T) {
	var addresses []net.Addr
	for _, value := range []string{"127.0.0.1/8", "169.254.1.2/16", "10.0.0.2/24", "192.0.2.8/24", "::1/128", "fe80::1/64", "2001:db8::1/64", "::ffff:192.0.2.8/128", "224.0.0.1/4", "0.0.0.0/0"} {
		ip, network, err := net.ParseCIDR(value)
		if err != nil {
			t.Fatal(err)
		}
		network.IP = ip
		addresses = append(addresses, network)
	}
	addresses = append(addresses, nil, &net.UnixAddr{Name: "/invalid", Net: "unix"})
	if got := normalizedNetworkAddresses(addresses); !reflect.DeepEqual(got, []string{"10.0.0.2", "192.0.2.8", "2001:db8::1"}) {
		t.Fatalf("network display included local-only, duplicate or invalid IP: %v", got)
	}
	if got := normalizedNetworkAddresses(nil); len(got) != 0 || got == nil {
		t.Fatalf("unknown network should be an empty list: %v", got)
	}
}

func TestDiskUsageKeepsReservedBlocksOutOfAvailable(t *testing.T) {
	total, used, available := diskUsage(syscall.Statfs_t{Blocks: 100, Bfree: 30, Bavail: 20, Bsize: 4096})
	if total != 100*4096 || used != 70*4096 || available != 20*4096 {
		t.Fatalf("unexpected disk usage total=%d used=%d available=%d", total, used, available)
	}
}

func TestBlockIOCountersAvoidVirtualDevices(t *testing.T) {
	root := t.TempDir()
	for name, value := range map[string]string{"vda": "1 0 2 0 3 0 4 0", "sdb": "1 0 6 0 3 0 8 0", "loop0": "1 0 100 0 3 0 100 0"} {
		dir := filepath.Join(root, name)
		if err := os.Mkdir(dir, 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "stat"), []byte(value), 0600); err != nil {
			t.Fatal(err)
		}
	}
	read, write, ok := blockIOCounters(root)
	if !ok || read != 8*512 || write != 12*512 {
		t.Fatalf("unexpected counters %d %d %t", read, write, ok)
	}
}
