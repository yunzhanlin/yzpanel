package executor

import (
	"os"
	"path/filepath"
	"testing"
)

func TestMonitorDiskBusyCountersReadKernelFieldTenAndRefusePartialInventory(t *testing.T) {
	root := t.TempDir()
	write := func(name, value string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Join(root, name), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(root, name, "stat"), []byte(value), 0600); err != nil {
			t.Fatal(err)
		}
	}
	write("vda", "1 0 4 200 2 0 8 300 0 400 500 0 0 0 0 0 0\n")
	write("rbd0", "0 0 0 0 0 0 0 0 0 0 0\n")
	write("loop0", "not a physical disk counter")
	values, err := monitorDiskBusyCounters(root)
	if err != nil || len(values) != 2 || values["vda"] != 400 || values["rbd0"] != 0 {
		t.Fatal("wrong device/counter/zero", values, err)
	}
	for _, bad := range []string{"", "1 2 3 4 5 6 7", "0 0 0 0 0 0 0 0 0 -1 0", "0 0 0 0 0 0 0 0 0 9223372036854775808 0"} {
		write("rbd0", bad)
		if partial, err := monitorDiskBusyCounters(root); err == nil || partial != nil {
			t.Fatal("broken member was silently ignored")
		}
	}
}

func TestMonitorNetworkKernelCountersAndUnknownSpeed(t *testing.T) {
	root := t.TempDir()
	sys := filepath.Join(root, "net")
	for _, name := range []string{"eth0", "docker0"} {
		p := filepath.Join(sys, name)
		if err := os.MkdirAll(p, 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(p, "flags"), []byte("0x1003\n"), 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(p, "speed"), []byte("-1\n"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Mkdir(filepath.Join(sys, "eth0", "device"), 0700); err != nil {
		t.Fatal(err)
	}
	header := "Inter-| Receive | Transmit\n face |bytes packets errs drop fifo frame compressed multicast|bytes packets errs drop fifo colls carrier compressed\n"
	row := "eth0: 100 1 0 0 0 0 0 0 200 2 0 0 0 0 0 0\ndocker0: 300 1 0 0 0 0 0 0 400 2 0 0 0 0 0 0\nlo: 999 0 0 0 0 0 0 0 999 0 0 0 0 0 0 0\n"
	dev, route := filepath.Join(root, "dev"), filepath.Join(root, "route")
	if err := os.WriteFile(dev, []byte(header+row), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(route, []byte("Iface Destination Gateway Flags RefCnt Use Metric Mask\neth0 00000000 0100000A 0003 0 0 100 00000000\ndocker0 00000000 0100000A 0003 0 0 200 00000000\n"), 0600); err != nil {
		t.Fatal(err)
	}
	values, err := monitorNetworkCounters(sys, dev, route)
	if err != nil || len(values) != 2 || values["eth0"].RX != 100 || values["eth0"].TX != 200 || !values["eth0"].Up || !values["eth0"].Physical || !values["eth0"].Default || values["eth0"].SpeedMbps != nil || values["docker0"].Physical || values["docker0"].Default {
		t.Fatal("wrong identity/default/speed", values, err)
	}
	if err := os.WriteFile(filepath.Join(sys, "eth0", "speed"), []byte("1000\n"), 0600); err != nil {
		t.Fatal(err)
	}
	values, err = monitorNetworkCounters(sys, dev, route)
	if err != nil || values["eth0"].SpeedMbps == nil || *values["eth0"].SpeedMbps != 1000 {
		t.Fatal("known link speed", err)
	}
	for _, data := range []string{"", header + "eth0: 1 2", header + row + row, header + "../../evil: 1 0 0 0 0 0 0 0 1 0 0 0 0 0 0 0", header + "eth0: 9223372036854775808 0 0 0 0 0 0 0 1 0 0 0 0 0 0 0"} {
		if _, err := monitorNetworkDeviceCounters(data); err == nil {
			t.Fatal("invalid kernel data accepted")
		}
	}
}
