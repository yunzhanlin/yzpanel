package executor

import (
	"strings"
	"testing"
)

func TestNFSMountIO(t *testing.T) {
	const header = "device 127.0.0.1:/data mounted on /srv/panel/nfs/demo with fstype nfs4 statvers=1.1\n"
	const body = " per-op statistics\n READ: 7 9 1 830 2400 12 33 54 0\n WRITE: 0 0 0 0 0 0 0 0\n"
	parse := func(s string) (nfsIO, bool) { return nfsMountIO([]byte(s), "/srv/panel/nfs/demo", "127.0.0.1:/data") }
	v, ok := parse(header + body)
	if !ok || v.Read != 7 || v.ReadRetries != 2 || v.ReadQueue != 12 || v.ReadDuration != 54 || v.Write != 0 {
		t.Fatal(v, ok)
	}
	for _, s := range []string{header, header + body + header, header + body + body, strings.Replace(header, "data", "other", 1) + body, header + strings.Replace(body, "7 9", "8 6", 1), header + strings.Replace(body, "54", "-9", 1)} {
		if _, ok := parse(s); ok {
			t.Fatal("unverified sample")
		}
	}
}
