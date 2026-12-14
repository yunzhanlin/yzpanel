package executor

import "testing"

func TestStreamCountersPortable(t *testing.T) {
	var c balanceCollector
	c.start(1)
	c.ingest("yzl4|tcp|123456789abcdef01234|7|502|1789000000.123|0.050|127.0.0.1:4444|-|12|0|12|0")
	c.ingest("yzl4|udp|123456789abcdef01234|7|200|1789000000.124|0.050|127.0.0.1:4444|0.001|5|6|5|6")
	a := c.snapshot("stream:tcp:123456789abcdef01234:7:")
	b := c.snapshot("stream:udp:123456789abcdef01234:7:127.0.0.1:4444")
	if a.Requests != 1 || a.Errors != 1 || a.Received != 12 || a.Samples != 0 || b.Requests != 1 || b.Errors != 0 || b.Sent != 6 || b.TotalMS != 1 {
		t.Fatal(a, b)
	}
}
