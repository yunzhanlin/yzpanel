package executor

import (
	"strings"
	"testing"
)

func TestCPUFrequencyUsesCompleteKernelRecordsNotAdvertisedModel(t *testing.T) {
	for _, tc := range []struct {
		name, input string
		want        float64
	}{
		{"average-not-model", "processor : 0\nmodel name : CPU @ 9.00GHz\ncpu MHz : 1000.25\n\nprocessor : 1\ncpu MHz : 2000.75\n", 1500.5},
		{"single", "processor\t: 4\ncpu MHz\t: 333.5\n", 333.5},
		{"CRLF", "processor: 0\r\ncpu MHz: 1100\r\n\r\nprocessor: 1\r\ncpu MHz: 1300\r\n", 1200},
	} {
		t.Run(tc.name, func(t *testing.T) {
			v, err := parseCPUFrequencyMHz(tc.input)
			if err != nil || v != tc.want {
				t.Fatal(v, err)
			}
		})
	}
	for name, input := range map[string]string{
		"missing": "", "model-only": "processor: 0\nmodel name: CPU @ 4.00GHz\n",
		"ARM-without-frequency": "processor: 0\nCPU architecture: 8\n\nprocessor: 1\nCPU architecture: 8\n",
		"partial":               "processor: 0\ncpu MHz: 1000\n\nprocessor: 1\n",
		"zero":                  "processor: 0\ncpu MHz: 0\n", "negative": "processor: 0\ncpu MHz: -1\n",
		"nan": "processor: 0\ncpu MHz: NaN\n", "infinite": "processor: 0\ncpu MHz: +Inf\n",
		"bad-unit": "processor: 0\ncpu MHz: 1 GHz\n", "impossible": "processor: 0\ncpu MHz: 100001\n",
		"duplicate-cpu":         "processor: 0\ncpu MHz: 1000\n\nprocessor: 0\ncpu MHz: 2000\n",
		"duplicate-field":       "processor: 0\ncpu MHz: 1000\ncpu MHz: 1000\n",
		"duplicate-empty-field": "processor: \nprocessor: 0\ncpu MHz: 1000\n",
		"orphan-frequency":      "cpu MHz: 1000\n", "oversized": strings.Repeat(" ", cpuInfoReadLimit+1),
	} {
		t.Run(name, func(t *testing.T) {
			if v, err := parseCPUFrequencyMHz(input); err == nil {
				t.Fatal("unknown frequency accepted", v)
			}
		})
	}
}
