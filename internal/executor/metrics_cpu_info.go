package executor

import (
	"errors"
	"math"
	"strconv"
	"strings"
)

const cpuInfoReadLimit = 4 << 20

// Frequency is the mean across the logical CPUs reported by the kernel, not
// an advertised maximum clock. Partial or malformed reports stay unknown.
func parseCPUFrequencyMHz(input string) (float64, error) {
	if len(input) > cpuInfoReadLimit {
		return 0, errors.New("CPU information exceeds read limit")
	}
	seen := map[int]bool{}
	sum, count := 0.0, 0
	for _, block := range strings.Split(strings.ReplaceAll(input, "\r\n", "\n"), "\n\n") {
		processor, frequency := "", ""
		processorSeen, frequencySeen := false, false
		for _, line := range strings.Split(block, "\n") {
			key, value, ok := strings.Cut(line, ":")
			if !ok {
				continue
			}
			switch strings.TrimSpace(key) {
			case "processor":
				if processorSeen {
					return 0, errors.New("duplicate logical CPU")
				}
				processorSeen = true
				processor = strings.TrimSpace(value)
			case "cpu MHz":
				if frequencySeen {
					return 0, errors.New("duplicate CPU frequency")
				}
				frequencySeen = true
				frequency = strings.TrimSpace(value)
			}
		}
		if !processorSeen && !frequencySeen {
			continue
		}
		id, err := strconv.Atoi(processor)
		mhz, freqErr := strconv.ParseFloat(frequency, 64)
		if err != nil || id < 0 || seen[id] || freqErr != nil || math.IsNaN(mhz) || math.IsInf(mhz, 0) || mhz <= 0 || mhz > 100000 {
			return 0, errors.New("CPU frequency not fully reported")
		}
		seen[id] = true
		sum += mhz
		count++
	}
	if count == 0 {
		return 0, errors.New("kernel does not report CPU frequency")
	}
	return sum / float64(count), nil
}
