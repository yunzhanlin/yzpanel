package core

import "strings"

func analyticsOperatingSystem(agent string) string {
	agent = strings.ToLower(agent)
	switch {
	case strings.Contains(agent, "windows"):
		return "Windows"
	case strings.Contains(agent, "android"):
		return "Android"
	case strings.Contains(agent, "iphone"), strings.Contains(agent, "ipad"), strings.Contains(agent, "ipod"):
		return "iOS"
	case strings.Contains(agent, "cros "):
		return "ChromeOS"
	case strings.Contains(agent, "macintosh"), strings.Contains(agent, "mac os x"):
		return "macOS"
	case strings.Contains(agent, "linux"):
		return "Linux"
	default:
		return ""
	}
}

var analyticsScreenAxisRanges = [...]string{"1–479", "480–767", "768–1023", "1024–1439", "1440–1919", "1920+"}

// A pair describes long and short sides in the same six CSS-pixel bands.
// Rotation does not change the pair, and no exact resolution is accepted.
func analyticsScreenLabel(value string) string {
	if len(value) != 2 || value[0] < '0' || value[0] > '5' || value[1] < '0' || value[1] > value[0] {
		return ""
	}
	return analyticsScreenAxisRanges[value[0]-'0'] + " × " + analyticsScreenAxisRanges[value[1]-'0']
}
