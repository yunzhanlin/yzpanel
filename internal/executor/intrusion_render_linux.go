//go:build linux

package executor

import "fmt"

func renderIntrusionV2(settings map[string]any) string {
	return fmt.Sprintf("# managed by panel intrusion-prevention 1.0\n[sshd]\nenabled = true\nbackend = systemd\nmaxretry = %d\nfindtime = %dm\nbantime = %dm\n", softwareInt(settings, "max_retry"), softwareInt(settings, "find_time_minutes"), softwareInt(settings, "ban_time_minutes"))
}
