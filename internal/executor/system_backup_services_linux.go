//go:build linux

package executor

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"local/panel/internal/core"
	"local/panel/internal/runtimecatalog"
	"reflect"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
)

const systemServiceScope = "managed-core-web-sql-php-and-recovery-services"

type systemServiceSpec struct {
	Unit       string `json:"unit"`
	Kind       string `json:"kind"`
	ResourceID string `json:"resource_id,omitempty"`
}
type systemServiceState struct {
	systemServiceSpec
	Present     bool   `json:"present"`
	ActiveState string `json:"active_state"`
	SubState    string `json:"sub_state"`
	Startup     string `json:"startup"`
}
type systemServiceCapture struct {
	Format   string               `json:"format"`
	Scope    string               `json:"scope"`
	Services []systemServiceState `json:"services"`
}
type systemServiceObservation struct {
	Capture    systemServiceCapture
	Identities map[string]string
}

func systemServiceSpecs(files map[string][]byte) ([]systemServiceSpec, error) {
	out := []systemServiceSpec{}
	for _, unit := range []string{"panel.service", "panel-executor.service", "panel-gateway.service", "panel-terminal.service", "panel-terminal-root.service", "nginx.service", "panel-apache.service", "panel-firewall.service", "panel-gateway-recovery.timer", "panel-mysql-overwrite-recovery.timer", "panel-security-recovery.timer"} {
		out = append(out, systemServiceSpec{Unit: unit, Kind: "foundation"})
	}
	for path, raw := range files {
		parts := strings.Split(path, "/")
		if len(parts) != 5 || parts[0] != "etc" || parts[1] != "panel" {
			continue
		}
		switch {
		case parts[2] == "mysql" && parts[4] == "instance.json":
			var m mysqlManifest
			if json.Unmarshal(raw, &m) != nil || !core.ValidDatabaseServer(m.Server) || m.Server.ID != parts[3] || !m.Ready {
				return nil, errors.New("invalid MySQL service snapshot identity")
			}
			out = append(out, systemServiceSpec{Unit: "panel-mysql@" + parts[3] + ".service", Kind: "mysql", ResourceID: parts[3]})
		case parts[2] == "mariadb" && parts[4] == "instance.json":
			var i core.MariaDBInstance
			if json.Unmarshal(raw, &i) != nil || core.ValidateMariaDBInstance(i) != nil || i.ID != parts[3] {
				return nil, errors.New("invalid MariaDB service snapshot identity")
			}
			out = append(out, systemServiceSpec{Unit: "panel-mariadb@" + parts[3] + ".service", Kind: "mariadb", ResourceID: parts[3]})
		case parts[2] == "php-sites" && parts[4] == "fpm.conf":
			name := parts[3]
			if len(name) < 34 || !core.ValidID(name[:32]) || name[32] != '-' {
				return nil, errors.New("invalid PHP service snapshot identity")
			}
			release, suffix, configured := strings.Cut(name[33:], "-cfg-")
			r, ok := runtimecatalog.Find(release)
			if !ok || r.Family != "php" || configured && !regexp.MustCompile(`^[a-f0-9]{24}$`).MatchString(suffix) {
				return nil, errors.New("invalid PHP snapshot release or configuration")
			}
			out = append(out, systemServiceSpec{Unit: "panel-php@" + name + ".service", Kind: "php", ResourceID: name})
		}
	}
	if len(out) > 4096 {
		return nil, errors.New("service snapshot exceeds managed unit limit")
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Unit < out[j].Unit })
	for i := 1; i < len(out); i++ {
		if out[i].Unit == out[i-1].Unit {
			return nil, errors.New("duplicate snapshot service identity")
		}
	}
	return out, nil
}

func validateSystemServiceCapture(c *systemServiceCapture, files map[string][]byte) error {
	if c == nil {
		return nil
	} // Earlier authenticated snapshots have unknown intent.
	if c.Format != "panel-service-state-v1" || c.Scope != systemServiceScope {
		return errors.New("unsupported service snapshot scope")
	}
	specs, err := systemServiceSpecs(files)
	if err != nil {
		return err
	}
	if len(c.Services) != len(specs) {
		return errors.New("service snapshot coverage differs from control metadata")
	}
	for n, state := range c.Services {
		if state.systemServiceSpec != specs[n] {
			return errors.New("service snapshot identity differs from managed metadata")
		}
		if !state.Present {
			if state.ActiveState != "inactive" || state.SubState != "dead" || state.Startup != "" {
				return errors.New("absent service snapshot has invented intent")
			}
			continue
		}
		if state.ActiveState == "active" {
			if state.SubState != "running" && state.SubState != "exited" && state.SubState != "waiting" {
				return errors.New("service snapshot active substate is invalid")
			}
		} else if state.ActiveState == "failed" && state.SubState == "failed" {
			// Retain a stable failed source observation; restoration must not
			// silently convert it into a claim that the service was running.
		} else if state.ActiveState != "inactive" || state.SubState != "dead" {
			return errors.New("service is not stable while taking control snapshot")
		}
		switch state.Startup {
		case "enabled", "enabled-runtime", "disabled", "static", "indirect", "generated", "alias", "masked", "masked-runtime":
		default:
			return errors.New("service snapshot startup state is unknown")
		}
	}
	return nil
}

func captureSystemServices(ctx context.Context, run func(context.Context, string, ...string) (string, error), specs []systemServiceSpec) (systemServiceObservation, error) {
	o := systemServiceObservation{Capture: systemServiceCapture{Format: "panel-service-state-v1", Scope: systemServiceScope, Services: []systemServiceState{}}, Identities: map[string]string{}}
	for start := 0; start < len(specs); start += 24 {
		end := start + 24
		if end > len(specs) {
			end = len(specs)
		}
		args := []string{"show", "--all", "--no-pager", "--property=Id", "--property=LoadState", "--property=ActiveState", "--property=SubState", "--property=UnitFileState", "--property=MainPID", "--property=ActiveEnterTimestampMonotonic", "--property=InactiveEnterTimestampMonotonic", "--"}
		for _, s := range specs[start:end] {
			args = append(args, s.Unit)
		}
		raw, err := run(ctx, "/usr/bin/systemctl", args...)
		if err != nil {
			return o, err
		}
		if len(raw) > 24*1024 {
			return o, errors.New("service observation exceeds bounded batch output")
		}
		blocks := strings.Split(strings.TrimSpace(raw), "\n\n")
		if len(blocks) != end-start {
			return o, errors.New("incomplete systemd service observation")
		}
		for n, block := range blocks {
			values := map[string]string{}
			for _, line := range strings.Split(block, "\n") {
				key, value, ok := strings.Cut(line, "=")
				if !ok || key == "" {
					return o, errors.New("malformed systemd observation")
				}
				if _, ok := values[key]; ok {
					return o, errors.New("duplicate systemd observation property")
				}
				values[key] = value
			}
			spec := specs[start+n]
			properties := []string{"Id", "LoadState", "ActiveState", "SubState", "UnitFileState", "ActiveEnterTimestampMonotonic", "InactiveEnterTimestampMonotonic"}
			timer := strings.HasSuffix(spec.Unit, ".timer")
			if !timer {
				properties = append(properties, "MainPID")
			}
			for _, key := range properties {
				if _, ok := values[key]; !ok {
					return o, fmt.Errorf("missing systemd observation property %s for %s", key, spec.Unit)
				}
			}
			allowedCount := len(properties)
			if timer {
				if pid, present := values["MainPID"]; present {
					if pid != "0" {
						return o, errors.New("timer unexpectedly has a process identity")
					}
					allowedCount++
				}
			}
			if len(values) != allowedCount || values["Id"] != spec.Unit {
				return o, errors.New("systemd observation unit identity changed")
			}
			if values["LoadState"] != "loaded" && values["LoadState"] != "not-found" && values["LoadState"] != "masked" {
				return o, errors.New("systemd unit cannot be observed safely")
			}
			numeric := []string{"ActiveEnterTimestampMonotonic", "InactiveEnterTimestampMonotonic"}
			if !timer {
				numeric = append(numeric, "MainPID")
			}
			for _, key := range numeric {
				if _, e := strconv.ParseUint(values[key], 10, 64); e != nil {
					return o, errors.New("invalid systemd process observation")
				}
			}
			o.Capture.Services = append(o.Capture.Services, systemServiceState{systemServiceSpec: spec, Present: values["LoadState"] != "not-found", ActiveState: values["ActiveState"], SubState: values["SubState"], Startup: values["UnitFileState"]})
			pid := values["MainPID"]
			if timer {
				pid = "timer"
			} // Timers do not expose MainPID; service PIDs remain mandatory.
			o.Identities[spec.Unit] = pid + "/" + values["ActiveEnterTimestampMonotonic"] + "/" + values["InactiveEnterTimestampMonotonic"]
		}
	}
	return o, nil
}

func comparableSystemServiceState(state systemServiceState) systemServiceState {
	if strings.HasSuffix(state.Unit, ".timer") && state.ActiveState == "active" && (state.SubState == "waiting" || state.SubState == "running") {
		state.SubState = "waiting"
	}
	return state
}

func sameSystemServiceIntent(first, second systemServiceState) bool {
	return comparableSystemServiceState(first) == comparableSystemServiceState(second)
}

func sameSystemServiceActiveIntent(first, second systemServiceState) bool {
	first, second = comparableSystemServiceState(first), comparableSystemServiceState(second)
	return first.Unit == second.Unit && first.Present == second.Present && first.ActiveState == second.ActiveState && first.SubState == second.SubState
}

func stableSystemServiceCapture(first, second systemServiceObservation) error {
	// An active timer normally alternates between waiting and running when it
	// triggers its service. That is still the same enabled timer generation.
	// Compare only those two substates as equivalent; process identities,
	// activation timestamps, startup policy and every service state stay exact.
	// Keep the actual observation in the archive, rather than rewriting it.
	comparison := func(o systemServiceObservation) systemServiceObservation {
		o.Capture.Services = slices.Clone(o.Capture.Services)
		for i := range o.Capture.Services {
			o.Capture.Services[i] = comparableSystemServiceState(o.Capture.Services[i])
		}
		return o
	}
	if !reflect.DeepEqual(comparison(first), comparison(second)) {
		return errors.New("service identity or intent changed during control snapshot; no backup published")
	}
	return nil
}
