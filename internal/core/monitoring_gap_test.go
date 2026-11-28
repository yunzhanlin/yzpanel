package core

import (
	"testing"
	"time"
)

func monitorGapStore(t *testing.T) *Store {
	t.Helper()
	s := testStore(t)
	v, err := s.MonitoringSettings()
	if err != nil {
		t.Fatal(err)
	}
	v.CPUThreshold, v.MemoryThreshold, v.DiskThreshold = 80, 80, 95
	v.TriggerSeconds, v.RecoverySeconds = 30, 30
	if _, err = s.UpdateMonitoringSettings(v, "admin"); err != nil {
		t.Fatal(err)
	}
	return s
}

func requireMonitorMetricState(t *testing.T, s *Store, metric, state string) MonitorAlert {
	t.Helper()
	alerts, _, err := s.MonitorAlerts()
	if err != nil {
		t.Fatal(err)
	}
	for _, alert := range alerts {
		if alert.Metric == metric {
			if alert.State != state {
				t.Fatalf("%s state=%s, want %s", metric, alert.State, state)
			}
			return alert
		}
	}
	if state != "absent" {
		t.Fatalf("missing %s alert, want %s", metric, state)
	}
	return MonitorAlert{}
}

func TestMonitoringResourceRecoveryRestartsAfterMissingObservation(t *testing.T) {
	for _, kind := range []string{"explicit-failure", "silent-gap", "boot-change"} {
		t.Run(kind, func(t *testing.T) {
			s := monitorGapStore(t)
			base := time.Unix(1700500000, 0)
			sample := func(seconds int, memory float64, boot string) {
				t.Helper()
				if _, err := s.RecordMonitorSnapshot(base.Add(time.Duration(seconds)*time.Second), monitorFixture(uint64(1000+seconds*20), uint64(500+seconds*10), 100, 100, memory, 20, boot)); err != nil {
					t.Fatal(err)
				}
			}
			for _, at := range []int{0, 15, 30} {
				sample(at, 90, "boot-a")
			}
			original := requireMonitorMetricState(t, s, "memory", "active")
			sample(45, 20, "boot-a")
			firstFresh := 75
			switch kind {
			case "explicit-failure":
				if err := s.RecordMonitorFailure(base.Add(60*time.Second), "owned missing observation"); err != nil {
					t.Fatal(err)
				}
				sample(firstFresh, 20, "boot-a")
			case "silent-gap":
				firstFresh = 120
				sample(firstFresh, 20, "boot-a")
			case "boot-change":
				firstFresh = 60
				sample(firstFresh, 20, "boot-b")
			}
			current := requireMonitorMetricState(t, s, "memory", "active")
			if current.ID != original.ID || current.StartedAt != original.StartedAt || current.Peak != original.Peak {
				t.Fatal("gap replaced original alert")
			}
			boot := "boot-a"
			if kind == "boot-change" {
				boot = "boot-b"
			}
			sample(firstFresh+15, 20, boot)
			requireMonitorMetricState(t, s, "memory", "active")
			sample(firstFresh+30, 20, boot)
			if got := requireMonitorMetricState(t, s, "memory", "resolved"); got.ID != original.ID || got.ResolvedAt != base.Add(time.Duration(firstFresh+30)*time.Second).Unix() {
				t.Fatal("wrong resolution identity/time")
			}
			var resolutions int
			if err := s.DB.QueryRow(`SELECT count(*) FROM monitor_alert_events WHERE alert_id=? AND kind='resolved'`, original.ID).Scan(&resolutions); err != nil || resolutions != 1 {
				t.Fatal("resolution event duplication", resolutions, err)
			}
		})
	}
}

func TestMonitoringUnknownCPURestartsPendingTriggerAndRecovery(t *testing.T) {
	for _, phase := range []string{"trigger", "recovery"} {
		t.Run(phase, func(t *testing.T) {
			s := monitorGapStore(t)
			base := time.Unix(1700600000, 0)
			total, idle := uint64(1000), uint64(500)
			sample := func(at int, busy bool, missing bool) {
				t.Helper()
				if !missing {
					total += 200
					if busy {
						idle += 20
					} else {
						idle += 180
					}
				}
				out, err := s.RecordMonitorSnapshot(base.Add(time.Duration(at)*time.Second), monitorFixture(total, idle, 100, 100, 20, 20, "same-boot"))
				if err != nil {
					t.Fatal(err)
				}
				if at > 0 && (out.CPUPercent == nil) != missing {
					t.Fatal("CPU gap fixture differs")
				}
			}
			sample(0, true, false)
			sample(15, true, false)
			if phase == "trigger" {
				sample(30, true, true)
				sample(45, true, false)
				requireMonitorMetricState(t, s, "cpu", "absent")
				sample(60, true, false)
				requireMonitorMetricState(t, s, "cpu", "absent")
				sample(75, true, false)
				requireMonitorMetricState(t, s, "cpu", "active")
			} else {
				sample(30, true, false)
				sample(45, true, false)
				requireMonitorMetricState(t, s, "cpu", "active")
				sample(60, false, false)
				sample(75, false, true)
				sample(90, false, false)
				requireMonitorMetricState(t, s, "cpu", "active")
				sample(105, false, false)
				requireMonitorMetricState(t, s, "cpu", "active")
				sample(120, false, false)
				requireMonitorMetricState(t, s, "cpu", "resolved")
			}
		})
	}
}

func TestMonitoringServiceRecoveryRestartsAfterUnknownOrSilentGap(t *testing.T) {
	for _, kind := range []string{"unknown", "silent-gap"} {
		t.Run(kind, func(t *testing.T) {
			s := monitorGapStore(t)
			base := time.Unix(1700700000, 0)
			expected := []MonitorServiceRequest{{Kind: "nginx", ResourceID: "nginx", Label: "Nginx", ExpectedState: "active"}}
			sample := func(at int, state string) {
				t.Helper()
				if err := s.RecordMonitorServices(base.Add(time.Duration(at)*time.Second), expected, []MonitorServiceActual{{Kind: "nginx", ResourceID: "nginx", ActualState: state}}); err != nil {
					t.Fatal(err)
				}
			}
			for _, at := range []int{0, 15, 30} {
				sample(at, "inactive")
			}
			original := requireMonitorMetricState(t, s, "service:nginx:nginx", "active")
			sample(45, "active")
			firstFresh := 75
			if kind == "unknown" {
				sample(60, "unknown")
			} else {
				firstFresh = 120
			}
			sample(firstFresh, "active")
			requireMonitorMetricState(t, s, original.Metric, "active")
			sample(firstFresh+15, "active")
			requireMonitorMetricState(t, s, original.Metric, "active")
			sample(firstFresh+30, "active")
			if got := requireMonitorMetricState(t, s, original.Metric, "resolved"); got.ID != original.ID {
				t.Fatal("replaced alert")
			}
		})
	}
}

func TestMonitoringResourceFailureKeepsIndependentServiceTrigger(t *testing.T) {
	s := monitorGapStore(t)
	base := time.Unix(1700800000, 0)
	expected := []MonitorServiceRequest{{Kind: "nginx", ResourceID: "nginx", Label: "Nginx", ExpectedState: "active"}}
	actual := []MonitorServiceActual{{Kind: "nginx", ResourceID: "nginx", ActualState: "inactive"}}
	for _, at := range []int{0, 15} {
		if err := s.RecordMonitorServices(base.Add(time.Duration(at)*time.Second), expected, actual); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.RecordMonitorFailure(base.Add(20*time.Second), "resource call failed; service probe is independent"); err != nil {
		t.Fatal(err)
	}
	if err := s.RecordMonitorServices(base.Add(30*time.Second), expected, actual); err != nil {
		t.Fatal(err)
	}
	requireMonitorMetricState(t, s, "service:nginx:nginx", "active")
}

func TestMonitoringCollectorDoesNotCarryTimersAcrossSilentGap(t *testing.T) {
	for _, phase := range []string{"trigger", "recovery"} {
		t.Run(phase, func(t *testing.T) {
			s := monitorGapStore(t)
			base := time.Unix(1700900000, 0)
			fail := func(at int) {
				t.Helper()
				if err := s.RecordMonitorFailure(base.Add(time.Duration(at)*time.Second), "owned collector failure"); err != nil {
					t.Fatal(err)
				}
			}
			ok := func(at int) {
				t.Helper()
				if _, err := s.RecordMonitorSnapshot(base.Add(time.Duration(at)*time.Second), monitorFixture(uint64(1000+at*20), uint64(500+at*10), 100, 100, 20, 20, "collector-boot")); err != nil {
					t.Fatal(err)
				}
			}
			fail(0)
			fail(15)
			if phase == "trigger" {
				fail(90)
				requireMonitorMetricState(t, s, "collector", "absent")
				fail(105)
				requireMonitorMetricState(t, s, "collector", "absent")
				fail(120)
				requireMonitorMetricState(t, s, "collector", "active")
			} else {
				fail(30)
				requireMonitorMetricState(t, s, "collector", "active")
				ok(45)
				ok(120)
				requireMonitorMetricState(t, s, "collector", "active")
				ok(135)
				requireMonitorMetricState(t, s, "collector", "active")
				ok(150)
				requireMonitorMetricState(t, s, "collector", "resolved")
			}
		})
	}
}
