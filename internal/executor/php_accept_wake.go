package executor

import "time"

// A normal ondemand cold start is not a fault. Only a repeated, unchanged
// identity with a pending queue and no children permits a wake attempt.
type phpAcceptWakePolicy struct {
	identity string
	first    time.Time
	lastWake time.Time
}

func (p *phpAcceptWakePolicy) observe(identity string, now time.Time) bool {
	if identity == "" {
		p.identity, p.first = "", time.Time{}
		return false
	}
	if identity != p.identity {
		p.identity, p.first = identity, now
		return false
	}
	if now.Sub(p.first) < time.Second || !p.lastWake.IsZero() && now.Sub(p.lastWake) < 30*time.Second {
		return false
	}
	p.first, p.lastWake = now, now
	return true
}

func expirePHPWakeObservations(policies map[string]*phpAcceptWakePolicy, seen map[string]bool, now time.Time) {
	for instance, p := range policies {
		if seen[instance] {
			continue
		}
		p.observe("", now)
		// Missing, healthy or failed observations break the consecutive pair,
		// but cannot erase the cooldown from an earlier attempt.
		if p.lastWake.IsZero() || now.Sub(p.lastWake) >= 30*time.Second {
			delete(policies, instance)
		}
	}
}
