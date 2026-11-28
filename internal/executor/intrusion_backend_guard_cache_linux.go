//go:build linux

package executor

import (
	"bytes"
	"encoding/json"
	"os"
	"strings"
	"sync/atomic"

	"local/panel/internal/core"
)

// One canonical byte image, never a decoded mutable object or current health.
// Exact-byte equality (not a digest match) is required before the fast decode.
// A new executable starts empty. The derived image includes persisted file
// ownership validation, so the effective UID/GID must also match. Live
// filesystem and service admission always stay outside this cache.
type intrusionBackendGuardShape struct {
	raw     []byte
	schema  string
	subject [2]int
}
type intrusionBackendGuardShapeCache struct {
	last atomic.Pointer[intrusionBackendGuardShape]
}

var intrusionBackendGuardShapes intrusionBackendGuardShapeCache
var intrusionStartupHandoffTemplateSHA = core.Hash(intrusionStartupTicketHandoffScript + "\x00" + intrusionStartupHandoffLaunchScript + "\x00" + intrusionStartupReplacementProofScript)

func intrusionBackendGuardShapeSchema() string {
	// These package-only render/layout inputs are immutable in production.
	// Include them explicitly so a changed template/layout cannot reuse an
	// earlier result even in package tests or a future in-process refactor.
	return core.Hash(intrusionJournalTimeGuardScript + "\x00" + strings.Join(intrusionStartupPrograms, "\x00") + "\x01" + strings.Join(intrusionStartupOverrides, "\x00") + "\x02" + strings.Join(intrusionStartupDropInDirectories, "\x00") + "\x03" + intrusionStartupHandoffTemplateSHA)
}

func intrusionBackendDecodeSubject() [2]int { return [2]int{os.Geteuid(), os.Getegid()} }

func (c *intrusionBackendGuardShapeCache) decode(raw []byte) (intrusionBackendGuard, error) {
	schema := intrusionBackendGuardShapeSchema()
	subject := intrusionBackendDecodeSubject()
	if image := c.last.Load(); image != nil && image.subject == subject && image.schema == schema && bytes.Equal(image.raw, raw) {
		// Decode into a NEW object every time. Callers may change returned
		// slices/maps without changing this validation fact or later results.
		var g intrusionBackendGuard
		err := json.Unmarshal(raw, &g)
		return g, err
	}
	g, err := intrusionBackendGuardDecodeUncached(raw)
	if err == nil && intrusionBackendDecodeSubject() == subject {
		// Only completely validated canonical input enters the single slot.
		// Do not retain the caller's mutable byte backing store.
		c.last.Store(&intrusionBackendGuardShape{raw: bytes.Clone(raw), schema: schema, subject: subject})
	}
	return g, err
}

// The arm contains a complete guard. As with guard decoding, only canonical
// exact bytes and the same effective execution subject are reusable. Unit,
// program and original fence admission remain fresh in their callers.
var intrusionBackendArmShapeLast atomic.Pointer[intrusionBackendGuardShape]

func intrusionBackendArmDecode(raw []byte) (intrusionBackendArm, error) {
	schema, subject := intrusionBackendGuardShapeSchema(), intrusionBackendDecodeSubject()
	if last := intrusionBackendArmShapeLast.Load(); last != nil && last.schema == schema &&
		last.subject == subject && bytes.Equal(last.raw, raw) {
		var a intrusionBackendArm
		err := json.Unmarshal(raw, &a)
		return a, err
	}
	a, err := intrusionBackendArmDecodeUncached(raw)
	if err == nil && intrusionBackendDecodeSubject() == subject {
		intrusionBackendArmShapeLast.Store(&intrusionBackendGuardShape{raw: bytes.Clone(raw), schema: schema, subject: subject})
	}
	return a, err
}
