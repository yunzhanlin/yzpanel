//go:build linux

package executor

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"

	"local/panel/internal/core"
)

var intrusionCurrentControlLeaves = []string{"current.intent.json", "current-stage.intent.json", "current-stage.result.json", "current-begin.intent.json", "current-begin.result.json"}

type intrusionCurrentControlIntent struct {
	Format        int                      `json:"format"`
	ID            string                   `json:"id"`
	Attempt       string                   `json:"attempt"`
	Control       string                   `json:"control"`
	GuardSHA256   string                   `json:"guard_sha256"`
	Spec          intrusionCurrentGateSpec `json:"spec"`
	ModulePath    string                   `json:"module_path"`
	ModuleSHA256  string                   `json:"module_sha256"`
	BindingSHA256 string                   `json:"binding_sha256"`
	OriginalPins  []intrusionRejoinPin     `json:"original_pins"`
	PriorControls []intrusionRejoinPin     `json:"prior_controls"`
	PriorModules  []intrusionRejoinPin     `json:"prior_modules"`
	At            string                   `json:"at"`
}

type intrusionCurrentControl struct {
	record *os.Root
	intent intrusionCurrentControlIntent
	raw    []byte
	pin    intrusionRejoinPin
}

func (c *intrusionCurrentControl) Close() error { return c.record.Close() }

func intrusionRejoinControlCount(pins []intrusionRejoinPin) int {
	n := 0
	for _, p := range pins {
		if strings.HasSuffix(p.Label, "/") {
			n++
		}
	}
	return n
}

// Complete bounded audit of prior component source history. Historical M514
// basename and its private import cache remain evidence, never active modules.
// Partial/empty files are unknown data, never a reason to recreate a control.
func (s *Service) intrusionCurrentModuleInventory(g intrusionBackendGuard, exclude string) ([]intrusionRejoinPin, error) {
	pins := []intrusionRejoinPin{}
	anchor, e := s.intrusionJournalRoot()
	if e != nil {
		return nil, e
	}
	defer anchor.Close()
	dir, _, e := intrusionBackendOpenPrivate(anchor, intrusionCurrentGateDirectory, false)
	if errors.Is(e, os.ErrNotExist) {
		return pins, nil
	}
	if e != nil {
		return nil, e
	}
	defer dir.Close()
	op, _, e := intrusionBackendOpenPrivate(dir, intrusionBackendOperationName(g), false)
	if errors.Is(e, os.ErrNotExist) {
		return pins, nil
	}
	if e != nil {
		return nil, e
	}
	defer op.Close()
	f, e := op.Open(".")
	if e != nil {
		return nil, e
	}
	entries, e := f.ReadDir(intrusionRejoinControlLimit + 1)
	f.Close()
	if e != nil && !errors.Is(e, io.EOF) || len(entries) > intrusionRejoinControlLimit {
		return nil, errors.New("当前协调器历史超过16件")
	}
	for _, entry := range entries {
		id := entry.Name()
		if !core.ValidID(id) {
			return nil, errors.New("未知当前协调器控制目录")
		}
		child, _, e := intrusionBackendOpenPrivate(op, id, false)
		if e != nil {
			return nil, e
		}
		e = func() error {
			defer child.Close()
			f, e := child.Open(".")
			if e != nil {
				return e
			}
			items, e := f.ReadDir(5)
			f.Close()
			if e != nil && !errors.Is(e, io.EOF) || len(items) > 4 {
				return errors.New("当前协调器历史含附加项")
			}
			name, _ := intrusionCurrentGateModuleName(id)
			module := name
			for _, item := range items {
				if !slices.Contains([]string{"lease-spec.json", "binding.json", name, "current-action.py", "__pycache__"}, item.Name()) {
					return errors.New("当前协调器历史文件未知")
				}
				if item.Name() == "current-action.py" {
					module = "current-action.py"
				}
			}
			if _, e = child.Lstat(name); e == nil && module != name {
				return errors.New("当前协调器含两份源")
			}
			local := []intrusionRejoinPin{}
			info, e := child.Stat(".")
			if e != nil {
				return e
			}
			p, e := intrusionRejoinPinFor("current/"+id+"/", info, nil)
			if e != nil {
				return e
			}
			local = append(local, p)
			for _, leaf := range []string{"lease-spec.json", module, "binding.json"} {
				_, p, e := intrusionRejoinRead(child, leaf, "current/"+id+"/"+leaf, 512<<10)
				if e != nil {
					return e
				}
				local = append(local, p)
			}
			cache, _, e := intrusionBackendOpenPrivate(child, "__pycache__", false)
			if e == nil {
				defer cache.Close()
				info, e := cache.Stat(".")
				if e != nil {
					return e
				}
				p, e := intrusionRejoinPinFor("current/"+id+"/__pycache__/", info, nil)
				if e != nil {
					return e
				}
				local = append(local, p)
				f, e := cache.Open(".")
				if e != nil {
					return e
				}
				items, e := f.ReadDir(2)
				f.Close()
				if e != nil && !errors.Is(e, io.EOF) || len(items) > 1 {
					return errors.New("当前协调器缓存范围未知")
				}
				leaf := strings.TrimSuffix(module, ".py") + ".cpython-311.pyc"
				for _, item := range items {
					if item.Name() != leaf {
						return errors.New("当前协调器缓存文件未知")
					}
				}
				_, p, e = intrusionRejoinRead(cache, leaf, "current/"+id+"/__pycache__/"+leaf, 512<<10)
				if e != nil {
					return e
				}
				local = append(local, p)
			} else if !errors.Is(e, os.ErrNotExist) {
				return e
			}
			if id != exclude {
				pins = append(pins, local...)
			}
			return nil
		}()
		if e != nil {
			return nil, e
		}
	}
	slices.SortFunc(pins, func(a, b intrusionRejoinPin) int { return strings.Compare(a.Label, b.Label) })
	return pins, nil
}

// Durable original-job intent is published BEFORE a Python source or SET can
// exist. The caller holds the original independent EX boundary. A reused
// control always returns its stored observer status and NEVER a live publisher.
func (s *Service) prepareIntrusionCurrentControl(ctx context.Context, lock *os.File, g intrusionBackendGuard, raw []byte, current intrusionBackendObservation, spec intrusionCurrentGateSpec, boundary *intrusionBackendRecoveryBoundary) (c *intrusionCurrentControl, old *intrusionRejoinStatus, err error) {
	if ctx.Err() != nil {
		return nil, nil, ctx.Err()
	}
	if err = s.intrusionBackendGuardRequire(lock, g, raw); err != nil {
		return nil, nil, err
	}
	if boundary == nil || boundary.lease == nil || boundary.GuardSHA256 != hardeningJournalDigest(raw) {
		return nil, nil, errors.New("当前控制缺原独立EX边界")
	}
	module, binding, e := renderIntrusionCurrentGate(g, raw, current, spec)
	if e != nil {
		return nil, nil, e
	}
	parent, e := s.intrusionRejoinRoot(g, true)
	if e != nil {
		return nil, nil, e
	}
	defer parent.Close()
	prior, e := intrusionRejoinInventory(parent, spec.Control)
	if e != nil {
		return nil, nil, e
	}
	child, _, e := intrusionBackendOpenPrivate(parent, spec.Control, false)
	if e == nil {
		defer child.Close()
		v, e := readIntrusionRejoinStatus(child, g, raw, spec.Control)
		return nil, &v, e
	}
	if !errors.Is(e, os.ErrNotExist) {
		return nil, nil, e
	}
	if intrusionRejoinControlCount(prior) >= intrusionRejoinControlLimit {
		return nil, nil, errors.New("原明确控制16件容量已满")
	}
	modules, e := s.intrusionCurrentModuleInventory(g, "")
	if e != nil {
		return nil, nil, e
	}
	// A component-only earlier attempt consumes its control too, even if the
	// original rejoin namespace had not yet been implemented then.
	for _, p := range modules {
		if strings.HasPrefix(p.Label, "current/"+spec.Control+"/") {
			return nil, nil, errors.New("当前控制已存在组件历史，不重播")
		}
	}
	actual, e := s.readIntrusionRejoinManager(ctx, current)
	if e != nil || actual != spec.Manager {
		return nil, nil, errors.New("当前控制实际管理器改变")
	}
	ticket, _, e := s.intrusionTicketRoot(g, false)
	if e != nil {
		return nil, nil, e
	}
	history, e := s.readIntrusionRejoinHistory(ticket, g, raw)
	ticket.Close()
	if e != nil {
		return nil, nil, e
	}
	pins, e := s.intrusionRejoinOriginalPins(g, raw, history)
	if e != nil {
		return nil, nil, e
	}
	name, _ := intrusionCurrentGateModuleName(spec.Control)
	path := filepath.Join(s.Config.SecurityDir, intrusionCurrentGateDirectory, intrusionBackendOperationName(g), spec.Control, name)
	intent := intrusionCurrentControlIntent{2, g.ID, g.Attempt, spec.Control, hardeningJournalDigest(raw), spec, path, core.Hash(string(module)), core.Hash(string(binding)), pins, prior, modules, core.Now()}
	encoded, e := intrusionBackendGuardEncode(intent)
	if e != nil {
		return nil, nil, e
	}
	child, created, e := intrusionBackendOpenPrivate(parent, spec.Control, true)
	if e != nil {
		return nil, nil, e
	}
	if !created {
		child.Close()
		return nil, nil, errors.New("当前控制发布竞争，未重放")
	}
	c = &intrusionCurrentControl{record: child, intent: intent, raw: encoded}
	owned := c
	defer func() {
		if err != nil {
			owned.Close()
			c = nil
		}
	}()
	if err = intrusionBackendExclusiveWrite(child, "current.intent.json", encoded); err != nil {
		return nil, nil, err
	}
	_, c.pin, err = intrusionRejoinRead(child, "current.intent.json", "current-intent", intrusionBackendGuardBytes)
	if err != nil || !c.pin.Exists {
		return nil, nil, errors.New("当前意图未完整读回")
	}
	// A successful rename followed by an fsync error is unknown, never retried.
	if err = c.require(); err != nil {
		return nil, nil, err
	}
	root, e := s.intrusionJournalRoot()
	if e != nil {
		return nil, nil, e
	}
	defer root.Close()
	dir, _, e := intrusionBackendOpenPrivate(root, intrusionCurrentGateDirectory, true)
	if e != nil {
		return nil, nil, e
	}
	defer dir.Close()
	op, _, e := intrusionBackendOpenPrivate(dir, intrusionBackendOperationName(g), true)
	if e != nil {
		return nil, nil, e
	}
	defer op.Close()
	source, created, e := intrusionBackendOpenPrivate(op, spec.Control, true)
	if e != nil {
		return nil, nil, e
	}
	defer source.Close()
	if !created {
		return nil, nil, errors.New("当前源控制已存在，未覆盖")
	}
	specRaw, e := intrusionBackendGuardEncode(spec)
	if e != nil {
		return nil, nil, e
	}
	for _, file := range []struct {
		name string
		data []byte
	}{{"lease-spec.json", specRaw}, {name, module}, {"binding.json", binding}} {
		if err = intrusionBackendExclusiveWrite(source, file.name, file.data); err != nil {
			return nil, nil, err
		}
	}
	return c, nil, nil
}
func (c *intrusionCurrentControl) require() error {
	raw, pin, e := intrusionRejoinRead(c.record, "current.intent.json", "current-intent", intrusionBackendGuardBytes)
	if e != nil || pin != c.pin || !bytes.Equal(raw, c.raw) {
		return errors.New("原当前控制意图改变")
	}
	return nil
}

type intrusionCurrentPhaseReply struct {
	Format            int    `json:"format"`
	Control           string `json:"control"`
	IntentSHA256      string `json:"intent_sha256"`
	PhaseIntentSHA256 string `json:"phase_intent_sha256"`
	Reply             string `json:"reply"`
	At                string `json:"at"`
}

func (c *intrusionCurrentControl) validateReply(phase, raw string) error {
	if phase != "stage" && phase != "begin" {
		return errors.New("非固定当前控制回复阶段")
	}
	if c.intent.Format == 2 {
		var v struct {
			Format   int                          `json:"format"`
			Passed   bool                         `json:"passed"`
			Phase    string                       `json:"phase"`
			Result   string                       `json:"result"`
			Identity intrusionCurrentGateIdentity `json:"identity"`
		}
		if len(raw) == 0 || len(raw) > 16<<10 || intrusionCurrentExactJSON([]byte(raw), &v, "format", "passed", "phase", "result", "identity") != nil || v.Format != 2 || !v.Passed || v.Phase != phase || v.Identity != intrusionCurrentIdentity(c.intent.Spec, c.intent.ModuleSHA256) || phase == "stage" && v.Result != intrusionCurrentGateAction || phase == "begin" && v.Result != "started" {
			return errors.New("当前控制回复缺真实协调实例身份")
		}
		return nil
	}
	if c.intent.Format != 1 {
		return errors.New("未知当前意图格式")
	}
	var v struct {
		Passed bool     `json:"passed"`
		Phase  string   `json:"phase"`
		Result string   `json:"result"`
		Timing []string `json:"timing"`
	}
	if len(raw) == 0 || len(raw) > 16<<10 || intrusionCurrentExactJSON([]byte(raw), &v, "passed", "phase", "result", "timing") != nil || !v.Passed || v.Phase != phase || phase == "stage" && v.Result != intrusionCurrentGateAction || phase == "begin" && (v.Result != "started" || len(v.Timing) != 0) {
		return errors.New("当前控制回复不是固定成功契约，保持未知")
	}
	wire := intrusionLiveBanWire{1, c.intent.Spec.Manager.PID, c.intent.Spec.Manager.Start, c.intent.Spec.Version, v.Timing}
	data, _ := json.Marshal(wire)
	if _, e := intrusionLiveBansDecode(data, wire.PID, wire.ProcessStart); e != nil {
		return e
	}
	return nil
}

// intent -> one outbound attempt -> optional reply. Both empty and missing
// replies remain unknown; no method permits another attempt with that identity.
func (c *intrusionCurrentControl) before(phase string) error {
	if phase != "stage" && phase != "begin" {
		return errors.New("非固定当前控制阶段")
	}
	if e := c.require(); e != nil {
		return e
	}
	if phase == "begin" {
		raw, _, e := intrusionRejoinRead(c.record, "current-stage.result.json", "stage-result", 32<<10)
		var reply intrusionCurrentPhaseReply
		if e != nil || decodeIntrusionV2JSON(raw, &reply) != nil || reply.Format != 1 || reply.Control != c.intent.Control || reply.IntentSHA256 != core.Hash(string(c.raw)) || !intrusionCleanupCanonicalTime(reply.At) || c.validateReply("stage", reply.Reply) != nil {
			return errors.New("当前开始缺原stage成功回复")
		}
		intent, p, e := intrusionRejoinRead(c.record, "current-stage.intent.json", "stage-intent", 8192)
		if e != nil || len(intent) == 0 || reply.PhaseIntentSHA256 != p.SHA256 {
			return errors.New("当前开始缺原stage意图摘要")
		}
		canonical, e := intrusionBackendGuardEncode(reply)
		if e != nil || !bytes.Equal(raw, canonical) {
			return errors.New("当前开始原stage回复非规范")
		}
	}
	raw, e := intrusionBackendGuardEncode(struct {
		Format       int    `json:"format"`
		Control      string `json:"control"`
		IntentSHA256 string `json:"intent_sha256"`
		Phase        string `json:"phase"`
		At           string `json:"at"`
	}{1, c.intent.Control, core.Hash(string(c.raw)), phase, core.Now()})
	if e != nil {
		return e
	}
	return intrusionBackendExclusiveWrite(c.record, "current-"+phase+".intent.json", raw)
}
func (c *intrusionCurrentControl) after(phase string, reply string) error {
	if phase != "stage" && phase != "begin" || len(reply) == 0 || len(reply) > 16<<10 {
		return errors.New("当前控制回复范围未知")
	}
	if e := c.require(); e != nil {
		return e
	}
	if e := c.validateReply(phase, reply); e != nil {
		return e
	}
	intent, p, e := intrusionRejoinRead(c.record, "current-"+phase+".intent.json", "phase-intent", 8192)
	if e != nil || !p.Exists || len(intent) == 0 {
		return errors.New("当前控制缺原阶段意图")
	}
	raw, e := intrusionBackendGuardEncode(intrusionCurrentPhaseReply{1, c.intent.Control, core.Hash(string(c.raw)), p.SHA256, reply, core.Now()})
	if e != nil {
		return e
	}
	return intrusionBackendExclusiveWrite(c.record, "current-"+phase+".result.json", raw)
}

// Keep exact equality factoring for the later gate-bound native dispatcher.
func (s *Service) requireIntrusionCurrentPrior(g intrusionBackendGuard, c *intrusionCurrentControl) error {
	if e := c.require(); e != nil {
		return e
	}
	parent, e := s.intrusionRejoinRoot(g, false)
	if e != nil {
		return e
	}
	defer parent.Close()
	prior, e := intrusionRejoinInventory(parent, c.intent.Control)
	if e != nil || !reflect.DeepEqual(prior, c.intent.PriorControls) {
		return errors.New("先前原控制历史改变")
	}
	modules, e := s.intrusionCurrentModuleInventory(g, c.intent.Control)
	if e != nil || !reflect.DeepEqual(modules, c.intent.PriorModules) {
		return errors.New("先前当前协调器历史改变")
	}
	return nil
}
