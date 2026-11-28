//go:build linux

package executor

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"reflect"
	"strings"
	"time"

	"local/panel/internal/core"
)

var intrusionBackendHistoryDirectories = []string{
	intrusionBackendOperations, intrusionBackendTicketDirectory, intrusionBackendRecoveryDirectory,
	intrusionRejoinDirectory, intrusionCurrentGateDirectory, intrusionBackendTerminals,
	intrusionStartupArchiveDirectory, intrusionStartupRetiredDirectory, intrusionStartupTerminals, intrusionStartupClosures,
}

type intrusionBackendHistoryImage struct {
	Pins map[string]intrusionRejoinPin
	Data map[string][]byte
}

// Fixed, bounded, read-only inventory. No archived Python, native program,
// process, network namespace, clock or service manager is consulted/executed.
// A FIFO/link/unsafe directory is rejected before opening it. Pins include
// absent roots and full directory metadata so added/removed entries cannot
// disappear between the two complete observations below.
func (s *Service) intrusionBackendHistoryImageRead() (intrusionBackendHistoryImage, error) {
	return s.intrusionBackendHistoryImageReadContext(context.Background())
}

func (s *Service) intrusionBackendHistoryImageReadContext(ctx context.Context) (out intrusionBackendHistoryImage, err error) {
	defer func() {
		if e := ctx.Err(); e != nil {
			out, err = intrusionBackendHistoryImage{}, e
		}
	}()
	if e := ctx.Err(); e != nil {
		return intrusionBackendHistoryImage{}, e
	}
	v := intrusionBackendHistoryImage{map[string]intrusionRejoinPin{}, map[string][]byte{}}
	root, err := s.intrusionJournalRoot()
	if err != nil {
		return v, err
	}
	defer root.Close()
	var total int64
	var walk func(*os.Root, string, int) error
	walk = func(dir *os.Root, prefix string, depth int) error {
		if depth > 6 || depth > 4 && !strings.HasPrefix(prefix, intrusionStartupRetiredDirectory+"/") || len(v.Pins) > 4096 {
			return errors.New("旧后端历史超过固定深度或4096项容量")
		}
		before, e := dir.Stat(".")
		if e != nil {
			return e
		}
		pin, e := intrusionRejoinPinFor(prefix, before, nil)
		if e != nil {
			return e
		}
		v.Pins[prefix] = pin
		f, e := dir.Open(".")
		if e != nil {
			return e
		}
		entries, e := f.ReadDir(129)
		f.Close()
		if e != nil && !errors.Is(e, io.EOF) || len(entries) > 128 {
			return errors.New("旧后端历史目录超过128项容量")
		}
		for _, entry := range entries {
			if e := ctx.Err(); e != nil {
				return e
			}
			name := entry.Name()
			info, e := dir.Lstat(name)
			if e != nil {
				return e
			}
			if info.IsDir() {
				child, _, e := intrusionBackendOpenPrivate(dir, name, false)
				if e != nil {
					return e
				}
				e = walk(child, prefix+name+"/", depth+1)
				child.Close()
				if e != nil {
					return e
				}
			} else {
				limit := int64(intrusionBackendArmBytes)
				if prefix == intrusionStartupArchiveDirectory+"/" {
					limit = intrusionStartupArchiveBytes
				}
				if !hardeningFileInfo(info, true) || info.Mode().Perm() != 0600 || info.Size() > limit || info.Size() > (64<<20)-total {
					return errors.New("旧后端历史文件不安全或超过64MiB总容量")
				}
				raw, p, e := intrusionRejoinReadContext(ctx, dir, name, prefix+name, limit)
				if ctx.Err() != nil {
					return ctx.Err()
				}
				if e != nil || !p.Exists {
					return errors.New("旧后端历史文件读取期间改变")
				}
				total += int64(len(raw))
				v.Pins[p.Label], v.Data[p.Label] = p, raw
			}
			if len(v.Pins) > 4096 {
				return errors.New("旧后端历史超过4096项容量")
			}
		}
		after, e := dir.Stat(".")
		named, ne := os.Lstat(dir.Name())
		if e != nil || ne != nil || !intrusionCleanupRecordSame(before, after) || !intrusionCleanupRecordSame(before, named) {
			return errors.New("旧后端历史目录读取期间改变")
		}
		return nil
	}
	for _, name := range intrusionBackendHistoryDirectories {
		if e := ctx.Err(); e != nil {
			return intrusionBackendHistoryImage{}, e
		}
		dir, _, e := intrusionBackendOpenPrivate(root, name, false)
		if errors.Is(e, os.ErrNotExist) {
			v.Pins[name+"/"] = intrusionRejoinPin{Label: name + "/"}
			continue
		}
		if e != nil {
			return v, e
		}
		e = walk(dir, name+"/", 1)
		dir.Close()
		if e != nil {
			return v, e
		}
	}
	if !s.intrusionManifestAnchorCurrent(root) {
		return v, errors.New("旧后端历史命名祖先改变")
	}
	return v, nil
}

func (s *Service) intrusionBackendClosedHistoryAdmission() error {
	return s.intrusionBackendClosedHistoryAdmissionContext(context.Background())
}

func (s *Service) intrusionBackendClosedHistoryAdmissionContext(ctx context.Context) error {
	if e := ctx.Err(); e != nil {
		return e
	}
	if err := s.intrusionStartupActiveFilesAbsent(); err != nil {
		return err
	}
	one, err := s.intrusionBackendHistoryImageReadContext(ctx)
	if err != nil {
		return err
	}
	if err = intrusionBackendHistoryValidateClosingContext(ctx, one, ""); err != nil {
		return err
	}
	two, err := s.intrusionBackendHistoryImageReadContext(ctx)
	if err != nil {
		return err
	}
	if !reflect.DeepEqual(one, two) {
		return errors.New("旧后端完整闭合历史在准入核对期间改变")
	}
	return ctx.Err()
}

// The fixed guard publisher has already armed ITS new observer before Save.
// Only that exact arm-only subtree may be excluded from historical closure,
// under the original EX lock. No generic admission/installer caller gets this
// exception; fenced/partial/extra records still block publication.
func (s *Service) intrusionBackendNewGuardHistoryAdmission(lock *os.File, g intrusionBackendGuard, raw []byte) error {
	if err := s.intrusionJournalRequireLock(lock); err != nil {
		return err
	}
	if err := s.intrusionStartupActiveFilesAbsent(); err != nil {
		return err
	}
	one, err := s.intrusionBackendHistoryImageRead()
	if err != nil {
		return err
	}
	filtered := intrusionBackendHistoryImage{map[string]intrusionRejoinPin{}, map[string][]byte{}}
	for name, pin := range one.Pins {
		filtered.Pins[name] = pin
	}
	for name, body := range one.Data {
		filtered.Data[name] = body
	}
	base := intrusionBackendRecoveryDirectory + "/"
	own := base + intrusionBackendOperationName(g) + "/"
	if one.Pins[own].Exists {
		arm, err := intrusionBackendArmDecode(one.Data[own+"arm.json"])
		if err != nil || arm.GuardSHA256 != hardeningJournalDigest(raw) || arm.ID != g.ID || arm.Attempt != g.Attempt {
			return errors.New("新guard历史准入未绑定原新观察arm")
		}
		for name := range one.Pins {
			if strings.HasPrefix(name, own) {
				if name != own && name != own+"arm.json" {
					return errors.New("新观察已接管或有未知记录，不能作为待发布arm")
				}
				delete(filtered.Pins, name)
				delete(filtered.Data, name)
			}
		}
		others := false
		for name, pin := range filtered.Pins {
			if pin.Exists && strings.HasPrefix(name, base) && name != base {
				others = true
			}
		}
		if !others {
			filtered.Pins[base] = intrusionRejoinPin{Label: base}
		}
	}
	if err := intrusionBackendHistoryValidate(filtered); err != nil {
		return err
	}
	two, err := s.intrusionBackendHistoryImageRead()
	if err != nil || !reflect.DeepEqual(one, two) {
		return errors.New("新guard历史准入完整观察期间改变")
	}
	return s.intrusionBackendObserverDispatchAdmission(g, raw)
}

// A closed recovery permits future work to perform its OWN current admission.
// It does not turn the original ambiguous migration into a successful job.
// Every retained operation in ALL five histories must be covered, including
// unknown older controls already sealed by the later successful recovery.
func intrusionBackendHistoryValidate(v intrusionBackendHistoryImage) error {
	return intrusionBackendHistoryValidateClosing(v, "")
}

// The nonempty exception is used only under the original pending EX lock.
// It accounts for this exact operation's still-in-progress closure records;
// every other operation keeps full durable-closure requirements.
func intrusionBackendHistoryValidateClosing(v intrusionBackendHistoryImage, closing string) error {
	return intrusionBackendHistoryValidateClosingContext(context.Background(), v, closing)
}

func intrusionBackendHistoryValidateClosingContext(ctx context.Context, v intrusionBackendHistoryImage, closing string) error {
	if e := ctx.Err(); e != nil {
		return e
	}
	bad := errors.New("旧后端历史缺完整原恢复终态或原件已改变；保留历史并阻止修改")
	for name, raw := range v.Data {
		if e := ctx.Err(); e != nil {
			return e
		}
		pin := v.Pins[name]
		if !pin.Exists || pin.Size != int64(len(raw)) || pin.SHA256 != hardeningJournalDigest(raw) {
			return bad
		}
	}
	for name, pin := range v.Pins {
		if e := ctx.Err(); e != nil {
			return e
		}
		if pin.Exists && !strings.HasSuffix(name, "/") {
			if _, exists := v.Data[name]; !exists {
				return bad
			}
		}
	}
	if closing != "" && !core.ValidID(closing) {
		return bad
	}
	foundClosing := closing == ""
	allowed := map[string]bool{}
	ops := map[string]string{}
	for _, base := range intrusionBackendHistoryDirectories {
		if e := ctx.Err(); e != nil {
			return e
		}
		prefix := base + "/"
		p, exists := v.Pins[prefix]
		if !exists || p.Label != prefix {
			return bad
		}
		allowed[prefix] = true
		if !p.Exists {
			continue
		}
		count := 0
		for name := range v.Pins {
			if e := ctx.Err(); e != nil {
				return e
			}
			if !strings.HasPrefix(name, prefix) || name == prefix {
				continue
			}
			rest := strings.TrimPrefix(name, prefix)
			if base == intrusionBackendTerminals || base == intrusionStartupTerminals {
				id := strings.TrimSuffix(rest, ".json")
				if strings.Contains(rest, "/") || rest != id+".json" || !core.ValidID(id) {
					return bad
				}
				count++
				continue
			}
			if base == intrusionStartupArchiveDirectory {
				name := strings.TrimSuffix(rest, ".json")
				if rest != name+".json" || !intrusionStartupOperationNameValid(name) {
					return bad
				}
				count++
				continue
			}
			parts := strings.Split(rest, "/")
			op := parts[0]
			if len(op) != 65 || op[32] != '-' || !core.ValidID(op[:32]) || !core.ValidID(op[33:]) || op[:32] == op[33:] {
				return bad
			}
			if old, ok := ops[op[:32]]; ok && old != op {
				return bad
			}
			ops[op[:32]] = op
			if rest == op+"/" {
				count++
			}
		}
		limit := intrusionJournalRecords
		if base == intrusionStartupArchiveDirectory || base == intrusionStartupRetiredDirectory || base == intrusionStartupTerminals || base == intrusionStartupClosures {
			limit = intrusionStartupArchiveCount
		}
		if count == 0 && !(base == intrusionStartupClosures && closing != "") || count > limit {
			return bad
		}
	}
	for id, op := range ops {
		if e := ctx.Err(); e != nil {
			return e
		}
		tname := intrusionBackendTerminals + "/" + id + ".json"
		startup := intrusionStartupTerminals + "/" + id + ".json"
		if v.Pins[startup].Exists {
			if v.Pins[tname].Exists {
				return bad
			}
			if target, g, e := decodeIntrusionStartupTargetTerminal(v.Data[startup], id); e == nil && target.Format == 3 {
				if intrusionBackendOperationName(g) != op || v.Pins[startup].Label != startup {
					return bad
				}
				if _, e = qualifyIntrusionStartupTargetTerminalHistoryWithAllowed(v, v.Data[startup], id, allowed); e != nil {
					return errors.Join(bad, e)
				}
				if id == closing {
					foundClosing = true
				}
				if _, e = intrusionStartupClosureImage(v, target, g, id == closing, allowed); e != nil {
					return errors.Join(bad, e)
				}
			} else if err := validateIntrusionStartupTerminalHistory(v, id, op, allowed); err != nil {
				return errors.Join(bad, err)
			}
			continue
		}
		terminal, err := intrusionBackendTerminalDecode(v.Data[tname], id)
		if err != nil || terminal.ID+"-"+terminal.Attempt != op {
			return bad
		}
		allowed[tname] = true
		g, _ := intrusionBackendGuardDecode(terminal.Guard)
		for _, base := range intrusionBackendHistoryDirectories[:5] {
			if e := ctx.Err(); e != nil {
				return e
			}
			name := base + "/" + op + "/"
			if !v.Pins[name].Exists {
				return bad
			}
			allowed[name] = true
		}
		for _, set := range [][]intrusionRejoinPin{terminal.OriginalPins, terminal.ControlPins, terminal.ModulePins} {
			if e := ctx.Err(); e != nil {
				return e
			}
			for _, pin := range set {
				if e := ctx.Err(); e != nil {
					return e
				}
				if pin.Label == "security/"+intrusionPendingName {
					continue
				} // Closed by Root; later jobs have their own pending.
				var prefix string
				var rest string
				for label, base := range map[string]string{"module/": intrusionBackendTicketDirectory, "observer/": intrusionBackendRecoveryDirectory, "prior/": intrusionRejoinDirectory, "current/": intrusionCurrentGateDirectory} {
					if e := ctx.Err(); e != nil {
						return e
					}
					if strings.HasPrefix(pin.Label, label) {
						prefix, rest = base+"/"+op+"/", strings.TrimPrefix(pin.Label, label)
						break
					}
				}
				if prefix == "" {
					return bad
				}
				name := prefix + rest
				current := v.Pins[name]
				current.Label = pin.Label
				if !pin.Exists {
					current = intrusionRejoinPin{Label: pin.Label}
					if actual, ok := v.Pins[name]; ok && actual.Exists {
						return bad
					}
				}
				if current != pin {
					return fmt.Errorf("%w: %s", bad, pin.Label)
				}
				allowed[name] = true
			}
		}
		// Preserve partial ORIGINAL results exactly as sealed, never interpret
		// them as completed. Non-pinned source/origin extras are linked through
		// the sealed detach and cleanup decisions instead of re-rendering old code.
		module := intrusionBackendTicketDirectory + "/" + op + "/"
		decision, err := intrusionTargetDetachDecisionDecode(v.Data[module+"target-detach.intent.json"], g)
		if err != nil {
			return bad
		}
		var binding intrusionTicketBinding
		braw := v.Data[module+"binding.json"]
		if decodeIntrusionV2JSON(braw, &binding) != nil {
			return bad
		}
		canonical, err := intrusionBackendGuardEncode(binding)
		if err != nil || !bytes.Equal(canonical, braw) || binding.Format != 1 || binding.ID != id || binding.Attempt != g.Attempt || binding.GuardSHA256 != terminal.GuardSHA256 || binding.ModuleSHA256 != decision.ModuleSHA256 || binding.ArmSHA256 != decision.ArmSHA256 || hardeningJournalDigest(v.Data[module+"ticket-action.py"]) != binding.ModuleSHA256 {
			return bad
		}
		lease := v.Pins[module+"dispatch.lock"]
		if !lease.Exists || lease.Size != 0 || lease.Device != binding.LeaseDevice || lease.Inode != binding.LeaseInode {
			return bad
		}
		cleanup, err := intrusionTargetCleanupIntentDecode(v.Data[module+"target-cleanup.intent.json"], g)
		if err != nil || cleanup.GuardSHA256 != terminal.GuardSHA256 {
			return bad
		}
		for leaf, digest := range map[string]string{"target-create.intent.json": cleanup.Origin.CreateSHA256, "target-origin.json": cleanup.Origin.OriginSHA256, "target-ready.json": cleanup.Origin.ReadySHA256} {
			if e := ctx.Err(); e != nil {
				return e
			}
			if !v.Pins[module+leaf].Exists || hardeningJournalDigest(v.Data[module+leaf]) != digest {
				return bad
			}
			allowed[module+leaf] = true
		}
		allowed[module+"binding.json"], allowed[module+"ticket-action.py"] = true, true
		cache := module + "__pycache__/"
		if v.Pins[cache].Exists {
			if !v.Pins[cache+"ticket-action.cpython-311.pyc"].Exists {
				return bad
			}
			allowed[cache] = true
			// Opaque inert cache, never executed or imported by this reader.
			allowed[cache+"ticket-action.cpython-311.pyc"] = true
		}
		operation := intrusionBackendOperations + "/" + op + "/"
		if !bytes.Equal(v.Data[operation+"guard.json"], terminal.Guard) {
			return bad
		}
		allowed[operation+"guard.json"] = true
		// A complete ticket handoff could only be published after these two
		// original dispatch intents. Missing either is loss, not a shorter job.
		if !v.Pins[operation+intrusionBackendIntentName(0)].Exists || !v.Pins[operation+intrusionBackendIntentName(1)].Exists {
			return bad
		}
		gap := false
		previous := g.StartedAt
		finish, _ := time.Parse(time.RFC3339Nano, terminal.FinishedAt)
		for i, step := range intrusionBackendSteps {
			if e := ctx.Err(); e != nil {
				return e
			}
			name := operation + intrusionBackendIntentName(i)
			allowed[name] = true
			if !v.Pins[name].Exists {
				gap = true
				continue
			}
			var intent intrusionBackendIntent
			if gap || decodeIntrusionV2JSON(v.Data[name], &intent) != nil || intent.Format != 1 || intent.ID != id || intent.Attempt != g.Attempt || intent.GuardSHA256 != terminal.GuardSHA256 || intent.Step != step || !hardeningCanonicalTime(intent.At) || intent.At < previous {
				return bad
			}
			raw, err := intrusionBackendGuardEncode(intent)
			at, _ := time.Parse(time.RFC3339Nano, intent.At)
			if err != nil || !bytes.Equal(raw, v.Data[name]) || at.After(finish) {
				return bad
			}
			previous = intent.At
		}
	}
	if !foundClosing {
		return bad
	}
	for name, pin := range v.Pins {
		if e := ctx.Err(); e != nil {
			return e
		}
		if pin.Exists && !allowed[name] {
			return fmt.Errorf("%w: %s", bad, name)
		}
	}
	return ctx.Err()
}
