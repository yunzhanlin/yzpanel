//go:build linux

package executor

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"reflect"
)

type intrusionStartupPublicationProof struct {
	record     *os.Root
	native     *os.Root
	socket     *intrusionNftCAS
	model      intrusionStartupProtectionModel
	intent     []byte
	modelPin   intrusionRejoinPin
	nativePins [2]intrusionRejoinPin
	generation uint32
	handle     uint64
}

func (p *intrusionStartupPublicationProof) Close() {
	p.socket.Close()
	p.native.Close()
	p.record.Close()
}

// A later, partial or unknown native step is never treated as the original
// completed creation, even when the target still has the same name.
func intrusionStartupPublicationNativePins(root *os.Root) (pins [2]intrusionRejoinPin, err error) {
	f, err := root.Open(".")
	if err != nil {
		return pins, err
	}
	entries, err := f.ReadDir(3)
	f.Close()
	if err != nil && !errors.Is(err, io.EOF) || len(entries) != len(pins) {
		return pins, errors.New("联合发布需要原创建意图和确认的闭合库存")
	}
	for i, name := range [2]string{intrusionStartupProtectionIntentLeaf, intrusionStartupProtectionOriginLeaf} {
		_, pin, err := intrusionRejoinRead(root, name, name, 8192)
		if err != nil || !pin.Exists || pin.Mode != 0600 {
			return pins, errors.New("联合发布缺原创建意图或确认文件")
		}
		pins[i] = pin
	}
	return pins, nil
}

func (l *intrusionStartupLease) openStartupPublicationProof(ctx context.Context) (out *intrusionStartupPublicationProof, err error) {
	if err = intrusionStartupProtectedNamespace(l.g); err != nil {
		return nil, err
	}
	record, err := l.s.intrusionStartupProtectionRoot(l.g, false)
	if err != nil {
		return nil, err
	}
	defer func() {
		if err != nil {
			record.Close()
		}
	}()
	_, modelPin, err := intrusionRejoinRead(record, "model.json", "model.json", intrusionBackendGuardBytes)
	if err != nil || !modelPin.Exists || modelPin.Mode != 0600 {
		return nil, errors.New("联合发布缺原保护模型")
	}
	model, err := readIntrusionStartupProtectedModel(record, l.g, l.guard)
	if err != nil {
		return nil, err
	}
	if !reflect.DeepEqual(model.Spec, l.spec) || model.ModuleSHA256 != l.intent.ModuleSHA256 ||
		!reflect.DeepEqual(model.Frame.Rows, l.last.Rows) || !reflect.DeepEqual(model.Frame.Wire, l.last.Wire) {
		return nil, errors.New("原保护模型未覆盖当前原票据")
	}
	if err = l.s.intrusionStartupProtectedCapture(l.g, model); err != nil {
		return nil, err
	}
	native, _, err := intrusionBackendOpenPrivate(record, "native", false)
	if err != nil {
		return nil, err
	}
	defer func() {
		if err != nil {
			native.Close()
		}
	}()
	pins, err := intrusionStartupPublicationNativePins(native)
	if err != nil {
		return nil, err
	}
	i, raw, err := readIntrusionStartupProtectionIntent(native, model)
	if err != nil || i.BeforeGeneration != l.g.Protection.BeforeGeneration || hardeningJournalDigest(raw) != pins[0].SHA256 {
		return nil, errors.New("联合发布原创建意图不匹配")
	}
	socket, err := openIntrusionNftCAS()
	if err != nil {
		return nil, err
	}
	defer func() {
		if err != nil {
			socket.Close()
		}
	}()
	generation := i.BeforeGeneration + 1
	snapshot, err := socket.observeStartupProtectionOrigin(ctx, native, model, generation)
	if err != nil {
		return nil, err
	}
	confirmed, err := verifyIntrusionStartupProtectionOriginReceipt(native, model, raw, snapshot)
	if err != nil || !confirmed {
		return nil, errors.New("联合发布未取得原完整创建确认与当前规则")
	}
	p := &intrusionStartupPublicationProof{record, native, socket, model, raw, modelPin, pins, generation, snapshot.Table.Handle}
	if err = p.check(ctx, l); err != nil {
		return nil, err
	}
	return p, nil
}

// The initial read validates the complete native shape. The fixed GETTABLE
// checks bracket the identical ruleset generation and verify the exact table
// marker/handle at each later boundary; no receipt alone grants admission.
func (p *intrusionStartupPublicationProof) check(ctx context.Context, l *intrusionStartupLease) error {
	if err := intrusionStartupProtectedNamespace(l.g); err != nil {
		return err
	}
	record, err := l.s.intrusionStartupProtectionRoot(l.g, false)
	if err != nil {
		return err
	}
	defer record.Close()
	native, _, err := intrusionBackendOpenPrivate(record, "native", false)
	if err != nil {
		return err
	}
	defer native.Close()
	for _, pair := range [][2]*os.Root{{record, p.record}, {native, p.native}} {
		a, ae := pair[0].Stat(".")
		b, be := pair[1].Stat(".")
		if ae != nil || be != nil || !os.SameFile(a, b) {
			return errors.New("联合发布原模型或内核库存目录改变")
		}
	}
	_, pin, err := intrusionRejoinRead(record, "model.json", "model.json", intrusionBackendGuardBytes)
	if err != nil || pin != p.modelPin {
		return errors.New("联合发布原保护模型改变")
	}
	pins, err := intrusionStartupPublicationNativePins(native)
	if err != nil || pins != p.nativePins {
		return errors.New("联合发布原创建意图或确认改变")
	}
	table, _, err := p.socket.readStartupProtectionTable(ctx, p.model, p.intent, p.generation)
	if err != nil || !table.Present || !table.MarkerMatched || table.Handle != p.handle {
		return errors.New("联合发布原临时保护或内核代次改变")
	}
	return l.requireFreshLifetime()
}

// Publish exactly the two original startup files, without loading or
// restarting the service. Only the same live lease that obtained the create
// ACK may begin. After any partial publication the original fenced observer
// owns recovery; this method never replays a file or creates a new attempt.
func (l *intrusionStartupLease) publishProtectedStartupFiles(ctx context.Context) error {
	return l.withProtectedStartupFiles(ctx, nil)
}

func (l *intrusionStartupLease) withProtectedStartupFiles(ctx context.Context, after func(*intrusionStartupFileControl, *intrusionStartupPublicationProof) error) error {
	if l.g.Format != 2 || l.g.Protection == nil || l.record == nil || l.conn == nil ||
		!l.protectionAcknowledged || l.publicationAttempted {
		return errors.New("联合发布需要同一活租期原保护确认且未派发")
	}
	l.publicationAttempted = true
	// Opening proof and private control is observational. Each actual file
	// publication still checks the current authenticated lease at its boundary.
	if err := l.requireFreshLifetime(); err != nil {
		return err
	}
	arm, err := l.s.intrusionBackendObserverArmRead(l.g.ID, l.g.Attempt)
	if err != nil || arm.Program != l.spec.Worker || arm.GuardSHA256 != hardeningJournalDigest(l.guard) {
		return errors.New("联合发布缺同一原独立观察")
	}
	if err = l.s.intrusionBackendObserverDispatchWithExecutable(l.g, l.guard, l.executable); err != nil {
		return err
	}
	if err = l.s.intrusionBackendObserverWaiting(ctx, arm); err != nil {
		return err
	}
	proof, err := l.openStartupPublicationProof(ctx)
	if err != nil {
		return err
	}
	defer proof.Close()
	files, err := l.s.openIntrusionStartupFileControl(l.lock, l.g, l.guard, true)
	if err != nil {
		return err
	}
	defer files.Close()
	files.executable = l.executable
	files.boundary = func(ctx context.Context) error {
		if !bytes.Equal(files.guard, l.guard) {
			return errors.New("联合发布原守卫不同")
		}
		if err := l.intrusionCurrentLease.Check(ctx); err != nil {
			return err
		}
		if err := l.requireWithStartupFiles(ctx, files); err != nil {
			return err
		}
		if err := l.s.intrusionBackendObserverWaiting(ctx, arm); err != nil {
			return err
		}
		return proof.check(ctx, l)
	}
	for _, name := range []string{"launcher", "service-dropin"} {
		if err = files.Publish(ctx, name); err != nil {
			return err
		}
	}
	if after != nil {
		return after(files, proof)
	}
	return nil
}
