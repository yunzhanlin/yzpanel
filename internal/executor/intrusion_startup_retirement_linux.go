//go:build linux

package executor

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"reflect"
	"slices"

	"golang.org/x/sys/unix"
	"local/panel/internal/core"
)

const intrusionStartupRetiredDirectory = "intrusion-startup-retired"
const intrusionStartupRetirementIntentLeaf = "intent.json"

type intrusionStartupRetirementIntent struct {
	Format      int                `json:"format"`
	ID          string             `json:"id"`
	Attempt     string             `json:"attempt"`
	GuardSHA256 string             `json:"guard_sha256"`
	Archive     intrusionRejoinPin `json:"archive"`
}

type intrusionStartupVerifiedArchive struct {
	image intrusionStartupArchive
	pin   intrusionRejoinPin
}

func intrusionStartupOperationNameValid(name string) bool {
	return len(name) == 65 && name[32] == '-' && core.ValidID(name[:32]) &&
		core.ValidID(name[33:]) && name[:32] != name[33:]
}

func openIntrusionStartupLedger(root *os.Root, tree string, g intrusionBackendGuard) (*os.Root, error) {
	base, _, err := intrusionBackendOpenPrivate(root, tree, false)
	if err != nil {
		return nil, err
	}
	defer base.Close()
	op, _, err := intrusionBackendOpenPrivate(base, intrusionBackendOperationName(g), false)
	if err != nil {
		return nil, err
	}
	if tree == intrusionStartupFileDirectory {
		return op, nil
	}
	defer op.Close()
	record, _, err := intrusionBackendOpenPrivate(op, g.Protection.Control, false)
	return record, err
}

func intrusionStartupRetirementRoot(root *os.Root, g intrusionBackendGuard, create bool) (*os.Root, error) {
	base, _, err := intrusionBackendOpenPrivate(root, intrusionStartupRetiredDirectory, create)
	if err != nil {
		return nil, err
	}
	defer base.Close()
	f, err := base.Open(".")
	if err != nil {
		return nil, err
	}
	names, err := f.Readdirnames(intrusionStartupArchiveCount + 1)
	f.Close()
	if err != nil && !errors.Is(err, io.EOF) || len(names) > intrusionStartupArchiveCount {
		return nil, errors.New("启动退役库存超过固定容量")
	}
	for _, name := range names {
		if !intrusionStartupOperationNameValid(name) {
			return nil, errors.New("启动退役库存含未知名称")
		}
		info, err := base.Lstat(name)
		if err != nil || !hardeningJournalDirectoryInfo(info) {
			return nil, errors.New("启动退役库存含不安全目录")
		}
	}
	op := intrusionBackendOperationName(g)
	if create && len(names) >= intrusionStartupArchiveCount && !slices.Contains(names, op) {
		return nil, errors.New("启动退役库存已满，原账簿保持")
	}
	retired, _, err := intrusionBackendOpenPrivate(base, op, create)
	return retired, err
}

func readIntrusionStartupRetirementIntent(retired *os.Root, g intrusionBackendGuard, guard []byte) (out intrusionStartupRetirementIntent, exists bool, err error) {
	f, err := retired.Open(".")
	if err != nil {
		return out, false, err
	}
	names, err := f.Readdirnames(len(intrusionStartupArchiveRoots) + 2)
	f.Close()
	if err != nil && !errors.Is(err, io.EOF) || len(names) > len(intrusionStartupArchiveRoots)+1 {
		return out, false, errors.New("启动退役原目录库存超限")
	}
	if len(names) == 0 {
		return out, false, nil
	}
	for _, name := range names {
		if name != intrusionStartupRetirementIntentLeaf && !slices.Contains(intrusionStartupArchiveRoots[:], name) {
			return out, false, errors.New("启动退役目录含未知对象")
		}
	}
	raw, pin, err := intrusionStartupReadRestartRecord(retired, intrusionStartupRetirementIntentLeaf, 8192)
	if err != nil || !pin.Exists || !intrusionStartupRestartCanonical(raw, &out) || out.Format != 1 ||
		out.ID != g.ID || out.Attempt != g.Attempt || out.GuardSHA256 != hardeningJournalDigest(guard) {
		return out, false, errors.Join(errors.New("启动退役缺同一原任务的完整意图"), err)
	}
	return out, true, nil
}

// Progress is the ordered prefix of proven original trees at their private
// destinations. Presence at both or neither name is an error, never progress.
func intrusionStartupRetirementLocations(active, retired *os.Root) (roots [3]*os.Root, moved int, err error) {
	for i, name := range intrusionStartupArchiveRoots {
		_, sourceErr := active.Lstat(name)
		_, destErr := retired.Lstat(name)
		switch {
		case sourceErr == nil && errors.Is(destErr, os.ErrNotExist):
			roots[i] = active
		case errors.Is(sourceErr, os.ErrNotExist) && destErr == nil && moved == i:
			roots[i] = retired
			moved++
		default:
			return roots, moved, errors.New("启动退役原目录位置冲突、缺失或顺序不符")
		}
	}
	return roots, moved, nil
}

func matchIntrusionStartupRetirement(ctx context.Context, want intrusionStartupArchive, roots [3]*os.Root, moved int) error {
	actual := want
	actual.Entries, actual.Files = nil, map[string][]byte{}
	if err := actual.captureLocations(ctx, roots); err != nil {
		return err
	}
	if len(actual.Entries) != len(want.Entries) || !reflect.DeepEqual(actual.Files, want.Files) {
		return errors.New("启动退役目录内容与原归档不符")
	}
	for i, entry := range actual.Entries {
		original := want.Entries[i]
		if entry.Label == original.Label && slices.Contains(intrusionStartupArchiveRoots[:moved], entry.Label) {
			// rename updates the moved directory's ctime. Every descendant
			// and every other metadata field must retain its archived value.
			entry.Changed = original.Changed
		}
		if entry != original {
			return errors.New("启动退役目录inode或原归档元数据不符")
		}
	}
	return nil
}

func moveIntrusionStartupLedgers(ctx context.Context, active, retired *os.Root, want intrusionStartupArchive, check func(context.Context) error) error {
	from, err := active.Open(".")
	if err != nil {
		return err
	}
	defer from.Close()
	to, err := retired.Open(".")
	if err != nil {
		return err
	}
	defer to.Close()
	for {
		roots, moved, err := intrusionStartupRetirementLocations(active, retired)
		if err != nil {
			return err
		}
		if err = matchIntrusionStartupRetirement(ctx, want, roots, moved); err != nil {
			return err
		}
		if err = check(ctx); err != nil {
			return err
		}
		// Also sync a rename observed after a previous process disappeared.
		if err = to.Sync(); err != nil {
			return err
		}
		if err = from.Sync(); err != nil {
			return err
		}
		if moved == len(intrusionStartupArchiveRoots) {
			return nil
		}
		name := intrusionStartupArchiveRoots[moved]
		if err = ctx.Err(); err != nil {
			return err
		}
		if err = unix.Renameat2(int(from.Fd()), name, int(to.Fd()), name, unix.RENAME_NOREPLACE); err != nil {
			return err
		}
	}
}

func (s *Service) retireIntrusionStartupArchive(ctx context.Context, lock *os.File, g intrusionBackendGuard, guard []byte, verified intrusionStartupVerifiedArchive) error {
	root, err := s.intrusionJournalRoot()
	if err != nil {
		return err
	}
	defer root.Close()
	retired, err := intrusionStartupRetirementRoot(root, g, true)
	if err != nil {
		return err
	}
	defer retired.Close()
	archive, _, err := intrusionBackendOpenPrivate(root, intrusionStartupArchiveDirectory, false)
	if err != nil {
		return err
	}
	defer archive.Close()
	want := intrusionStartupRetirementIntent{1, g.ID, g.Attempt, hardeningJournalDigest(guard), verified.pin}
	check := func(ctx context.Context) error {
		if err := s.intrusionStartupNoBackendDispatch(lock, g, guard); err != nil {
			return err
		}
		_, pin, err := intrusionRejoinRead(archive, want.Archive.Label, want.Archive.Label, intrusionStartupArchiveBytes)
		if err != nil || pin != want.Archive {
			return errors.Join(errors.New("启动退役时原归档改变"), err)
		}
		for path, opened := range map[string]*os.Root{
			intrusionStartupArchiveDirectory:                                          archive,
			intrusionStartupRetiredDirectory + "/" + intrusionBackendOperationName(g): retired,
		} {
			info, err := opened.Stat(".")
			visible, visibleErr := root.Lstat(path)
			if err != nil || visibleErr != nil || !hardeningJournalDirectoryInfo(visible) || !os.SameFile(info, visible) {
				return errors.New("启动退役命名身份改变")
			}
		}
		if !s.intrusionManifestAnchorCurrent(root) {
			return errors.New("启动退役根目录改变")
		}
		return ctx.Err()
	}
	have, exists, err := readIntrusionStartupRetirementIntent(retired, g, guard)
	if err != nil {
		return err
	}
	if !exists {
		raw, err := json.Marshal(want)
		if err != nil {
			return err
		}
		beforeFirstMove := func(ctx context.Context) error {
			roots, moved, err := intrusionStartupRetirementLocations(root, retired)
			if err != nil || moved != 0 {
				return errors.Join(errors.New("缺原意图时不能接管已移动的启动目录"), err)
			}
			if err = matchIntrusionStartupRetirement(ctx, verified.image, roots, moved); err != nil {
				return err
			}
			return check(ctx)
		}
		if err = linkIntrusionStartupRecord(ctx, retired, intrusionStartupRetirementIntentLeaf, append(raw, '\n'), beforeFirstMove); err != nil {
			return err
		}
		have, exists, err = readIntrusionStartupRetirementIntent(retired, g, guard)
	}
	if err != nil || !exists || have != want {
		return errors.Join(errors.New("启动退役原意图与当前归档不符"), err)
	}
	return moveIntrusionStartupLedgers(ctx, root, retired, verified.image, func(ctx context.Context) error {
		current, exists, err := readIntrusionStartupRetirementIntent(retired, g, guard)
		if err != nil || !exists || current != want {
			return errors.Join(errors.New("启动退役意图改变"), err)
		}
		return check(ctx)
	})
}
