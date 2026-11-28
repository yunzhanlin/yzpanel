//go:build linux

package executor

import (
	"bytes"
	"errors"
	"path"
	"slices"
	"strings"
)

// A startup recovery preserves the original zero-dispatch backend operation,
// observer and the three retired ledgers. It never grants current authority
// based on the historical manager, bans or nftables generation.
func validateIntrusionStartupTerminalHistory(v intrusionBackendHistoryImage, id, op string, allowed map[string]bool) error {
	bad := errors.New("启动恢复历史与原归档、退役记录或终态不匹配")
	terminalName := intrusionStartupTerminals + "/" + id + ".json"
	t, g, err := intrusionStartupTerminalDecode(v.Data[terminalName], id)
	if err != nil || intrusionBackendOperationName(g) != op {
		return errors.Join(bad, err)
	}
	archiveName := intrusionStartupArchiveDirectory + "/" + t.Archive.Label
	retired := intrusionStartupRetiredDirectory + "/" + op + "/"
	intentName := retired + intrusionStartupRetirementIntentLeaf
	archivePin, intentPin := v.Pins[archiveName], v.Pins[intentName]
	archivePin.Label, intentPin.Label = t.Archive.Label, t.Intent.Label
	if archivePin != t.Archive || intentPin != t.Intent {
		return bad
	}
	var archive intrusionStartupArchive
	if !intrusionStartupRestartCanonical(v.Data[archiveName], &archive) ||
		archive.Format != 1 || archive.ID != id || archive.Attempt != g.Attempt ||
		archive.Control != g.Protection.Control || archive.GuardSHA256 != t.Pending.SHA256 ||
		len(archive.ObserverSHA256) != 3 || len(archive.Entries) > 128 {
		return bad
	}
	var intent intrusionStartupRetirementIntent
	want := intrusionStartupRetirementIntent{1, id, g.Attempt, t.Pending.SHA256, t.Archive}
	if !intrusionStartupRestartCanonical(v.Data[intentName], &intent) || intent != want {
		return bad
	}

	original := intrusionStartupTerminalOriginalPaths(op)
	for i, name := range original {
		if !v.Pins[name].Exists || v.Pins[name] != t.Original[i] {
			return bad
		}
		if i == 0 {
			if !bytes.Equal(v.Data[name], t.Guard) {
				return bad
			}
		} else if v.Pins[name].SHA256 != archive.ObserverSHA256[path.Base(name)] {
			return bad
		}
		allowed[name] = true
	}
	arm, err := intrusionBackendArmDecode(v.Data[original[1]])
	if err != nil || arm.ID != id || arm.Attempt != g.Attempt || arm.GuardSHA256 != t.Pending.SHA256 {
		return bad
	}
	if _, err = intrusionBackendObserverRecordDecode(v.Data[original[2]], arm, "fenced"); err != nil {
		return err
	}
	if _, err = intrusionBackendObserverRecordDecode(v.Data[original[3]], arm, "needs_attention"); err != nil {
		return err
	}
	for _, name := range []string{retired, intrusionBackendOperations + "/" + op + "/", intrusionBackendRecoveryDirectory + "/" + op + "/"} {
		if !v.Pins[name].Exists {
			return bad
		}
		allowed[name] = true
	}
	seen := map[string]bool{}
	files := 0
	for _, original := range archive.Entries {
		label := original.Label
		tree, _, _ := strings.Cut(label, "/")
		if !original.Exists || !slices.Contains(intrusionStartupArchiveRoots[:], tree) ||
			path.Clean(label) != label || seen[label] {
			return bad
		}
		seen[label] = true
		body, file := archive.Files[label]
		name := retired + label
		if !file {
			name += "/"
		} else {
			files++
			if !bytes.Equal(body, v.Data[name]) {
				return bad
			}
		}
		actual := v.Pins[name]
		if i := slices.Index(intrusionStartupArchiveRoots[:], label); i >= 0 {
			if file || actual != t.Retired[i] {
				return bad
			}
			actual.Changed = original.Changed
		}
		actual.Label = label
		if actual != original {
			return bad
		}
		allowed[name] = true
	}
	if files != len(archive.Files) || files == 0 {
		return bad
	}
	for _, tree := range intrusionStartupArchiveRoots {
		if !seen[tree] {
			return bad
		}
	}
	allowed[archiveName], allowed[intentName], allowed[terminalName] = true, true, true
	return nil
}
