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
	"sort"

	"golang.org/x/sys/unix"
)

// Ancestors are inert, already recovered snapshots. The new authenticated
// envelope binds their old policy and manifest as evidence, never as live config.
// Host paths, parent/inode receipts and old recovery capabilities are not exported.
type wafNativeLogAncestor struct {
	ID             string             `json:"id"`
	Report         WAFNativeLogReport `json:"report"`
	SourcePolicy   []byte             `json:"source_policy"`
	SourceManifest []byte             `json:"source_manifest"`
	sourceIdentity recoveryWAFDirectory
}

type nativeLogLogicalGroup struct {
	prefix   string
	raw      []byte
	manifest wafNativeLogManifest
	report   WAFNativeLogReport
	v        verifiedSystemBundle
}

func nativeLogUnrestored(r WAFNativeLogReport) WAFNativeLogReport {
	r.HistoryRestored = false
	return r
}

func decodeNativeLogEnvelope(raw []byte, v verifiedSystemBundle) (wafNativeLogManifest, WAFNativeLogReport, []nativeLogLogicalGroup, error) {
	var m wafNativeLogManifest
	var r WAFNativeLogReport
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if len(raw) > wafNativeLogChainManifestMax || validateWAFRotationJSONShape(raw) != nil || d.Decode(&m) != nil || d.Decode(new(any)) != io.EOF {
		return m, r, nil, errors.New("native log envelope is not bounded strict metadata")
	}
	if m.Format == wafNativeLogFormat {
		m, r, err := decodeWAFNativeLogManifest(raw, v)
		return m, r, []nativeLogLogicalGroup{{raw: raw, manifest: m, report: r, v: v}}, err
	}
	if m.Format != wafNativeLogChainFormat || len(m.Recovered) < 1 || len(m.Recovered) >= wafRecoveredLogLimit {
		return m, r, nil, errors.New("native log chain format or group count invalid")
	}
	primary := m
	primary.Format = wafNativeLogFormat
	primary.Recovered = nil
	primaryRaw, err := json.Marshal(primary)
	if err != nil {
		return m, r, nil, err
	}
	primary, pr, err := decodeWAFNativeLogManifest(primaryRaw, v)
	if err != nil {
		return m, r, nil, err
	}
	groups := []nativeLogLogicalGroup{{prefix: "primary/", raw: primaryRaw, manifest: primary, report: pr, v: v}}
	r = pr
	r.Format = wafNativeLogChainFormat
	r.ManifestSHA256 = wafNativeBackupDigest(raw)
	previous := ""
	for _, ancestor := range m.Recovered {
		if !wafLogDigestValid(ancestor.ID) || ancestor.ID <= previous || len(ancestor.SourcePolicy) > 128<<10 || len(ancestor.SourceManifest) > wafNativeLogManifestMax {
			return m, r, nil, errors.New("native log ancestor identity/order/metadata invalid")
		}
		previous = ancestor.ID
		av := verifiedSystemBundle{digest: ancestor.Report.ControlSHA256, files: map[string][]byte{"etc/panel/security-apps/nginx-waf.json": ancestor.SourcePolicy}}
		am, ar, e := decodeWAFNativeLogManifest(ancestor.SourceManifest, av)
		if e != nil || !wafLogDigestValid(ar.ControlSHA256) {
			return m, r, nil, errors.New("native log ancestor policy or manifest invalid")
		}
		expected := ar
		expected.CipherSHA256 = ancestor.ID
		expected.CipherBytes = ancestor.Report.CipherBytes
		// A carried logical group retains its original carrier ID, not a fabricated
		// cipher for the plaintext copy. All other summary fields must be exact.
		if expected.CipherBytes < 1 || expected.CipherBytes > wafNativeLogCipherMax || ancestor.Report != expected {
			return m, r, nil, errors.New("native log ancestor report differs from its immutable source")
		}
		if ar.PlainBytes > wafNativeLogChainPlainMax-r.PlainBytes {
			return m, r, nil, errors.New("native log chain shared byte capacity exceeded")
		}
		r.RecoveredGroups++
		r.RecoveredSnapshots += len(am.Members)
		r.RecoveredPlainBytes += ar.PlainBytes
		r.PlainBytes += ar.PlainBytes
		groups = append(groups, nativeLogLogicalGroup{prefix: "recovered/" + ancestor.ID + "/", raw: ancestor.SourceManifest, manifest: am, report: expected, v: av})
	}
	return m, r, groups, nil
}

func (s *Service) captureRecoveredNativeLogs(ctx context.Context) ([]wafNativeLogAncestor, error) {
	groups, err := s.recoveredNativeLogGroups(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]wafNativeLogAncestor, 0, len(groups))
	for _, g := range groups {
		root, j, _, e := s.readRecoveredNativeLogGroup(ctx, g.ID, true)
		if e != nil {
			return nil, e
		}
		root.Close()
		out = append(out, wafNativeLogAncestor{ID: g.ID, Report: nativeLogUnrestored(j.Report), SourcePolicy: j.SourcePolicy, SourceManifest: j.SourceManifest, sourceIdentity: j.StageIdentity})
	}
	// Stable order is by immutable ID rather than wall-clock capture order.
	sortNativeLogAncestors(out)
	return out, nil
}

func sortNativeLogAncestors(a []wafNativeLogAncestor) {
	sort.Slice(a, func(i, j int) bool { return a[i].ID < a[j].ID })
}

func copyRecoveredNativeLog(ctx context.Context, root *os.Root, entry wafNativeLogMember, dst io.Writer) error {
	f, err := openRootPathNoLinks(root, entry.Path, os.O_RDONLY|unix.O_NONBLOCK, 0)
	if err != nil {
		return err
	}
	defer f.Close()
	return nativeLogCopyAt(ctx, f, dst, entry, func(st *unix.Stat_t) error {
		named, e := openRootPathNoLinks(root, entry.Path, os.O_RDONLY|unix.O_NONBLOCK, 0)
		if e != nil {
			return e
		}
		defer named.Close()
		return unix.Fstat(int(named.Fd()), st)
	})
}

// The immutable envelope stays outside the logical groups moved by publication.
// Re-read it even after a partial publish; original stage/parent identities are
// held by each child journal rather than accepting an existing matching folder.
func readNativeLogChainStage(stage string, v verifiedSystemBundle, r WAFNativeLogReport) ([]nativeLogLogicalGroup, error) {
	d, err := nativeRecoveryDirectory(stage, 0700)
	if err != nil {
		return nil, err
	}
	defer d.Close()
	root, err := os.OpenRoot(stage)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	raw, err := readNativeLogStageBytes(root, "manifest.json", wafNativeLogChainManifestMax)
	if err != nil {
		return nil, err
	}
	_, actual, groups, err := decodeNativeLogEnvelope(raw, v)
	actual.CipherBytes = r.CipherBytes
	actual.CipherSHA256 = r.CipherSHA256
	if err != nil || actual != r || r.Format != wafNativeLogChainFormat {
		return nil, errors.New("native log chain stage differs from authenticated component")
	}
	groups[0].report.CipherBytes = r.CipherBytes
	groups[0].report.CipherSHA256 = r.CipherSHA256
	return groups, nil
}

func nativeLogChainWork(work string, g nativeLogLogicalGroup) string {
	return filepath.Join(work, "groups", g.report.CipherSHA256)
}
