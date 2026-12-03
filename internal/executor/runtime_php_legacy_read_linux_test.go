//go:build linux

package executor

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"local/panel/internal/core"
	"local/panel/internal/runtimecatalog"
)

func legacyPHPFixtureManifest(m RuntimeManifest) RuntimeManifest {
	m.Release.Source = "PHP 官方安全补丁 · 2026-10-21 · CVE-2026-109618 / CVE-2026-109619 · 官方 SHA-256 核对"
	m.CompilerCollection = ""
	spec, _ := runtimeMagicSpecification(m.Release.ID)
	m.BuildTransforms = []RuntimeBuildTransform{{runtimeMagicTransformID, runtimeMagicPath, runtimeMagicUpstreamCommit, spec.inputSHA, spec.outputSHA, spec.dataSHA, spec.dataBytes}}
	m.CompilerPolicy = &RuntimeCompilerPolicy{runtimePHPCompilerGCID, m.Release.ID, m.Release.SHA256, runtimePHPCompilerGCFlags}
	return m
}

func TestLegacyPHPReleaseIdentityOnlyMatchesFourExactHistoricalRecords(t *testing.T) {
	for _, id := range []string{"php-8.2.35", "php-8.3.36", "php-8.4.27", "php-8.5.12"} {
		r, _ := runtimecatalog.Find(id)
		old := r
		old.Source = "PHP 官方安全补丁 · 2026-10-21 · CVE-2026-109618 / CVE-2026-109619 · 官方 SHA-256 核对"
		if !reviewedLegacyPHPRelease(old, r) || reviewedLegacyPHPRelease(r, r) {
			t.Fatal(id)
		}
		for _, field := range []string{"id", "family", "version", "series", "channel", "url", "sha", "description"} {
			changed := old
			switch field {
			case "id":
				changed.ID += "-other"
			case "family":
				changed.Family = "apache"
			case "version":
				changed.Version += "0"
			case "series":
				changed.Series = "8.1"
			case "channel":
				changed.Channel = "other"
			case "url":
				changed.URL += "?override=1"
			case "sha":
				changed.SHA256 = strings.Repeat("0", 64)
			case "description":
				changed.Source += " "
			}
			if reviewedLegacyPHPRelease(changed, r) {
				t.Fatal("borrowed historical identity", id, field)
			}
		}
		if validateRuntimeCompilerCollection(r, "") == nil {
			t.Fatal("new build contract was relaxed", id)
		}
	}
}

func TestLegacyPHPReaderRetainsOriginalBytesAndNeverGrantsNewCompilerWitness(t *testing.T) {
	for _, mutation := range []string{"none", "missing-seal", "seal-digest", "seal-source", "seal-job", "compiler-contract", "gc-policy", "transform", "source", "cli-bytes", "fpm-link", "publisher-failed", "publisher-noop", "publisher-link", "manifest-extra", "cancelled"} {
		t.Run(mutation, func(t *testing.T) {
			prefix, recordPath, _, publisher, m := runtimePublisherTreeFixture(t)
			r := m.Release
			m = legacyPHPFixtureManifest(m)
			switch mutation {
			case "missing-seal":
				m.Publication = nil
			case "seal-digest":
				m.Publication.Artifacts["bin/php"] = RuntimePHPArtifact{4096, strings.Repeat("0", 64)}
			case "seal-source":
				m.Publication.SourceSHA256 = strings.Repeat("0", 64)
			case "seal-job":
				m.Publication.JobID = strings.Repeat("a", 32)
			case "compiler-contract":
				m.CompilerCollection = nativeCompilerCollectionContract
			case "gc-policy":
				m.CompilerPolicy.CFLAGS = "-O0"
			case "transform":
				m.BuildTransforms[0].DataBytes++
			case "source":
				m.Release.Source += " "
			}
			original, _ := json.MarshalIndent(m, "", "  ")
			if mutation == "manifest-extra" {
				original = append(original, []byte(" \n")...)
			}
			manifestPath := filepath.Join(prefix, ".panel-runtime.json")
			if err := os.WriteFile(manifestPath, original, 0644); err != nil {
				t.Fatal(err)
			}
			if mutation == "cli-bytes" {
				f, err := os.OpenFile(filepath.Join(prefix, "bin/php"), os.O_WRONLY, 0)
				if err != nil {
					t.Fatal(err)
				}
				_, err = f.WriteAt([]byte("changed"), 128)
				f.Close()
				if err != nil {
					t.Fatal(err)
				}
			}
			if mutation == "fpm-link" {
				p := filepath.Join(prefix, "sbin/php-fpm")
				if err := os.Rename(p, p+".retained"); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(p+".retained", p); err != nil {
					t.Fatal(err)
				}
			}
			if mutation == "publisher-failed" || mutation == "publisher-noop" {
				if mutation == "publisher-failed" {
					publisher.State = "failed"
				} else {
					publisher.Steps = nil
				}
				raw, _ := json.Marshal(publisher)
				if err := os.WriteFile(filepath.Join(recordPath, publisher.JobID+".json"), raw, 0600); err != nil {
					t.Fatal(err)
				}
			}
			if mutation == "publisher-link" {
				p := filepath.Join(recordPath, publisher.JobID+".json")
				if err := os.Rename(p, p+".retained"); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(p+".retained", p); err != nil {
					t.Fatal(err)
				}
			}
			info, err := os.Lstat(prefix)
			if err != nil {
				t.Fatal(err)
			}
			records, err := os.OpenRoot(recordPath)
			if err != nil {
				t.Fatal(err)
			}
			defer records.Close()
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			if mutation == "cancelled" {
				cancel()
			}
			err = verifyLegacyPHPRuntimeTree(ctx, r, m, original, prefix, []programQueueSnapshot{{path: prefix, info: info}}, records)
			if (mutation == "none") != (err == nil) {
				t.Fatal(mutation, err)
			}
			after, e := os.ReadFile(manifestPath)
			if e != nil || !bytes.Equal(original, after) || m.Architecture != runtime.GOARCH {
				t.Fatal("original metadata changed", e)
			}
			if mutation == "none" && m.CompilerCollection != "" {
				t.Fatal("invented new compiler witness")
			}
		})
	}
}

func TestLegacyPHPRuntimeActualReadOnlyInstallation(t *testing.T) {
	if os.Getenv("PANEL_QA_LEGACY_PHP_READ") != "1" {
		t.Skip("explicit existing native PHP installation required; no installation claim")
	}
	if os.Geteuid() != 0 {
		t.Fatal("Root read-only qualification required")
	}
	r, _ := runtimecatalog.Find("php-8.2.35")
	p := filepath.Join(r.Prefix(), ".panel-runtime.json")
	before, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	m, err := LoadRuntime(r.ID)
	if err != nil {
		t.Fatal(err)
	}
	if !reviewedLegacyPHPRelease(m.Release, r) || m.CompilerCollection != "" {
		t.Fatal("not the genuine retained old contract")
	}
	if err := verifyRuntimeVersion(t.Context(), r); err != nil {
		t.Fatal(err)
	}
	after, err := os.ReadFile(p)
	if err != nil || !bytes.Equal(before, after) {
		t.Fatal("old installation metadata changed", err)
	}
	t.Log("actual old Root publication, original private successful job, CLI/FPM artifact digests and native PHP version verified without metadata writes or compiler-contract promotion")
}

func TestLegacyPHPDownloadProgressIsAnExactHistoricalSequence(t *testing.T) {
	original := runtimePublisherStepsFixture()
	steps := append([]core.Step{}, original[:2]...)
	steps = append(steps, core.Step{Time: original[2].Time, Message: "正在从官方站点下载精确版本源码并校验完整性"})
	steps = append(steps, original[2:]...)
	if !legacyPHPPublisherSteps("php-8.2.35", steps) {
		t.Fatal("original complete historical sequence refused")
	}
	for i := range steps {
		changed := append([]core.Step{}, steps...)
		changed[i].Message += " altered"
		if legacyPHPPublisherSteps("php-8.2.35", changed) {
			t.Fatal("partial/changed original step accepted", i)
		}
	}
	for _, changed := range [][]core.Step{append(append([]core.Step{}, steps...), steps[2]), append(append([]core.Step{}, original...), steps[2]), append(append([]core.Step{}, steps[:2]...), steps[3:]...)} {
		// The last case is the separately recognized exact original ten-step
		// protocol. Only duplicate or misplaced progress must be refused.
		if len(changed) != len(original) && legacyPHPPublisherSteps("php-8.2.35", changed) {
			t.Fatal("duplicate or misplaced historical progress accepted")
		}
	}
	if validateRuntimeCompilerCollection(runtimecatalog.PHPSecurity20261021[0], "") == nil {
		t.Fatal("historical read weakened new compiler contract")
	}
}
