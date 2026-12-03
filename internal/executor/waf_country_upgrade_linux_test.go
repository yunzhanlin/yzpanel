//go:build linux

package executor

import (
	"bytes"
	"encoding/json"
	"os"
	"testing"

	"local/panel/internal/core"
)

func TestWAFVerified252CountryUpgradePreservesPolicyAndCreatesTransactionalInstanceOnly(t *testing.T) {
	s, cfg := wafLegacyVersionFixture(t, "2.5.2", func(c *core.WAFConfig) {
		rotation := core.DefaultWAFBodyLogRotation()
		rotation.Enabled, rotation.RotateMiB, rotation.MaxAgeMinutes = false, 7, 23
		c.BodyLogRotation = &rotation
	})
	before, err := s.readSoftwareManifest("nginx-waf")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(s.wafCountryInstancePath()); !os.IsNotExist(err) {
		t.Fatal("legacy fixture invented a country instance", err)
	}
	if err := applyWAFMetadataUpgradeFixture(t, s); err != nil {
		t.Fatal(err)
	}
	after, err := s.readSoftwareManifest("nginx-waf")
	if err != nil || after.Version != core.WAFCountryDataVersion || after.InstalledAt != before.InstalledAt {
		t.Fatal("upgrade identity lost", err)
	}
	actual, err := core.DecodeWAFConfig(after.Settings)
	cfg.Policy.Revision++
	want, _ := json.Marshal(cfg)
	got, _ := json.Marshal(actual)
	if err != nil || !bytes.Equal(want, got) || actual.Country != nil {
		t.Fatal("upgrade changed policy or enabled country rules", err)
	}
	raw, err := os.ReadFile(s.wafCountryInstancePath())
	if err != nil {
		t.Fatal(err)
	}
	instance, err := decodeWAFCountryInstance(raw)
	if err != nil || instance.App != "nginx-waf" || !core.ValidID(instance.ID) {
		t.Fatal("transactional country installation identity missing", err)
	}
	changes, err := s.planWAFConfiguration(actual, false)
	if err != nil || len(changes) != 0 {
		t.Fatal("committed version cannot be independently re-planned", changes, err)
	}
	if _, err := os.Lstat(s.systemPath(wafCountryDataRoot)); !os.IsNotExist(err) {
		t.Fatal("version upgrade downloaded or adopted country data", err)
	}
	if _, err := os.Lstat(s.moduleDir("nginx-waf")); !os.IsNotExist(err) {
		t.Fatal("version upgrade prepared a network account implicitly", err)
	}
}

func TestWAFSoftwareCountryIdentityRequiredAndCurrentGuardImmutable(t *testing.T) {
	s, _ := wafLegacyVersionFixture(t, "2.5.2")
	before, err := s.readSoftwareManifest("nginx-waf")
	if err != nil {
		t.Fatal(err)
	}
	request := core.WAFUpgradeRequest{JobID: core.ID(), AttemptID: core.ID(), Version: core.WAFVersion}
	fresh, err := s.planWAFSoftwareUpgrade(request, before, "nginx-system", wafEngineBuildRecord{})
	if err != nil {
		t.Fatal("valid combined country plan", err)
	}
	for _, mode := range []string{"missing", "public", "foreign-owner", "invalid-group", "adopt-existing", "unknown-json"} {
		t.Run(mode, func(t *testing.T) {
			raw, _ := json.Marshal(fresh)
			var changed nginxGuard
			if err := json.Unmarshal(raw, &changed); err != nil {
				t.Fatal(err)
			}
			found := false
			for i := range changed.WAF.Files.Changes {
				member := &changed.WAF.Files.Changes[i]
				if member.Path != s.wafCountryInstancePath() {
					continue
				}
				found = true
				switch mode {
				case "missing":
					delete(changed.WAF.Files.Digests, member.Path+":old")
					delete(changed.WAF.Files.Digests, member.Path+":next")
					changed.WAF.Files.Changes = append(changed.WAF.Files.Changes[:i], changed.WAF.Files.Changes[i+1:]...)
				case "public":
					member.NextMode = 0644
				case "foreign-owner":
					member.NextOwner.UID = 33
				case "invalid-group":
					member.NextOwner.GID = ^uint32(0)
				case "adopt-existing":
					member.OldExists = true
					member.OldMode = 0600
					owner := *member.NextOwner
					member.OldOwner = &owner
					member.OldData = bytes.Clone(member.NextData)
				case "unknown-json":
					member.NextData = append(member.NextData, []byte("{}")...)
				}
				break
			}
			if !found {
				t.Fatal("fixed country member absent")
			}
			for _, member := range changed.WAF.Files.Changes {
				changed.WAF.Files.Digests[member.Path+":old"] = core.Hash(string(member.OldData))
				changed.WAF.Files.Digests[member.Path+":next"] = core.Hash(string(member.NextData))
			}
			if err := validateNginxGuard(s, changed); err == nil {
				t.Fatal("changed country authority accepted", mode)
			}
		})
	}
	if err := applyWAFMetadataUpgradeFixture(t, s); err != nil {
		t.Fatal(err)
	}
	current, err := s.readSoftwareManifest("nginx-waf")
	if err != nil {
		t.Fatal(err)
	}
	request.JobID, request.AttemptID, request.VerifyOnly = core.ID(), core.ID(), true
	noop, err := s.planWAFSoftwareUpgrade(request, current, "nginx-system", wafEngineBuildRecord{})
	if err != nil {
		t.Fatal("current no-op guard", err)
	}
	original, err := os.ReadFile(s.wafCountryInstancePath())
	if err != nil {
		t.Fatal(err)
	}
	for i := range noop.WAF.Files.Changes {
		member := &noop.WAF.Files.Changes[i]
		if member.Path != s.wafCountryInstancePath() {
			continue
		}
		instance, err := decodeWAFCountryInstance(member.NextData)
		if err != nil {
			t.Fatal(err)
		}
		instance.ID = core.ID()
		member.NextData, err = countryCacheJSON(instance)
		if err != nil {
			t.Fatal(err)
		}
		noop.WAF.Files.Digests[member.Path+":next"] = core.Hash(string(member.NextData))
	}
	if err := validateNginxGuard(s, noop); err == nil {
		t.Fatal("current instance replacement accepted")
	}
	actual, err := os.ReadFile(s.wafCountryInstancePath())
	if err != nil || !bytes.Equal(original, actual) {
		t.Fatal("read-only guard validation changed installed instance", err)
	}
}
