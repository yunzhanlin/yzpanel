//go:build linux

package executor

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"local/panel/internal/core"
	"local/panel/internal/loadbalancestream"
)

func TestLoadBalanceStreamRetainedIntentStillBindsOriginalSeed(t *testing.T) {
	seedRaw, _ := streamInstallationJournalNativeSeed(t, "update")
	seed, err := loadbalancestream.DecodeInstallationSeed(seedRaw)
	if err != nil {
		t.Fatal(err)
	}
	grant := core.LoadBalanceStreamInstallAuthority{JobID: seed.JobID, ActorID: seed.ActorID, ManifestSHA256: seed.ManifestSHA256}
	intent := loadBalanceStreamAccountIntent{1, loadbalancestream.ServiceAccount, seed.Nonce, seed.JobID, seed.ActorID, seed.EmptyConfigurationSHA, seed.ManifestSHA256}
	if !loadBalanceStreamRetainedIntentMatches(loadBalanceStreamAccountBytes(intent), seedRaw, grant) {
		t.Fatal("original intent and seed refused")
	}
	for _, changed := range []func(*loadBalanceStreamAccountIntent){
		func(v *loadBalanceStreamAccountIntent) { v.JobID = core.ID() },
		func(v *loadBalanceStreamAccountIntent) { v.ActorID = core.ID() },
		func(v *loadBalanceStreamAccountIntent) { v.Nonce = core.ID() },
		func(v *loadBalanceStreamAccountIntent) { v.ConfigurationSHA = core.Hash("other configuration") },
		func(v *loadBalanceStreamAccountIntent) { v.ManifestSHA = core.Hash("other manifest") },
	} {
		v := intent
		changed(&v)
		if loadBalanceStreamRetainedIntentMatches(loadBalanceStreamAccountBytes(v), seedRaw, grant) {
			t.Fatal("foreign intent accepted")
		}
	}
}

func TestLoadBalanceStreamRetainedIntentArchivePreservesPrivateInode(t *testing.T) {
	for _, scenario := range []string{"complete", "revoked", "nss-present", "receipt", "receipt-appears", "changed-intent", "collision", "foreign-archive"} {
		t.Run(scenario, func(t *testing.T) {
			fixture := streamAccountNativeFixture(t)
			parent := filepath.Join(fixture, strings.TrimPrefix(filepath.Dir(loadBalanceStreamAccountStorePath), "/"))
			must := func(err error) {
				t.Helper()
				if err != nil {
					t.Fatal(err)
				}
			}
			must(os.MkdirAll(parent, 0750))
			source := filepath.Join(parent, filepath.Base(loadBalanceStreamAccountStorePath))
			archive := filepath.Join(parent, filepath.Base(loadBalanceStreamRetainedAccountsRoot))
			intent, _ := streamAccountFixture()
			jobArchive := filepath.Join(archive, intent.JobID)
			name := filepath.Join(source, "account-intent.json")
			raw := loadBalanceStreamAccountBytes(intent)
			must(os.Mkdir(source, 0700))
			must(os.Chown(source, 0, 0))
			must(os.WriteFile(name, raw, 0600))
			must(os.Chown(name, 0, 0))
			beforeDir, err := os.Lstat(source)
			must(err)
			beforeIntent, err := os.Lstat(name)
			must(err)
			receipt := filepath.Join(source, "account.json")
			switch scenario {
			case "receipt":
				must(os.WriteFile(receipt, []byte("original completed receipt"), 0600))
			case "collision":
				must(os.MkdirAll(jobArchive, 0700))
				must(os.Chown(archive, 0, 0))
				must(os.Chown(jobArchive, 0, 0))
				must(os.WriteFile(filepath.Join(jobArchive, "sentinel"), []byte("existing"), 0600))
			case "foreign-archive":
				must(os.Symlink(source, archive))
			}
			authorized := func(context.Context) error { return nil }
			if scenario == "revoked" {
				authorized = func(context.Context) error { return errLoadBalanceStreamAccount }
			}
			absent := func(context.Context) error {
				switch scenario {
				case "nss-present":
					return errLoadBalanceStreamAccount
				case "receipt-appears":
					must(os.WriteFile(receipt, []byte("completed during check"), 0600))
				case "changed-intent":
					must(os.Rename(name, filepath.Join(parent, "retained-original")))
					must(os.WriteFile(name, raw, 0600))
				}
				return nil
			}
			witness := loadBalanceStreamRetainedIntent{job: intent.JobID, directory: beforeDir, intent: beforeIntent}
			err = retireLoadBalanceStreamAccountIntent(context.Background(), parent, witness, authorized, absent)
			if (err == nil) != (scenario == "complete") {
				t.Fatalf("unexpected archive result: %v", err)
			}
			if scenario != "complete" {
				if _, err := os.Lstat(source); err != nil {
					t.Fatal("original store removed after refusal", err)
				}
				if scenario == "collision" {
					data, err := os.ReadFile(filepath.Join(jobArchive, "sentinel"))
					if err != nil || string(data) != "existing" {
						t.Fatal("existing history overwritten", err)
					}
				}
				return
			}
			if _, err := os.Lstat(source); !os.IsNotExist(err) {
				t.Fatal("active store retained after confirmed archive", err)
			}
			parentInfo, err := os.Lstat(archive)
			must(err)
			if !memcachedUnixAdminDirectoryInfo(parentInfo) {
				t.Fatal("archive root did not use root ownership")
			}
			st, err := os.Lstat(jobArchive)
			must(err)
			retained := filepath.Join(jobArchive, "account-intent.json")
			f, err := os.Lstat(retained)
			must(err)
			data, err := os.ReadFile(retained)
			must(err)
			if st.Mode().Perm() != 0700 || f.Mode().Perm() != 0600 ||
				!os.SameFile(st, beforeDir) || !os.SameFile(f, beforeIntent) || !bytes.Equal(data, raw) {
				t.Fatal("original evidence changed during archive")
			}
			reader := &programQueueReader{ctx: context.Background(), root: fixture}
			records, err := streamUpgradeInventory(reader, loadBalanceStreamRetainedAccountsRoot, true, 0)
			defer streamUpgradeClearInventory(records)
			if err != nil || len(records) != 1 || len(records[intent.JobID]) != 1 ||
				!bytes.Equal(records[intent.JobID]["account-intent.json"], raw) || reader.unchanged() != nil {
				t.Fatal("archived original could not resume read-only inventory", err)
			}
			must(os.WriteFile(filepath.Join(jobArchive, "account.json"), []byte("foreign receipt"), 0600))
			if _, err := streamUpgradeInventory(reader, loadBalanceStreamRetainedAccountsRoot, true, 0); err == nil {
				t.Fatal("archive accepted an ownership receipt")
			}
		})
	}
}
