package core

import (
	"encoding/json"
	"reflect"
	"testing"
)

func apacheArchiveFreezeFixture(t *testing.T) (*Store, Job, ApplyRequest, Site) {
	t.Helper()
	s := testStore(t)
	var sites []Site
	for _, slug := range []string{"apache-archive-target", "current-apache-peer"} {
		if _, err := s.CreateSite(slug, slug, ID(), "admin"); err != nil {
			t.Fatal(err)
		}
		j, err := s.NextJob()
		if err != nil {
			t.Fatal(err)
		}
		if err = s.Finish(j, "running", "", nil); err != nil {
			t.Fatal(err)
		}
		site, err := s.Site(j.SiteID)
		if err != nil {
			t.Fatal(err)
		}
		site.Settings.WebServer = "apache"
		data, _ := json.Marshal(site.Settings)
		if _, err = s.DB.Exec(`UPDATE sites SET settings_json=? WHERE id=?`, string(data), site.ID); err != nil {
			t.Fatal(err)
		}
		sites = append(sites, site)
	}
	j := Job{ID: ID(), SiteID: sites[0].ID, Kind: "archive_site"}
	payload, _ := json.Marshal(JobPayload{ArchiveDomain: sites[0].Domain, PreviousStatus: sites[0].Status})
	j.Payload = string(payload)
	if _, err := s.DB.Exec(`INSERT INTO jobs(id,site_id,kind,state,idempotency_key,created_at,updated_at,payload) VALUES(?,?,'archive_site','running',?,?,?,?)`, j.ID, j.SiteID, ID(), Now(), Now(), j.Payload); err != nil {
		t.Fatal(err)
	}
	return s, j, ApplyRequest{Operation: "archive", Site: sites[0], Enabled: true, JobID: j.ID}, sites[1]
}

func TestApacheArchiveFreezesCurrentPeersOnceInPersistentRequest(t *testing.T) {
	s, j, in, peer := apacheArchiveFreezeFixture(t)
	saved, err := s.freezeSiteApply(j, in)
	if err != nil || len(saved.Sites) != 2 {
		t.Fatal(saved, err)
	}
	peer.Settings.Domains = []string{"latest-peer-alias.localhost"}
	peer.Settings.IndexFiles = []string{"updated-peer.html"}
	data, _ := json.Marshal(peer.Settings)
	if _, err = s.DB.Exec(`UPDATE sites SET settings_json=?,settings_revision=settings_revision+1 WHERE id=?`, string(data), peer.ID); err != nil {
		t.Fatal(err)
	}
	replayed, err := s.freezeSiteApply(j, in)
	if err != nil || !reflect.DeepEqual(replayed, saved) {
		t.Fatal("restart changed frozen peers", err)
	}
	loaded, err := s.frozenSiteApply(j.ID)
	if err != nil || !reflect.DeepEqual(loaded, saved) {
		t.Fatal("saved request lost exact peer set", err)
	}
}

func TestApacheArchiveFreezeRejectsPendingPeerAndChangedTargetWithoutWriting(t *testing.T) {
	for _, fault := range []string{"peer-job", "peer-status", "target-settings", "target-intent"} {
		t.Run(fault, func(t *testing.T) {
			s, j, in, peer := apacheArchiveFreezeFixture(t)
			switch fault {
			case "peer-job":
				if _, err := s.QueueSiteAction(peer.ID, "disable_site", "admin"); err != nil {
					t.Fatal(err)
				}
			case "peer-status":
				if _, err := s.DB.Exec(`UPDATE sites SET status='needs_attention' WHERE id=?`, peer.ID); err != nil {
					t.Fatal(err)
				}
			case "target-settings":
				if _, err := s.DB.Exec(`UPDATE sites SET settings_revision=settings_revision+1 WHERE id=?`, in.Site.ID); err != nil {
					t.Fatal(err)
				}
			case "target-intent":
				in.Enabled = false
			}
			if _, err := s.freezeSiteApply(j, in); err == nil {
				t.Fatal("unstable full set frozen")
			}
			var actual string
			if err := s.DB.QueryRow(`SELECT payload FROM jobs WHERE id=?`, j.ID).Scan(&actual); err != nil {
				t.Fatal(err)
			}
			if actual != j.Payload {
				t.Fatal("failed peer freeze changed persistent request")
			}
		})
	}
}
