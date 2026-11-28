package core

import (
	"encoding/json"
	"local/panel/internal/runtimecatalog"
	"reflect"
	"testing"
)

func apacheArchiveReservationPlan(t *testing.T, s *Store) SiteArchiveRestorePlan {
	t.Helper()
	p := archiveReservationFixture(t, s, "")
	p.Site.Settings.WebServer = "apache"
	p.ApacheReleaseID = runtimecatalog.Apache[0].ID
	data, _ := json.Marshal(p.Site.Settings)
	if _, err := s.DB.Exec(`UPDATE sites SET settings_json=? WHERE id=?`, string(data), p.Site.ID); err != nil {
		t.Fatal(err)
	}
	r, _ := runtimecatalog.Find(p.ApacheReleaseID)
	if err := s.RecordInstallation(r, "amd64"); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestApacheArchiveRestorePreviewRequiresInstalledPreciseRuntime(t *testing.T) {
	for _, fault := range []string{"valid", "missing-runtime", "retiring", "unknown-release", "foreign-family"} {
		t.Run(fault, func(t *testing.T) {
			s := testStore(t)
			p := apacheArchiveReservationPlan(t, s)
			switch fault {
			case "missing-runtime":
				if _, err := s.DB.Exec(`DELETE FROM runtime_installations WHERE id=?`, p.ApacheReleaseID); err != nil {
					t.Fatal(err)
				}
			case "retiring":
				if _, err := s.DB.Exec(`INSERT INTO runtime_jobs(id,target_id,kind,state,idempotency_key,created_at,updated_at) VALUES(?,?,'retire_runtime','queued',?,?,?)`, ID(), p.ApacheReleaseID, ID(), Now(), Now()); err != nil {
					t.Fatal(err)
				}
			case "unknown-release":
				p.ApacheReleaseID = "apache-unknown"
			case "foreign-family":
				p.ApacheReleaseID = runtimecatalog.PHP[0].ID
			}
			before := reservationFingerprint(t, s)
			out, err := s.SiteArchiveRestorePreview(p.Site.ID, &p, nil)
			if err != nil || out.PrerequisitesMet != (fault == "valid") {
				t.Fatal(out, err)
			}
			if before != reservationFingerprint(t, s) {
				t.Fatal("preview changed Core records")
			}
		})
	}
}

func TestApacheArchiveRestoreReservationFreezesCurrentPeerAndRelease(t *testing.T) {
	s := testStore(t)
	p := apacheArchiveReservationPlan(t, s)
	job, err := s.CreateSite("new current peer", "new-current-peer", ID(), "admin")
	if err != nil {
		t.Fatal(err)
	}
	j, err := s.NextJob()
	if err != nil || j.ID != job {
		t.Fatal(j, err)
	}
	if err = s.Finish(j, "running", "", nil); err != nil {
		t.Fatal(err)
	}
	peer, err := s.Site(j.SiteID)
	if err != nil {
		t.Fatal(err)
	}
	peer.Settings.WebServer = "apache"
	peer.Settings.IndexFiles = []string{"latest.html"}
	data, _ := json.Marshal(peer.Settings)
	if _, err = s.DB.Exec(`UPDATE sites SET settings_json=? WHERE id=?`, string(data), peer.ID); err != nil {
		t.Fatal(err)
	}
	_, in := reserveArchive(t, s, p)
	if in.ArchiveRestore.ApacheReleaseID != p.ApacheReleaseID || len(in.Sites) != 1 || !reflect.DeepEqual(in.Sites[0], peer) {
		t.Fatal("current peer or precise runtime substituted", in)
	}
}

func TestArchiveRestoreApacheWireRequiresPreciseReleaseAndCurrentPeers(t *testing.T) {
	s := testStore(t)
	p := archiveReservationFixture(t, s, "")
	_, in := reserveArchive(t, s, p)
	in.Site.Settings.WebServer = "apache"
	if ValidSiteArchiveRestoreRequest(in) {
		t.Fatal("unproven Apache release accepted")
	}
	in.ArchiveRestore.ApacheReleaseID = "apache-2.4.68"
	if !ValidSiteArchiveRestoreRequest(in) {
		t.Fatal("last-site internal Apache request rejected")
	}
	peer := Site{ID: ID(), Name: "current peer", Slug: "current-peer", Domain: "current-peer.localhost", Status: "running", RuntimeInstanceID: "static", Settings: DefaultSiteSettings(SiteSettings{WebServer: "apache"})}
	in.Sites = []Site{peer}
	if !ValidSiteArchiveRestoreRequest(in) {
		t.Fatal("valid current peer rejected")
	}
	for _, fault := range []string{"target-as-peer", "duplicate-peer", "domain-conflict", "unknown-release", "nginx-with-apache-intent"} {
		t.Run(fault, func(t *testing.T) {
			bad := in
			intent := *in.ArchiveRestore
			bad.ArchiveRestore = &intent
			bad.Sites = append([]Site{}, in.Sites...)
			switch fault {
			case "target-as-peer":
				bad.Sites = append(bad.Sites, bad.Site)
			case "duplicate-peer":
				bad.Sites = append(bad.Sites, peer)
			case "domain-conflict":
				bad.Sites[0].Domain = bad.Site.Domain
			case "unknown-release":
				bad.ArchiveRestore.ApacheReleaseID = "apache-unknown"
			case "nginx-with-apache-intent":
				bad.Site.Settings.WebServer = "nginx"
				bad.Sites = nil
			}
			if ValidSiteArchiveRestoreRequest(bad) {
				t.Fatal("invalid Apache restore wire accepted")
			}
		})
	}
}
