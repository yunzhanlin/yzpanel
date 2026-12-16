package core

import "testing"

func TestSitePackageLifecycle(t *testing.T) {
	s := testStore(t)
	admin := accessUser(t, s, "admin-p", "admin", nil)
	viewer := accessUser(t, s, "viewer-p", "viewer", []string{"sites"})
	in := packageChange{Action: "add", Revision: 1, Package: sitePackage{Name: "基础", Disk: 128, Limits: SiteTrafficLimits{Enabled: true, Concurrent: 128, PerIP: 8, RateKB: 300}}}
	if _, e := s.changePackage(viewer.ID, in); e == nil {
		t.Fatal("viewer")
	}
	v, e := s.changePackage(admin.ID, in)
	if e != nil || len(v.Rows) != 1 || !ValidID(v.Rows[0].ID) {
		t.Fatal(v, e)
	}
	if _, e = s.changePackage(admin.ID, in); e == nil {
		t.Fatal("stale")
	}
	in.Revision = v.Revision
	if _, e = s.changePackage(admin.ID, in); e == nil {
		t.Fatal("duplicate")
	}
	in.Action = "edit"
	in.Package = v.Rows[0]
	in.Package.Limits.PerIP = 129
	if _, e = s.changePackage(admin.ID, in); e == nil {
		t.Fatal("invalid limit")
	}
	in.Package.Limits.PerIP = 9
	v, e = s.changePackage(admin.ID, in)
	if e != nil || v.Rows[0].Limits.PerIP != 9 {
		t.Fatal(e)
	}
	in.Action = "delete"
	in.Revision = v.Revision
	v, e = s.changePackage(admin.ID, in)
	if e != nil || len(v.Rows) != 0 {
		t.Fatal(e)
	}
	var n int
	if e = s.DB.QueryRow("SELECT count(*) FROM audit_logs WHERE action LIKE 'site.package.%'").Scan(&n); e != nil || n != 3 {
		t.Fatal(n, e)
	}
}
