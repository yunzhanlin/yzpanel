package runtimecatalog

import (
	"runtime"
	"testing"
)

func TestDebianHostReleaseAndDockerAvailability(t *testing.T) {
	for _, item := range []struct {
		data  string
		major string
	}{
		{`ID=debian` + "\n" + `VERSION_ID="12"`, "12"},
		{`ID=debian` + "\n" + `VERSION_ID="13"`, "13"},
		{`ID=ubuntu` + "\n" + `VERSION_ID="24.04"`, ""},
		{`ID=debian` + "\n" + `VERSION_ID="11"`, ""},
	} {
		if got := DebianMajorFromOSRelease([]byte(item.data)); got != item.major {
			t.Fatalf("got Debian release %q, want %q", got, item.major)
		}
	}
	if !DockerAvailableOn("12") || !DockerAvailableOn("13") || DockerAvailableOn("14") {
		t.Fatal("Docker must only be advertised where a reviewed package set exists")
	}
	if got := DockerReleaseOn("12"); len(got) != 1 || got[0].ID != "docker-ce-29.10.1-bookworm" {
		t.Fatalf("Debian 12 Docker release mismatch on %s: %+v", runtime.GOARCH, got)
	}
	if got := DockerReleaseOn("13"); len(got) != 1 || got[0].ID != "docker-ce-29.10.1-trixie" {
		t.Fatalf("Debian 13 Docker release mismatch: %+v", got)
	}
	if DebianNginxPackageURL("12") != "https://packages.debian.org/bookworm/nginx" {
		t.Fatal("Debian 12 Nginx inventory source must use bookworm")
	}
}

func TestDockerInstallSpecsUseExactDistributionDaemonVersions(t *testing.T) {
	for major, codename := range map[string]string{"12": "bookworm", "13": "trixie"} {
		spec, ok := DockerSpecOn(major)
		suffix := "~debian." + major + "~" + codename
		if !ok || !spec.ExternalRepo || spec.EngineVersion != "29.10.1" || spec.ComposeVersion != "5.8.1" || len(spec.Packages) != 5 || spec.Packages[0] != "docker-ce=5:29.10.1-1"+suffix || spec.Packages[4] != "docker-compose-plugin=5.8.1-1"+suffix {
			t.Fatalf("incorrect exact Docker install spec on Debian %s: %+v", major, spec)
		}
	}
	previous, ok := DockerObservedSpecOn("debian-13", "docker-debian-26.1.5")
	if !ok || previous.ExternalRepo || previous.EngineVersion != "26.1.5+dfsg1" || previous.ComposeVersion != DockerComposePackageVersion {
		t.Fatal("Debian 13 previous package could not be observed:", previous)
	}
	if _, ok := DockerObservedSpecOn("debian-12", "docker-debian-26.1.5"); ok {
		t.Fatal("Debian 13 historical package was claimed by Debian 12")
	}
}

func TestDockerObservedKeepsHistoricalOfficialPackagesScoped(t *testing.T) {
	for platform, codename := range map[string]string{"12": "bookworm", "ubuntu-22.04": "jammy", "ubuntu-24.04": "noble", "ubuntu-26.04": "resolute"} {
		historyID := "docker-ce-29.8.2-" + codename
		old, ok := DockerObservedSpecOn(platform, historyID)
		current, supported := DockerSpecOn(platform)
		if !ok || !supported || old.ReleaseID != historyID || old.EngineVersion != "29.8.2" || old.ComposeVersion != "5.6.0" || current.EngineVersion != "29.10.1" || current.ComposeVersion != "5.8.1" {
			t.Fatalf("%s: unexpected version history: %+v, %+v", platform, old, current)
		}
		if len(old.Packages) != 5 || len(current.Packages) != 5 {
			t.Fatalf("%s: missing fixed packages", platform)
		}
	}
	if _, ok := DockerObservedSpecOn("12", "docker-ce-29.8.2-noble"); ok {
		t.Fatal("historical Ubuntu package claimed by Debian")
	}
	if _, ok := DockerObservedSpecOn("13", "docker-ce-29.8.2-bookworm"); ok {
		t.Fatal("historical Debian 12 package claimed by Debian 13")
	}
}
