package executor

import (
	"local/panel/internal/runtimecatalog"
	"strings"
	"testing"
)

func TestRuntimeCompilerPIDFDTaskRequiresExactReapingWitness(t *testing.T) {
	for _, pid := range []string{"1", "12345", "-1"} {
		value, err := runtimeCompilerPIDFDTask([]byte("pos:\t0\nflags:\t02000002\nPid:\t" + pid + "\nNSpid:\t" + pid + "\n"))
		if err != nil || (pid == "-1" && value != -1) || (pid != "-1" && value < 1) {
			t.Fatal(pid, value, err)
		}
	}
	for _, text := range []string{"", "Pid:\t0\n", "Pid:\t-2\n", "Pid:\t+1\n", "Pid:\t01\n", "Pid:\t1", "Pid:\t1\r\n", "Pid:\t1\x00\n", "Pid:\t1\nPid:\t-1\n", "Pid: 1\n", "NSpid:\t-1\n", "Pid:\t999999999999999999999999\n", "Pid:\t1\n" + strings.Repeat("x", 4097) + "\n"} {
		if _, err := runtimeCompilerPIDFDTask([]byte(text)); err == nil {
			t.Fatal("ambiguous kernel witness accepted", text)
		}
	}
}

func TestRuntimeCompilerAuthorityAcceptsOnlyExactDirectAndTemplateServices(t *testing.T) {
	for _, prefix := range []string{"0::/system.slice/", `0::/system.slice/system-panel\x2dinstall.slice/`} {
		for _, unit := range []string{"panel-install@" + strings.Repeat("a", 32) + ".service", "panel-own-runtime-m355-collection.service"} {
			want := strings.TrimPrefix(prefix, "0::") + unit
			got, err := decodeRuntimeCompilerCgroup(prefix + unit + "\n")
			if err != nil || got != want {
				t.Fatal("exact runtime service refused", got, err)
			}
		}
	}
	id := strings.Repeat("a", 32)
	for _, text := range []string{"", "0::/system.slice/panel.service\n", "0::/system.slice/panel-executor.service\n", "0::/system.slice/nginx.service\n", "0::/system.slice/panel-waf-engine-build@" + id + ".service\n", "0::/system.slice/panel-apache-body-build@" + id + ".service\n", "0::/system.slice/panel-app-dependencies@pure-ftpd.service\n", "0::/system.slice/panel-install@short.service\n", "0::/system.slice/panel-install@" + strings.ToUpper(id) + ".service\n", "0::/user.slice/panel-install@" + id + ".service\n", "0::/system.slice/other.slice/panel-install@" + id + ".service\n", `0::/system.slice/system-panel\x2dwaf.slice/panel-install@` + id + ".service\n", `0::/system.slice/system-panel\x2dinstall.slice/deeper/panel-install@` + id + ".service\n", "0::/system.slice/panel-own-runtime-m355.service/child\n", "0::/system.slice/panel-own-runtime-m355.scope\n", "0::/system.slice/panel-own-runtime-m355.service\r\n", "0::/system.slice/panel-own-runtime-m355.service\x00\n", "0::/system.slice/panel-own-runtime-m355.service", "0::/system.slice/panel-own-runtime-m355.service\n0::/system.slice/panel.service\n", "2:cpu:/system.slice/panel-install@" + id + ".service\n", strings.Repeat("x", 4097) + "\n"} {
		if got, err := decodeRuntimeCompilerCgroup(text); err == nil || got != "" {
			t.Fatal("foreign or partial service admitted", text, got, err)
		}
	}
}

func TestRuntimeCompilerManifestDoesNotPromoteLegacyOrBorrowCompletion(t *testing.T) {
	for _, version := range []string{"8.2.35", "8.3.36", "8.4.27", "8.5.12", "8.2.36", "8.3.37", "8.4.28", "8.5.13"} {
		r, ok := runtimecatalog.Find("php-" + version)
		if !ok {
			t.Fatal("official release identity missing", version)
		}
		if err := validateRuntimeCompilerCollection(r, nativeCompilerCollectionContract); err != nil {
			t.Fatal(err)
		}
		for _, value := range []string{"", "dedicated_cgroup_v2_pidfd_v1", "unknown"} {
			if validateRuntimeCompilerCollection(r, value) == nil {
				t.Fatal("unproved new program accepted", version, value)
			}
		}
		wrong := r
		wrong.Version += "-foreign"
		if validateRuntimeCompilerCollection(wrong, nativeCompilerCollectionContract) == nil {
			t.Fatal("borrowed completion for wrong version")
		}
	}
	for _, r := range []runtimecatalog.Release{{ID: "php-8.2.33", Family: "php"}, {ID: "nginx-1.30.6", Family: "nginx"}, {ID: "mysql-8.4.11", Family: "mysql"}} {
		if validateRuntimeCompilerCollection(r, "") != nil {
			t.Fatal("legacy manifest made unreadable", r.ID)
		}
		if validateRuntimeCompilerCollection(r, "unknown") == nil {
			t.Fatal("unknown protocol accepted")
		}
	}
	if validateRuntimeCompilerCollection(runtimecatalog.Release{ID: "mysql-8.4.11", Family: "mysql"}, nativeCompilerCollectionContract) == nil {
		t.Fatal("binary runtime borrowed source compiler contract")
	}
}
