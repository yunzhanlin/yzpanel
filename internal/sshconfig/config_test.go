package sshconfig

import (
	"errors"
	"fmt"
	"path"
	"reflect"
	"strings"
	"testing"
)

func fixture(files map[string]string) Loader {
	return Loader{
		Read: func(name string) (File, error) {
			value, ok := files[name]
			if !ok {
				return File{}, errors.New("missing configuration")
			}
			return File{Name: name, Data: []byte(value), Identity: "root:0644:one-link:" + name}, nil
		},
		Glob: func(pattern string) ([]string, error) {
			var names []string
			for name := range files {
				matched, err := path.Match(pattern, name)
				if err != nil {
					return nil, err
				}
				if matched {
					names = append(names, name)
				}
			}
			return names, nil
		},
	}
}

func desired() Settings {
	return Settings{Ports: []int{2223, 2222}, PasswordAuthentication: "no", PermitRootLogin: "prohibit-password", PubkeyAuthentication: "yes", MaxAuthTries: 5}
}

func TestCandidateIncludesPortsAndUnrelatedText(t *testing.T) {
	files := map[string]string{
		Main:                                     "# operator note\nInclude sshd_config.d/*.conf\nPort 22\nPasswordAuthentication yes\nAcceptEnv LANG LC_*\nMatch Group panel-sftp\n    ForceCommand internal-sftp\n    AllowTcpForwarding no\n",
		"/etc/ssh/sshd_config.d/90-local.conf":   "# keep this note\npOrT=2200\nPermitRootLogin yes\n",
		"/etc/ssh/sshd_config.d/10-default.conf": "MaxAuthTries 6\nPubkeyAuthentication yes\n",
	}
	snapshot, err := Load(fixture(files))
	if err != nil {
		t.Fatal(err)
	}
	live, err := snapshot.Candidate(desired(), "")
	if err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string][]string{
		Main:                                   {"Port 2222\nPort 2223\n", "# operator note\nInclude sshd_config.d/*.conf\n# panel-original: Port 22\n", "AcceptEnv LANG LC_*\nMatch Group panel-sftp\n    ForceCommand internal-sftp\n    AllowTcpForwarding no\n"},
		"/etc/ssh/sshd_config.d/90-local.conf": {"# keep this note\n# panel-original: pOrT=2200\n# panel-original: PermitRootLogin yes\n"},
	} {
		for _, text := range want {
			if !strings.Contains(string(live[name]), text) {
				t.Fatalf("lost preserved text or active port in %s: %s", name, live[name])
			}
		}
	}
	mirror, err := snapshot.Candidate(desired(), "/private/preview")
	if err != nil || !strings.Contains(string(mirror[Main]), "Include \"/private/preview/sshd_config.d/10-default.conf\"\nInclude \"/private/preview/sshd_config.d/90-local.conf\"\n") {
		t.Fatal("mirror includes not captured in lexical order", err, string(mirror[Main]))
	}
	for name, data := range live {
		files[name] = string(data)
	}
	next, err := Load(fixture(files))
	if err != nil {
		t.Fatal(err)
	}
	repeat, err := next.Candidate(desired(), "")
	if err != nil || !reflect.DeepEqual(repeat, live) {
		t.Fatal("candidate rewrite is not idempotent", err)
	}
}

func TestSnapshotRevisionBindsUnmatchedGlobAndSourceIdentity(t *testing.T) {
	files := map[string]string{Main: "Include sshd_config.d/*.conf\nPort 22\n"}
	first, err := Load(fixture(files))
	if err != nil {
		t.Fatal(err)
	}
	mirror, err := first.Candidate(desired(), "/private/preview")
	if err != nil || strings.Contains(string(mirror[Main]), "Include sshd_config.d") {
		t.Fatal("unmatched live glob escaped snapshot", err)
	}
	files["/etc/ssh/sshd_config.d/new.conf"] = "AcceptEnv LANG\n"
	second, err := Load(fixture(files))
	if err != nil || first.Revision() == second.Revision() {
		t.Fatal("new glob match did not invalidate revision", err)
	}
	l := fixture(files)
	read := l.Read
	l.Read = func(name string) (File, error) {
		f, err := read(name)
		f.Identity += ":new-inode"
		return f, err
	}
	third, err := Load(l)
	if err != nil || second.Revision() == third.Revision() {
		t.Fatal("same-content replacement did not invalidate revision", err)
	}
	exported := third.Files()
	before := third.Revision()
	exported[0].Data[0] = '!'
	if third.Revision() != before || third.Files()[0].Data[0] == '!' {
		t.Fatal("exported bytes changed source snapshot")
	}
}

func TestUnsafeOrAmbiguousIncludeProfilesRefused(t *testing.T) {
	cases := []map[string]string{
		{Main: "Include /tmp/foreign.conf\n"},
		{Main: "Include ../foreign.conf\n"},
		{Main: "Include /etc/ssh/*/*.conf\n"},
		{Main: "Include sshd_config\n"},
		{Main: "Include a.conf a.conf\n", "/etc/ssh/a.conf": "Port 2222\n"},
		{Main: "Match User root\nPermitRootLogin yes\n"},
		{Main: "Match all\nInclude sshd_config.d/*.conf\n"},
		{Main: "Include a.conf\n", "/etc/ssh/a.conf": "Match User root\nForceCommand /usr/bin/true\n"},
		{Main: "Include \"a.conf\n"},
		{Main: "Include a\\ b.conf\n"},
		{Main: "Include 'a.conf'\n"},
		{Main: "Port\x00 22\n"},
		{Main: strings.Repeat("#", MaxFileBytes+1)},
	}
	for i, files := range cases {
		if _, err := Load(fixture(files)); err == nil {
			t.Fatalf("unsafe graph %d accepted", i)
		}
	}
}

func TestQuotedIncludesAndEquality(t *testing.T) {
	files := map[string]string{Main: "Include = \"sshd_config.d/a b.conf\" # note\n", "/etc/ssh/sshd_config.d/a b.conf": "Port=22\n"}
	s, err := Load(fixture(files))
	if err != nil || len(s.Files()) != 2 {
		t.Fatal("standard quoted Include rejected", err)
	}
}

func TestSettingsRejectInvalidOrLockedAuthentication(t *testing.T) {
	for _, mutate := range []func(*Settings){
		func(v *Settings) { v.Ports = nil },
		func(v *Settings) { v.Ports = []int{22, 22} },
		func(v *Settings) { v.Ports = []int{65536} },
		func(v *Settings) { v.Ports = []int{0} },
		func(v *Settings) { v.MaxAuthTries = 0 },
		func(v *Settings) { v.PubkeyAuthentication = "no" },
		func(v *Settings) { v.PermitRootLogin = "yes\nPort 1" },
		func(v *Settings) { v.PasswordAuthentication = "YES" },
	} {
		v := desired()
		mutate(&v)
		if _, err := Normalize(v); err == nil {
			t.Fatal("invalid settings accepted", v)
		}
	}
	v := desired()
	v.PermitRootLogin = "without-password"
	n, err := Normalize(v)
	if err != nil || n.PermitRootLogin != "prohibit-password" || v.Ports[0] != 2223 {
		t.Fatal("normalization changed caller or lost OpenSSH alias", v, n, err)
	}
}

func TestTamperedManagedBlockNeverDiscarded(t *testing.T) {
	for _, text := range []string{
		begin + "\nForceCommand /secret/helper\n" + end + "\n",
		begin + "\nPort 22\n",
		end + "\n",
		"# administrator note\n" + block(desired()),
		block(desired()) + block(desired()),
	} {
		s, err := Load(fixture(map[string]string{Main: text}))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := s.Candidate(desired(), ""); err == nil {
			t.Fatal("tampered marker discarded operator configuration")
		}
	}
}

func TestRecoveryGraphHasExactCapturedMembershipAndRevision(t *testing.T) {
	files := map[string]string{Main: "Include sshd_config.d/*.conf\nInclude missing/*.conf\nPort 22\n", "/etc/ssh/sshd_config.d/one.conf": "AcceptEnv LANG\n"}
	snapshot, err := Load(fixture(files))
	if err != nil {
		t.Fatal(err)
	}
	recovered, err := FromFiles(snapshot.Files())
	if err != nil || recovered.Revision() != snapshot.Revision() {
		t.Fatal("restored graph differs", err)
	}
	for _, mutate := range []func([]File) []File{
		func(files []File) []File { return files[1:] },
		func(files []File) []File { return append(files, files[0]) },
		func(files []File) []File {
			return append(files, File{Name: "/etc/ssh/unreferenced", Data: []byte("Port 33\n")})
		},
		func(files []File) []File { files[0].Name = "/tmp/foreign"; return files },
	} {
		if _, err := FromFiles(mutate(snapshot.Files())); err == nil {
			t.Fatal("incomplete, extra or foreign recovery file accepted")
		}
	}
}

func TestExpandedCandidateCannotExceedRecoverableBounds(t *testing.T) {
	for _, kind := range []string{"one-file", "whole-graph"} {
		t.Run(kind, func(t *testing.T) {
			files := map[string]string{Main: strings.Repeat("Port 22\n", 6000)}
			if kind == "whole-graph" {
				files = map[string]string{Main: "Include sshd_config.d/*.conf\nPort 22\n"}
				for i := 0; i < 24; i++ {
					files[fmt.Sprintf("/etc/ssh/sshd_config.d/%02d.conf", i)] = strings.Repeat("PasswordAuthentication yes\n", 1300)
				}
			}
			snapshot, err := Load(fixture(files))
			if err != nil {
				t.Fatal("fixture must fit source bounds", err)
			}
			if _, err := snapshot.Candidate(desired(), ""); err == nil {
				t.Fatal("expanded candidate would exceed subsequent recovery reader bounds")
			}
		})
	}
}
