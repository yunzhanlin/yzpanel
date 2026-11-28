package runtimecatalog

import "testing"

func TestPHPFixedSecuritySourcesPreserveHistoricalRuntimeIdentities(t *testing.T) {
	// Official metadata was independently captured with the actual archives;
	// retain both generations so existing manifests/sites remain meaningful.
	for _, fixed := range []struct{ version, digest string }{
		{"8.2.35", "9db4204f0a2d1911277ae832185e07bb4c3b3559772753a70d2968ca346d6910"},
		{"8.3.36", "c93f3441f87f6ab156bef4432db215d7e61ca2c0183bb3a2aa28d9886ab59f53"},
		{"8.4.27", "5bafed9994c1a49796b25b5f61c22c9183bfe046b6acc7b363842d03c77f972f"},
		{"8.5.12", "81a0f450349e84b08eb43faa85f8a4c835684f3cc1c50471775d1317a046c525"},
		{"8.2.33", "9a525d4db1237ede408e454b46f5a93b9e45d83d71753592e3f921903d917e07"},
		{"8.3.33", "f43566da482abeb1614a512dabeda74967847ce8e176a977390d7a115e7812fd"},
		{"8.4.25", "5cde1da976b728fa09e6b549a4c8afcd0c180337028dacf34f73b11be50253db"},
		{"8.5.10", "f5c0ac99b85b3d677de475c2e4f509f9b4f54663f3ee5a84d6d9481a521d4100"},
	} {
		r, ok := Find("php-" + fixed.version)
		if !ok || r.Family != "php" || r.Version != fixed.version || r.SHA256 != fixed.digest || r.URL != "https://www.php.net/distributions/php-"+fixed.version+".tar.gz" || r.Prefix() != "/opt/panel/runtimes/php/"+fixed.version {
			t.Fatal("immutable source or side-by-side installation identity changed", fixed.version, r)
		}
	}
	seen := map[string]bool{}
	for _, r := range PHP {
		if seen[r.ID] {
			t.Fatal("ambiguous runtime identity", r.ID)
		}
		seen[r.ID] = true
	}
	for _, id := range []string{"php-8.2.35-extra", "php-08.2.35", "php-8.2.350", "php-8.5.99", "../php-8.5.12"} {
		if _, ok := Find(id); ok {
			t.Fatal("unreviewed source admitted by a near match", id)
		}
	}
}
