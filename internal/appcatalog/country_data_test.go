package appcatalog

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"time"

	"local/panel/internal/geodata"
)

// Synthetic keys and availability isolate ABI/crypto/transport tests. Compiled
// Linux availability still requires independent Root and installation checks.
func countryChannelFixture(t *testing.T) (*Client, GeoDataEnvelope, string, []byte) {
	t.Helper()
	return countryChannelFixtureForScope(t, nil)
}

func countryChannelFixtureForScope(t *testing.T, scope *CatalogScope) (*Client, GeoDataEnvelope, string, []byte) {
	t.Helper()
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	sign := func(raw []byte) []byte { return []byte(base64.StdEncoding.EncodeToString(ed25519.Sign(key, raw))) }
	m := panelRequirementFixture()
	m.ID = "nginx-waf"
	m.Name = "Synthetic country WAF"
	m.Version = "2.6.0"
	m.Delivery = Delivery{Provider: "panel-module", Target: m.ID, ManageRoute: "security"}
	m.RequiredPanelFeatures = []string{CountryDataFeature}
	m.GeoDataChannel = nil
	m.CountryDataChannel = &GeoDataChannel{ID: geodata.CountryChannel, Format: 1}
	manifest, _ := json.Marshal(m)
	appSHA := hashRuleFeedFile(manifest)
	c := &Client{BaseURL: "https://owned-country-fixture.invalid", PublicKey: pub}
	item := CatalogItem{ID: m.ID, Name: m.Name, Category: m.Category, Version: m.Version, Summary: m.Summary, Stage: m.Stage, Risk: m.Risk, Provider: m.Delivery.Provider, Target: m.Delivery.Target, ManageRoute: m.Delivery.ManageRoute, Capabilities: m.Capabilities, PackageURL: c.BaseURL + "/dist/apps/nginx-waf/2.6.0/manifest.json", SHA256: appSHA}
	catalog, _ := json.Marshal(Catalog{SchemaVersion: 1, GeneratedAt: "2026-10-20T00:00:00Z", Scope: scope, Apps: []CatalogItem{item}})
	parent := geodata.Manifest{Format: 1, Channel: geodata.Channel, Release: "2026-10", BuildEpoch: 1790818881, CompressedBytes: 1, CompressedSHA256: strings.Repeat("b", 64), Bytes: 1, SHA256: strings.Repeat("a", 64), Source: "https://download.db-ip.com/free/dbip-city-lite-2026-10.mmdb.gz", License: geodata.LicenseURL, AttributionURL: geodata.AttributionURL}
	parentRaw, _ := json.Marshal(parent)
	parentSig := sign(append([]byte(geodata.SignatureDomain), parentRaw...))
	var payload bytes.Buffer
	metadata, err := geodata.EncodeCountryCIDR(context.Background(), geodata.CountryNetworkExport{ManifestSHA256: hashRuleFeedFile(parentRaw), DatabaseSHA256: parent.SHA256, RecordsVisited: 1, Networks: []geodata.CountryNetwork{{Prefix: netip.MustParsePrefix("8.8.8.0/24"), CountryCode: "US"}}}, &payload)
	if err != nil {
		t.Fatal(err)
	}
	assets, _ := json.Marshal([]geodata.CountryAsset{{Code: "US", Bytes: metadata.Bytes, SHA256: metadata.SHA256, Networks: 1}})
	data, _ := json.Marshal(geodata.CountryManifest{Format: 1, Channel: geodata.CountryChannel, Release: parent.Release, Revision: 1, BuildEpoch: parent.BuildEpoch, ParentManifest: string(parentRaw), ParentSignature: string(parentSig), GeneratorSHA256: strings.Repeat("c", 64), AssetsJSON: string(assets), Bytes: metadata.Bytes, Networks: 1, License: geodata.LicenseURL, AttributionURL: geodata.AttributionURL})
	return c, GeoDataEnvelope{catalog, sign(catalog), manifest, data, sign(append([]byte(geodata.CountrySignatureDomain), data...))}, appSHA, payload.Bytes()
}

func countryFixtureAuthority(t *testing.T, c *Client, in GeoDataEnvelope, appSHA string) CountryDataAuthority {
	t.Helper()
	a, err := c.verifyCountryDataEnvelopeForScope(in, "2.6.0", appSHA, time.Date(2026, 10, 20, 0, 0, 0, 0, time.UTC), nil, nil, func(f string) bool { return f == CountryDataFeature })
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func TestCountryChannelClosedABIAndExactCompiledPlatformAvailability(t *testing.T) {
	c, in, sha, _ := countryChannelFixture(t)
	a := countryFixtureAuthority(t, c, in, sha)
	if a.AppVersion() != "2.6.0" || a.AppSHA256() != sha {
		t.Fatal("application binding differs")
	}
	want := runtime.GOOS == "linux"
	if panelFeatureAvailable(CountryDataFeature) != want || CountryDataSupported() != want {
		t.Fatal("country capability differs from its fixed compiled platform")
	}
	got, err := c.VerifyCountryDataEnvelope(in, "2.6.0", sha, time.Date(2026, 10, 20, 0, 0, 0, 0, time.UTC), nil)
	if want {
		if err != nil || got.AppVersion() != a.AppVersion() || got.AppSHA256() != a.AppSHA256() || got.Data().SHA256() != a.Data().SHA256() {
			t.Fatal("compiled Linux handler failed original exact signed authority", err)
		}
	} else if err == nil || !reflect.DeepEqual(got, CountryDataAuthority{}) {
		t.Fatal("unsupported platform accepted country authority", err)
	}
	if got, err := c.verifyCountryDataEnvelopeForScope(in, "2.6.0", sha, time.Date(2026, 10, 20, 0, 0, 0, 0, time.UTC), nil, nil, func(string) bool { return false }); err == nil || !reflect.DeepEqual(got, CountryDataAuthority{}) {
		t.Fatal("missing compiled capability accepted signed data", err)
	}
	var m Manifest
	if json.Unmarshal(in.AppManifest, &m) != nil {
		t.Fatal("fixture")
	}
	if validateCountryDataChannel(m) != nil {
		t.Fatal("valid data-only fixture channel rejected")
	}
	for _, kind := range []string{"old", "alias", "future", "other-app", "provider", "target", "route", "channel", "format", "missing", "feature", "duplicate"} {
		t.Run(kind, func(t *testing.T) {
			v := m
			channel := *m.CountryDataChannel
			v.CountryDataChannel = &channel
			v.RequiredPanelFeatures = append([]string(nil), m.RequiredPanelFeatures...)
			switch kind {
			case "old":
				v.Version = "2.5.1"
			case "alias":
				v.Version = "2.6.0-build"
			case "future":
				v.Version = "2.7.0"
			case "other-app":
				v.ID = "apache-waf"
			case "provider":
				v.Delivery.Provider = "runtime"
			case "target":
				v.Delivery.Target = "apache-waf"
			case "route":
				v.Delivery.ManageRoute = "app-modules"
			case "channel":
				v.CountryDataChannel.ID = geodata.Channel
			case "format":
				v.CountryDataChannel.Format = 2
			case "missing":
				v.CountryDataChannel = nil
			case "feature":
				v.RequiredPanelFeatures = nil
			case "duplicate":
				v.RequiredPanelFeatures = append(v.RequiredPanelFeatures, CountryDataFeature)
			}
			if validateCountryDataChannel(v) == nil {
				t.Fatal("unimplemented/borrowed channel accepted", kind)
			}
		})
	}
}

func TestCountryDebian12PackageRequiresItsExactVersionAndCompatibility(t *testing.T) {
	_, envelope, _, _ := countryChannelFixture(t)
	var app Manifest
	if err := json.Unmarshal(envelope.AppManifest, &app); err != nil {
		t.Fatal(err)
	}
	app.Version = CountryDataDebian12Version
	app.RequiredPanelFeatures = []string{CountryDataDebian12Feature}
	app.Compatibility = Compatibility{
		OS:            []string{"debian-12", "debian-13", "ubuntu-24.04"},
		Architectures: []string{"amd64", "arm64"},
	}
	available := func(feature string) bool { return feature == CountryDataDebian12Feature }
	if err := validateCountryDataChannel(app); err != nil {
		t.Fatal(err)
	}
	if err := validatePanelRequirements(app, available); err != nil {
		t.Fatal(err)
	}
	if validatePanelRequirements(app, func(feature string) bool { return feature == CountryDataFeature }) == nil {
		t.Fatal("earlier country capability accepted the Debian 12 package")
	}
	for name, change := range map[string]func(*Manifest){
		"no Debian 12":         func(m *Manifest) { m.Compatibility.OS = m.Compatibility.OS[1:] },
		"unknown OS":           func(m *Manifest) { m.Compatibility.OS = []string{"debian-12", "debian-13", "ubuntu-22.04"} },
		"missing architecture": func(m *Manifest) { m.Compatibility.Architectures = m.Compatibility.Architectures[:1] },
		"earlier version":      func(m *Manifest) { m.Version = CountryDataVersion },
		"aliased version":      func(m *Manifest) { m.Version += "-compat" },
		"earlier capability":   func(m *Manifest) { m.RequiredPanelFeatures = []string{CountryDataFeature} },
		"no data channel":      func(m *Manifest) { m.CountryDataChannel = nil },
	} {
		t.Run(name, func(t *testing.T) {
			invalid := app
			change(&invalid)
			if validateCountryDataChannel(invalid) == nil {
				t.Fatal("unsupported application contract accepted")
			}
		})
	}
}

func TestCountryUbuntuLTSPackageBindsAllFiveDeclaredSystemsAndExactCapability(t *testing.T) {
	_, envelope, _, _ := countryChannelFixture(t)
	var app Manifest
	if err := json.Unmarshal(envelope.AppManifest, &app); err != nil {
		t.Fatal(err)
	}
	app.Version = CountryDataUbuntuLTSVersion
	app.RequiredPanelFeatures = []string{CountryDataUbuntuLTSFeature}
	app.Compatibility = Compatibility{
		OS:            []string{"debian-12", "debian-13", "ubuntu-22.04", "ubuntu-24.04", "ubuntu-26.04"},
		Architectures: []string{"amd64", "arm64"},
	}
	if err := validateCountryDataChannel(app); err != nil {
		t.Fatal(err)
	}
	if err := validatePanelRequirements(app, func(feature string) bool { return feature == CountryDataUbuntuLTSFeature }); err != nil {
		t.Fatal(err)
	}
	if validatePanelRequirements(app, func(feature string) bool { return feature == CountryDataDebian12Feature }) == nil {
		t.Fatal("earlier programme capability accepted the new package")
	}
	invalid := app
	invalid.Compatibility.OS = invalid.Compatibility.OS[:4]
	if validateCountryDataChannel(invalid) == nil {
		t.Fatal("new version accepted an incomplete system declaration")
	}
	invalid = app
	invalid.Version = CountryDataDebian12Version
	invalid.RequiredPanelFeatures = []string{CountryDataDebian12Feature}
	if validateCountryDataChannel(invalid) == nil {
		t.Fatal("old version accepted the new system declaration")
	}
}

func TestCountryEnvelopeBindsAllThreeSignaturesAndNeverAliasesCallerMaterials(t *testing.T) {
	c, in, sha, _ := countryChannelFixture(t)
	a := countryFixtureAuthority(t, c, in, sha)
	for _, kind := range []string{"app-catalog", "app-signature", "app-manifest", "data-manifest", "data-signature", "app-sha", "version", "key"} {
		t.Run(kind, func(t *testing.T) {
			v := cloneGeoEnvelope(in)
			client := &Client{BaseURL: c.BaseURL, PublicKey: bytes.Clone(c.PublicKey), HTTP: c.HTTP}
			version, digest := "2.6.0", sha
			switch kind {
			case "app-catalog":
				v.AppCatalog[0] ^= 1
			case "app-signature":
				v.AppSignature[0] ^= 1
			case "app-manifest":
				v.AppManifest[0] ^= 1
			case "data-manifest":
				v.DataManifest[0] ^= 1
			case "data-signature":
				v.DataSignature[0] ^= 1
			case "app-sha":
				digest = strings.Repeat("0", 64)
			case "version":
				version = "2.5.1"
			case "key":
				client.PublicKey = make(ed25519.PublicKey, 32)
			}
			got, err := client.verifyCountryDataEnvelopeForScope(v, version, digest, time.Date(2026, 10, 20, 0, 0, 0, 0, time.UTC), nil, nil, func(string) bool { return true })
			if err == nil || !reflect.DeepEqual(got, CountryDataAuthority{}) {
				t.Fatal("country authority escaped exact crypto/app binding", got, err)
			}
		})
	}
	copy := a.Envelope()
	copy.AppCatalog[0] ^= 1
	copy.DataManifest[0] ^= 1
	if bytes.Equal(copy.AppCatalog, a.Envelope().AppCatalog) || bytes.Equal(copy.DataManifest, a.Envelope().DataManifest) {
		t.Fatal("caller changed verified authority")
	}
}

func TestCountryCatalogUsesMatchingSignedHostScope(t *testing.T) {
	scope := CatalogScope{Platform: "debian-12", Architecture: "amd64"}
	other := CatalogScope{Platform: "debian-12", Architecture: "arm64"}
	now := time.Date(2026, 10, 20, 0, 0, 0, 0, time.UTC)
	c, envelope, sha, _ := countryChannelFixtureForScope(t, &scope)
	if _, err := c.verifyCountryDataEnvelopeForScope(envelope, "2.6.0", sha, now, nil, &scope, func(string) bool { return true }); err != nil {
		t.Fatal("matching country catalog scope rejected", err)
	}
	for _, requested := range []*CatalogScope{nil, &other} {
		if _, err := c.verifyCountryDataEnvelopeForScope(envelope, "2.6.0", sha, now, nil, requested, func(string) bool { return true }); err == nil {
			t.Fatal("catalog available outside its signed host scope", requested)
		}
	}

	for _, tc := range []struct {
		name       string
		status     int
		requested  CatalogScope
		wantGlobal bool
		wantError  bool
	}{
		{name: "matching", status: 200, requested: scope},
		{name: "legacy", status: 404, requested: scope, wantGlobal: true},
		{name: "wrong-scope", status: 200, requested: other, wantError: true},
		{name: "unavailable", status: 503, requested: scope, wantError: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client, scoped, _, _ := countryChannelFixtureForScope(t, &scope)
			scopedBundle, _ := json.Marshal(catalogBundle{Catalog: string(scoped.AppCatalog), Signature: string(scoped.AppSignature)})
			globalClient, global, _, _ := countryChannelFixture(t)
			if tc.wantGlobal {
				client.PublicKey = globalClient.PublicKey
			}
			globalBundle, _ := json.Marshal(catalogBundle{Catalog: string(global.AppCatalog), Signature: string(global.AppSignature)})
			globalReads, scopeReads := 0, 0
			client.HTTP = &http.Client{Transport: countryTransportFunc(func(r *http.Request) (*http.Response, error) {
				var raw []byte
				status := http.StatusOK
				switch r.URL.Path {
				case tc.requested.bundlePath():
					scopeReads++
					raw, status = scopedBundle, tc.status
				case "/signatures/catalog-v1.bundle.json":
					globalReads++
					raw = globalBundle
				default:
					t.Fatalf("unexpected request path %s", r.URL.Path)
				}
				return &http.Response{StatusCode: status, Header: make(http.Header), Body: io.NopCloser(bytes.NewReader(raw)), ContentLength: int64(len(raw)), Request: r}, nil
			})}
			catalog, _, _, err := client.fetchCountryAppCatalog(context.Background(), &tc.requested)
			if (err != nil) != tc.wantError || scopeReads != 1 || (globalReads == 1) != tc.wantGlobal {
				t.Fatalf("unexpected catalogue selection: scope reads %d, global reads %d, error %v", scopeReads, globalReads, err)
			}
			if err == nil && (catalog.Scope == nil) != tc.wantGlobal {
				t.Fatal("returned an unexpected catalogue scope", catalog.Scope)
			}
		})
	}
}

type countryTransportFunc func(*http.Request) (*http.Response, error)

func (f countryTransportFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestCountryDownloaderFixedOriginNoCookiesNoRedirectNoResumeAndExactVerifiedFile(t *testing.T) {
	for _, kind := range []string{"valid", "unknown-length", "redirect", "error-status", "encoding", "duplicate-encoding", "wrong-length", "truncated", "extra", "wrong-hash", "occupied", "public-mode", "wrong-position", "wrong-key", "unknown-country", "no-authority"} {
		t.Run(kind, func(t *testing.T) {
			c, in, appSHA, payload := countryChannelFixture(t)
			a := countryFixtureAuthority(t, c, in, appSHA)
			calls := 0
			c.HTTP = &http.Client{Timeout: 12 * time.Second, Transport: countryTransportFunc(func(r *http.Request) (*http.Response, error) {
				calls++
				expected := c.BaseURL + "/data/geodata/" + geodata.CountryChannel + "/releases/2026-10-r1-" + a.Data().SHA256() + "/US.cidr"
				if r.URL.String() != expected || r.Method != "GET" || r.Header.Get("Cookie") != "" || r.Header.Get("Authorization") != "" || r.Header.Get("Range") != "" || r.Header.Get("Accept-Encoding") != "identity" {
					t.Error("source/privacy/range boundary changed")
				}
				if deadline, ok := r.Context().Deadline(); !ok || time.Until(deadline) > 60*time.Second || time.Until(deadline) < 55*time.Second {
					t.Error("bounded shared download context missing")
				}
				body := bytes.Clone(payload)
				status := 200
				length := int64(len(body))
				headers := http.Header{}
				switch kind {
				case "unknown-length":
					length = -1
				case "redirect":
					status = 302
					headers.Set("Location", "https://foreign.invalid/cookie")
				case "error-status":
					status = 503
				case "encoding":
					headers.Set("Content-Encoding", "gzip")
				case "duplicate-encoding":
					headers["Content-Encoding"] = []string{"identity", "gzip"}
				case "wrong-length":
					length++
				case "truncated":
					body = body[:len(body)-1]
				case "extra":
					body = append(body, '\n')
				case "wrong-hash":
					body[len(body)-2] ^= 1
				}
				return &http.Response{StatusCode: status, Header: headers, Body: io.NopCloser(bytes.NewReader(body)), ContentLength: length, Request: r}, nil
			})}
			jar, _ := cookiejar.New(nil)
			origin, _ := url.Parse(c.BaseURL)
			jar.SetCookies(origin, []*http.Cookie{{Name: "private", Value: "must-not-send"}})
			c.HTTP.Jar = jar
			file, err := os.OpenFile(filepath.Join(t.TempDir(), "new-shard.cidr"), os.O_CREATE|os.O_EXCL|os.O_RDWR, 0600)
			if err != nil {
				t.Fatal(err)
			}
			defer file.Close()
			code := "US"
			switch kind {
			case "occupied":
				file.Write([]byte("retained original"))
			case "public-mode":
				file.Chmod(0644)
			case "wrong-position":
				file.Seek(4096, io.SeekStart)
			case "wrong-key":
				c.PublicKey = make(ed25519.PublicKey, 32)
			case "unknown-country":
				code = "CN"
			case "no-authority":
				a = CountryDataAuthority{}
			}
			err = c.DownloadCountryAssetFile(context.Background(), a, code, file)
			success := kind == "valid" || kind == "unknown-length"
			if (err == nil) != success {
				t.Fatal("unexpected country download acceptance", kind, err)
			}
			if calls > 1 {
				t.Fatal("partial/ambiguous download silently retried", calls)
			}
			if success {
				file.Seek(0, io.SeekStart)
				raw, _ := io.ReadAll(file)
				if !bytes.Equal(raw, payload) || calls != 1 {
					t.Fatal("accepted file differs from exact authenticated bytes")
				}
			}
			if kind == "occupied" {
				file.Seek(0, io.SeekStart)
				raw, _ := io.ReadAll(file)
				if string(raw) != "retained original" || calls != 0 {
					t.Fatal("old staging file overwritten")
				}
			}
			if kind == "wrong-position" {
				info, _ := file.Stat()
				if calls != 0 || info.Size() != 0 {
					t.Fatal("offset created an unbounded sparse destination")
				}
			}
		})
	}
}
