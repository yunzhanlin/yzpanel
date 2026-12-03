// Package runtimecatalog contains the reviewed, immutable source allowlist.
// Updating it is a code release; clients cannot supply URLs, commands or digests.
package runtimecatalog

import (
	"path/filepath"
	"slices"
	"strings"
)

type Release struct {
	ID      string `json:"id"`
	Family  string `json:"family"`
	Version string `json:"version"`
	Series  string `json:"series"`
	Channel string `json:"channel"`
	URL     string `json:"source_url"`
	SHA256  string `json:"sha256,omitempty"`
	Source  string `json:"source"`
}

var PHP = append(slices.Clone(phpSecurity20261119), []Release{
	{"php-8.2.35", "php", "8.2.35", "8.2", "security", "https://www.php.net/distributions/php-8.2.35.tar.gz", "9db4204f0a2d1911277ae832185e07bb4c3b3559772753a70d2968ca346d6910", "PHP 官方源码 · 2026-10-21 官方 SHA-256 核对"},
	{"php-8.3.36", "php", "8.3.36", "8.3", "security", "https://www.php.net/distributions/php-8.3.36.tar.gz", "c93f3441f87f6ab156bef4432db215d7e61ca2c0183bb3a2aa28d9886ab59f53", "PHP 官方源码 · 2026-10-21 官方 SHA-256 核对"},
	{"php-8.4.27", "php", "8.4.27", "8.4", "active", "https://www.php.net/distributions/php-8.4.27.tar.gz", "5bafed9994c1a49796b25b5f61c22c9183bfe046b6acc7b363842d03c77f972f", "PHP 官方源码 · 2026-10-21 官方 SHA-256 核对"},
	{"php-8.5.12", "php", "8.5.12", "8.5", "active", "https://www.php.net/distributions/php-8.5.12.tar.gz", "81a0f450349e84b08eb43faa85f8a4c835684f3cc1c50471775d1317a046c525", "PHP 官方源码 · 2026-10-21 官方 SHA-256 核对"},
	{"php-8.2.33", "php", "8.2.33", "8.2", "security", "https://www.php.net/distributions/php-8.2.33.tar.gz", "9a525d4db1237ede408e454b46f5a93b9e45d83d71753592e3f921903d917e07", "PHP 官方源码 · 2026-09-08 固定清单"},
	{"php-8.3.33", "php", "8.3.33", "8.3", "security", "https://www.php.net/distributions/php-8.3.33.tar.gz", "f43566da482abeb1614a512dabeda74967847ce8e176a977390d7a115e7812fd", "PHP 官方源码 · 2026-09-08 固定清单"},
	{"php-8.4.25", "php", "8.4.25", "8.4", "active", "https://www.php.net/distributions/php-8.4.25.tar.gz", "5cde1da976b728fa09e6b549a4c8afcd0c180337028dacf34f73b11be50253db", "PHP 官方源码 · 2026-09-08 固定清单"},
	{"php-8.5.10", "php", "8.5.10", "8.5", "active", "https://www.php.net/distributions/php-8.5.10.tar.gz", "f5c0ac99b85b3d677de475c2e4f509f9b4f54663f3ee5a84d6d9481a521d4100", "PHP 官方源码 · 2026-09-08 固定清单"},
}...)

// These hashes were verified against the official detached PGP signatures.
// New 1.30.6/1.31.8: D6786CE303D9A9022998DC6CC8464D549AF75C0A (pluknet.key).
// Historical identities remain unchanged: 43387825DDB1BB97EC36BA5D007C8D7C15D87369 (arut.key).
var Nginx = []Release{
	{"nginx-1.30.6", "nginx", "1.30.6", "1.30", "stable", "https://nginx.org/download/nginx-1.30.6.tar.gz", "3cf46f5ed7504d460125866b7bea99fb357f31d887e2e63b35503310e9b8b6c8", "Nginx 官方源码 · PGP 签名核对 · D6786CE303D9A9022998DC6CC8464D549AF75C0A"},
	{"nginx-1.31.8", "nginx", "1.31.8", "1.31", "mainline", "https://nginx.org/download/nginx-1.31.8.tar.gz", "0652b760b3b772d2ec17b47c2fc15d9a95e6fe35cd5b877eadc1a62d9bc75af1", "Nginx 官方源码 · PGP 签名核对 · D6786CE303D9A9022998DC6CC8464D549AF75C0A"},
	{"nginx-1.30.4", "nginx", "1.30.4", "1.30", "stable", "https://nginx.org/download/nginx-1.30.4.tar.gz", "4261dc90e9e47c1c4041276e9aaa3d48ebe2e664f728e14fa95ae6c67d57a08b", "Nginx 官方源码 · PGP 签名核对"},
	{"nginx-1.31.5", "nginx", "1.31.5", "1.31", "mainline", "https://nginx.org/download/nginx-1.31.5.tar.gz", "e951607d534836624bd36b6b45a71dbfb055237deae3738da6bbf3270dada279", "Nginx 官方源码 · PGP 签名核对"},
}

// Apache HTTP Server is built side by side and does not replace the global
// Nginx ingress. The digest is pinned from the official Apache SHA-256 file.
// 2.4.71: SHA-256 and detached PGP signature verified against the official
// httpd/KEYS signer 65B2D44FE74BD5E3DE3AC3F082781DE46D5954FA.
// Keep historical entries byte-identical so existing manifests remain readable.
var Apache = []Release{
	{"apache-2.4.71", "apache", "2.4.71", "2.4", "stable", "https://downloads.apache.org/httpd/httpd-2.4.71.tar.gz", "6b0433674ded858d2ac01e95345935ce127d5d287471762f0a7f10f4969cbfe8", "Apache HTTP Server 官方源码 · SHA-256 / PGP 核对 · 2026-11-11 安全更新"},
	{"apache-2.4.68", "apache", "2.4.68", "2.4", "stable", "https://downloads.apache.org/httpd/httpd-2.4.68.tar.gz", "ed9a9d4500fb48bb28eaffb3ba71d06ccf86d498fa13ab9f781da010cc488498", "Apache HTTP Server 官方源码 · 官方 SHA-256 清单"},
}

// Docker is installed from Debian's signed repository at an exact reviewed
// package version. It is host software rather than a side-by-side runtime.
var Docker = []Release{
	{"docker-debian-26.1.5", "docker", "26.1.5", "26", "debian", "https://packages.debian.org/trixie/docker.io", "", "Debian 13 官方仓库软件包 · 固定包版本"},
	{"docker-ce-29.10.1-trixie", "docker", "29.10.1", "29", "official", "https://docs.docker.com/engine/install/debian/", "", "Docker 官方签名仓库 · Debian 13 固定包版本 · 2026-11-24 安全修订"},
	{"docker-ce-29.10.1-bookworm", "docker", "29.10.1", "29", "official", "https://docs.docker.com/engine/install/debian/", "", "Docker 官方签名仓库 · Debian 12 固定包版本 · 2026-11-24 安全修订"},
	{"docker-ce-29.10.1-jammy", "docker", "29.10.1", "29", "official", "https://docs.docker.com/engine/install/ubuntu/", "", "Docker 官方签名仓库 · Ubuntu 22.04 固定包版本 · 2026-11-24 安全修订"},
	{"docker-ce-29.10.1-noble", "docker", "29.10.1", "29", "official", "https://docs.docker.com/engine/install/ubuntu/", "", "Docker 官方签名仓库 · Ubuntu 24.04 固定包版本 · 2026-11-24 安全修订"},
	{"docker-ce-29.10.1-resolute", "docker", "29.10.1", "29", "official", "https://docs.docker.com/engine/install/ubuntu/", "", "Docker 官方签名仓库 · Ubuntu 26.04 固定包版本 · 2026-11-24 安全修订"},
	{"docker-ce-29.8.2-bookworm", "docker", "29.8.2", "29", "official", "https://docs.docker.com/engine/install/debian/", "", "Docker 官方签名仓库 · Debian 12 固定包版本"},
	{"docker-ce-29.8.2-jammy", "docker", "29.8.2", "29", "official", "https://docs.docker.com/engine/install/ubuntu/", "", "Docker 官方签名仓库 · Ubuntu 22.04 固定包版本"},
	{"docker-ce-29.8.2-noble", "docker", "29.8.2", "29", "official", "https://docs.docker.com/engine/install/ubuntu/", "", "Docker 官方签名仓库 · Ubuntu 24.04 固定包版本"},
	{"docker-ce-29.8.2-resolute", "docker", "29.8.2", "29", "official", "https://docs.docker.com/engine/install/ubuntu/", "", "Docker 官方签名仓库 · Ubuntu 26.04 固定包版本"},
}

const DockerEnginePackage = "docker.io"
const DockerEnginePackageVersion = "26.1.5+dfsg1-9+deb13u1"
const DockerCLIPackage = "docker-cli"
const DockerCLIPackageVersion = "26.1.5+dfsg1-9+deb13u1"
const DockerComposePackage = "docker-compose"
const DockerComposePackageVersion = "2.26.1-4"

type DockerInstallSpec struct {
	ReleaseID      string
	Packages       []string
	EngineVersion  string
	ComposeVersion string
	ExternalRepo   bool
	Distribution   string
	Codename       string
}

func DockerSpecOn(major string) (DockerInstallSpec, bool) {
	major = strings.TrimPrefix(major, "debian-")
	switch major {
	case "12":
		return dockerOfficialSpec("debian", "bookworm", "~debian.12~bookworm"), true
	case "13":
		return dockerOfficialSpec("debian", "trixie", "~debian.13~trixie"), true
	case "ubuntu-22.04", "ubuntu-24.04", "ubuntu-26.04":
		version := strings.TrimPrefix(major, "ubuntu-")
		codename := map[string]string{"22.04": "jammy", "24.04": "noble", "26.04": "resolute"}[version]
		suffix := "~ubuntu." + version + "~" + codename
		return dockerOfficialSpec("ubuntu", codename, suffix), true
	default:
		return DockerInstallSpec{}, false
	}
}

func dockerDebian13HistoricalSpec() DockerInstallSpec {
	return DockerInstallSpec{
		ReleaseID: "docker-debian-26.1.5", EngineVersion: "26.1.5+dfsg1", ComposeVersion: "2.26.1-4",
		Packages: []string{
			DockerEnginePackage + "=" + DockerEnginePackageVersion,
			DockerCLIPackage + "=" + DockerCLIPackageVersion,
			DockerComposePackage + "=" + DockerComposePackageVersion,
		},
	}
}

// The current packages were verified in Docker's signed stable AMD64 and
// ARM64 indexes for Debian bookworm, trixie and Ubuntu jammy, noble and resolute.
func dockerOfficialSpec(distribution, codename, suffix string) DockerInstallSpec {
	return dockerOfficialPackages(distribution, codename, suffix, "29.10.1", "2.4.2-4", "0.39.1", "5.8.1")
}

func dockerOfficialPackages(distribution, codename, suffix, engine, containerdPackage, buildx, compose string) DockerInstallSpec {
	return DockerInstallSpec{
		ReleaseID:      "docker-ce-" + engine + "-" + codename,
		EngineVersion:  engine,
		ComposeVersion: compose,
		ExternalRepo:   true,
		Distribution:   distribution,
		Codename:       codename,
		Packages: []string{
			"docker-ce=5:" + engine + "-1" + suffix,
			"docker-ce-cli=5:" + engine + "-1" + suffix,
			"containerd.io=" + containerdPackage + suffix,
			"docker-buildx-plugin=" + buildx + "-1" + suffix,
			"docker-compose-plugin=" + compose + "-1" + suffix,
		},
	}
}

// DockerObservedSpecOn reads installation records written before the current
// fixed package set. Only the current DockerSpecOn is admitted for a new job.
func DockerObservedSpecOn(platform, releaseID string) (DockerInstallSpec, bool) {
	current, ok := DockerSpecOn(platform)
	if !ok || current.ReleaseID == releaseID {
		return current, ok
	}
	if current.Codename == "trixie" && releaseID == "docker-debian-26.1.5" {
		return dockerDebian13HistoricalSpec(), true
	}
	if !current.ExternalRepo || current.Codename == "trixie" || releaseID != "docker-ce-29.8.2-"+current.Codename {
		return DockerInstallSpec{}, false
	}
	_, suffix, found := strings.Cut(current.Packages[0], "-1")
	if !found {
		return DockerInstallSpec{}, false
	}
	return dockerOfficialPackages(current.Distribution, current.Codename, suffix, "29.8.2", "2.3.6-1", "0.37.1", "5.6.0"), true
}

// DockerEngineVersion recognizes an exact current or historical runtime.
// DockerSpecOn controls new installation independently.
func DockerEngineVersion(release Release) (string, bool) {
	for _, candidate := range Docker {
		if candidate.ID != release.ID || candidate.Family != release.Family || candidate.Version != release.Version {
			continue
		}
		if candidate.ID == "docker-debian-26.1.5" {
			return "26.1.5+dfsg1", true
		}
		return candidate.Version, true
	}
	return "", false
}

func All() []Release {
	all := PHPReleases()
	all = append(all, Nginx...)
	all = append(all, Apache...)
	all = append(all, Redis...)
	all = append(all, Node()...)
	all = append(all, MariaDB()...)
	all = append(all, Docker...)
	return append(all, MySQL()...)
}
func Find(id string) (Release, bool) {
	for _, r := range All() {
		if r.ID == id {
			return r, true
		}
	}
	return Release{}, false
}
func (r Release) Prefix() string { return filepath.Join("/opt/panel/runtimes", r.Family, r.Version) }
func (r Release) CLI() string {
	if r.Family == "nginx" {
		return filepath.Join(r.Prefix(), "sbin/nginx")
	}
	if r.Family == "apache" {
		return filepath.Join(r.Prefix(), "bin/httpd")
	}
	if r.Family == "mysql" {
		return filepath.Join(r.Prefix(), "bin/mysql")
	}
	if r.Family == "mariadb" {
		return filepath.Join(r.Prefix(), "bin/mariadb")
	}
	if r.Family == "docker" {
		return "/usr/bin/docker"
	}
	if r.Family == "redis" {
		return filepath.Join(r.Prefix(), "bin/redis-server")
	}
	if r.Family == "node" {
		return filepath.Join(r.Prefix(), "bin/node")
	}
	return filepath.Join(r.Prefix(), "bin/php")
}
func (r Release) FPM() string { return filepath.Join(r.Prefix(), "sbin/php-fpm") }
