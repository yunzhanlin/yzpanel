//go:build linux

package executor

import (
	"archive/zip"
	"context"
	"encoding/json"
	"errors"
	"local/panel/internal/core"
	"local/panel/internal/runtimecatalog"
	"os"
	"path"
	"runtime"
	"sort"
	"strings"
	"time"
)

type recoveryWebPlan struct {
	Sites        []core.Site
	Backups      map[string]recoverySetMember
	Certificates map[string][]byte // authenticated, private; never journaled
	NginxID      string
	NginxConfig  []byte
}

func buildRecoveryWebPlan(ctx context.Context, v verifiedSystemBundle, m recoverySetManifest) (recoveryWebPlan, error) {
	p := recoveryWebPlan{Backups: map[string]recoverySetMember{}, Certificates: map[string][]byte{}}
	if v.manifest.Arch != runtime.GOARCH {
		return p, errors.New("website recovery architecture differs")
	}
	db, err := openRecoverySnapshot(ctx, v.files["var/lib/panel/panel.db"])
	if err != nil {
		return p, err
	}
	defer db.Close()
	s := &core.Store{DB: db}
	p.Sites, err = s.Sites()
	if err != nil {
		return p, err
	}
	if len(p.Sites) > recoveryPreviewLimit {
		return p, errors.New("too many recovery websites")
	}
	ids := map[string]bool{}
	domains := map[string]bool{}
	for _, site := range p.Sites {
		if !core.ValidID(site.ID) || !core.ValidDomain(site.Domain) || ids[site.ID] || (site.Status != "running" && site.Status != "stopped") || core.ValidateSiteSettings(site.Settings, site.Domain, site.PHPVersionID) != nil {
			return p, errors.New("invalid snapshot website identity or settings")
		}
		ids[site.ID] = true
		for _, d := range append([]string{site.Domain}, site.Settings.Domains...) {
			if domains[d] {
				return p, errors.New("duplicate snapshot website domain")
			}
			domains[d] = true
		}
		if site.PHPVersionID != "" {
			r, ok := runtimecatalog.Find(site.PHPVersionID)
			if !ok || r.Family != "php" {
				return p, errors.New("unknown snapshot PHP release")
			}
		}
		if site.Settings.TLS != nil {
			id := site.Settings.TLS.CertificateID
			if !core.ValidID(id) {
				return p, errors.New("invalid snapshot certificate identity")
			}
			base := "etc/panel/certificates/" + id + "/"
			var saved core.Certificate
			if json.Unmarshal(v.files[base+"manifest.json"], &saved) != nil || saved.ID != id {
				return p, errors.New("snapshot certificate manifest differs")
			}
			cert, e := core.ParseCertificate(string(v.files[base+"chain.pem"]), string(v.files[base+"key.pem"]), time.Now())
			if e != nil || cert.Fingerprint != saved.Fingerprint || cert.ChainSHA != saved.ChainSHA || cert.ValidateDomains(site.Domain, site.Settings.Domains, time.Now()) != nil {
				return p, errors.New("snapshot certificate cannot serve this website")
			}
			for _, name := range []string{"chain.pem", "key.pem", "manifest.json"} {
				p.Certificates[base+name] = v.files[base+name]
			}
		}
	}
	for _, member := range m.Members {
		if member.Kind != "site" {
			continue
		}
		if member.Site == nil || !ids[member.Site.SiteID] || p.Backups[member.Site.SiteID].Site != nil || member.Path != "backups/sites/"+member.Site.SiteID+"/"+member.Site.ID+".zip" {
			return p, errors.New("website member does not match snapshot")
		}
		p.Backups[member.Site.SiteID] = member
	}
	if len(p.Backups) != len(p.Sites) {
		return p, errors.New("every unarchived website needs its authenticated backup")
	}
	var selected nginxSelection
	if raw, ok := v.files["etc/panel/nginx/active.json"]; ok {
		if json.Unmarshal(raw, &selected) != nil {
			return p, errors.New("invalid snapshot Nginx selection")
		}
		p.NginxConfig = raw
	} else {
		selected.ID = "nginx-system"
		p.NginxConfig = []byte(`{"id":"nginx-system"}`)
	}
	if selected.ID != "nginx-system" {
		r, ok := runtimecatalog.Find(selected.ID)
		if !ok || r.Family != "nginx" {
			return p, errors.New("invalid snapshot Nginx release")
		}
	}
	p.NginxID = selected.ID
	sort.Slice(p.Sites, func(i, j int) bool { return p.Sites[i].ID < p.Sites[j].ID })
	return p, nil
}

type recoveryWebZIP struct {
	Reader      *zip.Reader
	Directories map[string]os.FileMode
}

// Validate all central-directory names and bounds before a target is writable.
func planRecoveryWebZIP(file *os.File, backup core.SiteBackup) (recoveryWebZIP, error) {
	out := recoveryWebZIP{Directories: map[string]os.FileMode{".": 0750}}
	st, err := file.Stat()
	if err != nil {
		return out, err
	}
	zr, err := zip.NewReader(file, st.Size())
	if err != nil {
		return out, err
	}
	if len(zr.File) > 100000 || len(zr.File) != backup.Files {
		return out, errors.New("website archive entry count differs")
	}
	seen := map[string]bool{}
	regular := map[string]bool{}
	var total uint64
	for _, z := range zr.File {
		name := strings.TrimSuffix(z.Name, "/")
		if !strings.HasPrefix(name, "public/") {
			return out, errors.New("website archive is outside public")
		}
		rel := strings.TrimPrefix(name, "public/")
		if !core.ValidFilePath(rel, false) || path.Clean(rel) != rel || seen[rel] || !z.Mode().IsDir() && !z.Mode().IsRegular() {
			return out, errors.New("website archive has duplicate, unsafe or special entry")
		}
		seen[rel] = true
		if z.Mode().IsDir() {
			if z.UncompressedSize64 != 0 {
				return out, errors.New("nonempty archive directory")
			}
			out.Directories[rel] = (z.Mode().Perm() & 0755) | 0700
		} else {
			if z.UncompressedSize64 > uint64(2*1024*1024*1024)-total {
				return out, errors.New("website archive exceeds 2 GiB")
			}
			total += z.UncompressedSize64
			regular[rel] = true
		}
		for parent := path.Dir(rel); parent != "."; parent = path.Dir(parent) {
			if _, ok := out.Directories[parent]; !ok {
				out.Directories[parent] = 0755
			}
		}
	}
	for name := range regular {
		if _, ok := out.Directories[name]; ok {
			return out, errors.New("website archive file/directory conflict")
		}
	}
	if int64(total) != backup.SourceBytes {
		return out, errors.New("website archive uncompressed length differs")
	}
	out.Reader = zr
	return out, nil
}
