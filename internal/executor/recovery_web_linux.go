//go:build linux

package executor

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"local/panel/internal/core"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

type RecoveryWebReport struct {
	SetID                      string `json:"set_id"`
	SnapshotSHA256             string `json:"snapshot_sha256"`
	Phase                      string `json:"phase"`
	Sites                      int    `json:"sites"`
	ArchivedSitesExcluded      int    `json:"archived_sites_excluded"`
	WebsitesReconstructed      bool   `json:"websites_reconstructed"`
	ControlMetadataApplied     bool   `json:"control_metadata_applied"`
	SourceServiceIntentApplied bool   `json:"source_service_intent_applied"`
	WholeMachineRestored       bool   `json:"whole_machine_restored"`
}
type recoveryWebSiteState struct {
	Phase        string            `json:"phase"`
	HomeDevice   uint64            `json:"home_device"`
	HomeInode    uint64            `json:"home_inode"`
	UID          uint32            `json:"uid"`
	GID          uint32            `json:"gid"`
	PublicDevice uint64            `json:"public_device"`
	PublicInode  uint64            `json:"public_inode"`
	StageDevice  uint64            `json:"stage_device"`
	StageInode   uint64            `json:"stage_inode"`
	TreeSHA256   string            `json:"tree_sha256"`
	JobID        string            `json:"job_id"`
	AttemptID    string            `json:"attempt_id"`
	Configs      map[string]string `json:"configs"`
}
type recoveryWebJournal struct {
	Report RecoveryWebReport               `json:"report"`
	Stage  string                          `json:"staging_directory"`
	Sites  map[string]recoveryWebSiteState `json:"sites"`
}

func recoveryWebOwnedHome(base *os.Root, id string, state recoveryWebSiteState) (*os.Root, error) {
	f, err := openRootPathNoLinks(base, id, os.O_RDONLY|unix.O_DIRECTORY, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var st unix.Stat_t
	if err = unix.Fstat(int(f.Fd()), &st); err != nil {
		return nil, err
	}
	if st.Uid != 0 || st.Mode&07777 != 0755 || uint64(st.Dev) != state.HomeDevice || st.Ino != state.HomeInode {
		return nil, errors.New("reserved website home changed; preserve it")
	}
	return os.OpenRoot("/proc/self/fd/" + strconv.Itoa(int(f.Fd())))
}

func recoveryWebPublic(ctx context.Context, home *os.Root, state recoveryWebSiteState) (string, error) {
	f, err := openRootPathNoLinks(home, "public", os.O_RDONLY|unix.O_DIRECTORY, 0)
	if err != nil {
		return "", err
	}
	defer f.Close()
	var st unix.Stat_t
	if err = unix.Fstat(int(f.Fd()), &st); err != nil {
		return "", err
	}
	if uint64(st.Dev) != state.PublicDevice || st.Ino != state.PublicInode {
		return "", errors.New("restored website public inode changed")
	}
	root, err := os.OpenRoot("/proc/self/fd/" + strconv.Itoa(int(f.Fd())))
	if err != nil {
		return "", err
	}
	defer root.Close()
	return recoveryWebTreeDigest(ctx, root, state.UID, state.GID)
}

func recoveryWebConfigDigest(name string) (string, error) {
	root, err := os.OpenRoot("/")
	if err != nil {
		return "", err
	}
	defer root.Close()
	f, err := openRootPathNoLinks(root, strings.TrimPrefix(name, "/"), os.O_RDONLY, 0)
	if err != nil {
		return "", err
	}
	defer f.Close()
	var st unix.Stat_t
	if err = unix.Fstat(int(f.Fd()), &st); err != nil {
		return "", err
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG || st.Uid != 0 || st.Nlink != 1 || st.Mode&0022 != 0 || st.Size < 0 || st.Size > 256*1024 {
		return "", errors.New("website configuration ownership/type differs")
	}
	b, err := os.ReadFile("/proc/self/fd/" + strconv.Itoa(int(f.Fd())))
	if err != nil {
		return "", err
	}
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:]), nil
}

// Recovery uses authenticated ZIPs and the normal site/PHP/Apache adapters.
// Core stays stopped until the separate control/config phases are ready.
func RestoreRecoveryWeb(ctx context.Context, stage, passFile, work string) (RecoveryWebReport, error) {
	return withRecoveryPassphrase(passFile, func(password string) (RecoveryWebReport, error) {
		return restoreRecoveryWebPassword(ctx, stage, password, work)
	})
}

func restoreRecoveryWebPassword(ctx context.Context, stage, password, work string) (report RecoveryWebReport, ret error) {
	if os.Geteuid() != 0 {
		return report, errors.New("website recovery requires root")
	}
	v, m, _, err := loadRecoveryMySQLInputsPassword(ctx, stage, password)
	if err != nil {
		return report, err
	}
	plan, err := buildRecoveryWebPlan(ctx, v, m)
	if err != nil {
		return report, err
	}
	if err = requirePristineRecoveryMySQL(ctx); err != nil {
		return report, err
	}
	if _, err = nginxReleaseBinary(plan.NginxID); err != nil {
		return report, err
	}
	for _, site := range plan.Sites {
		if site.PHPVersionID != "" {
			if _, err = LoadRuntime(site.PHPVersionID); err != nil {
				return report, err
			}
		}
	}
	// Hold every authenticated ZIP through validation and extraction.
	inputs := map[string]*os.File{}
	archives := map[string]recoveryWebZIP{}
	defer func() {
		for _, f := range inputs {
			f.Close()
		}
	}()
	for _, site := range plan.Sites {
		f, e := openRecoveryStagedMember(ctx, stage, plan.Backups[site.ID])
		if e != nil {
			return report, e
		}
		inputs[site.ID] = f
		archives[site.ID], e = planRecoveryWebZIP(f, *plan.Backups[site.ID].Site)
		if e != nil {
			return report, e
		}
	}
	anchor, err := openPrivateBackupRoot(work)
	if err != nil {
		return report, err
	}
	defer anchor.Close()
	lockfd, err := unix.Openat(int(anchor.Fd()), "web-recovery.lock", unix.O_RDWR|unix.O_CREAT|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0600)
	if err != nil {
		return report, err
	}
	lock := os.NewFile(uintptr(lockfd), "web-recovery.lock")
	defer lock.Close()
	info, err := lock.Stat()
	if err != nil || privateBackupEntry(info, false) != nil || info.Mode().Perm() != 0600 {
		return report, errors.New("unsafe website recovery lock")
	}
	if err = unix.Flock(lockfd, unix.LOCK_EX|unix.LOCK_NB); err != nil {
		return report, errors.New("website recovery workspace is busy")
	}
	defer unix.Flock(lockfd, unix.LOCK_UN)
	j := recoveryWebJournal{Report: RecoveryWebReport{SetID: m.ID, SnapshotSHA256: v.digest, Phase: "prepared", Sites: len(plan.Sites), ArchivedSitesExcluded: m.ArchivedSitesExcluded}, Stage: stage, Sites: map[string]recoveryWebSiteState{}}
	journal := filepath.Join(work, "web-reconstruction.json")
	if raw, e := readPrivateSystemRestoreFile(journal, 2*1024*1024); e == nil {
		if json.Unmarshal(raw, &j) != nil || j.Report.SetID != m.ID || j.Report.SnapshotSHA256 != v.digest || j.Stage != stage || j.Sites == nil || j.Report.ControlMetadataApplied || j.Report.WholeMachineRestored || j.Report.SourceServiceIntentApplied {
			return report, errors.New("website recovery journal belongs to other inputs")
		}
	} else if !errors.Is(e, os.ErrNotExist) {
		return report, e
	}
	save := func() error {
		if e := writeJSON(journal, j); e != nil {
			return e
		}
		return anchor.Sync()
	}
	finished := j.Report.WebsitesReconstructed
	if j.Report.Sites != len(plan.Sites) || j.Report.ArchivedSitesExcluded != m.ArchivedSitesExcluded || finished && (j.Report.Phase != "websites_complete" || len(j.Sites) != len(plan.Sites)) {
		return report, errors.New("website recovery journal coverage differs")
	}
	bound := map[string]bool{}
	for _, site := range plan.Sites {
		bound[site.ID] = true
	}
	for id, state := range j.Sites {
		if !bound[id] || !core.ValidID(state.JobID) || !core.ValidID(state.AttemptID) || state.UID == 0 || state.GID == 0 || state.HomeDevice == 0 || state.HomeInode == 0 || finished && state.Phase != "complete" {
			return report, errors.New("website recovery journal resource identity differs")
		}
	}
	if !finished {
		if err = save(); err != nil {
			return report, err
		}
	}
	defer func() {
		report = j.Report
		if ret != nil && !finished {
			j.Report.Phase = "needs_attention"
			_ = save()
			report = j.Report
		}
	}()
	base, err := os.OpenRoot("/srv/panel/sites")
	if err != nil {
		return report, err
	}
	defer base.Close()
	webgroup, err := user.LookupGroup("www-data")
	if err != nil {
		return report, err
	}
	webgid, err := strconv.Atoi(webgroup.Gid)
	if err != nil || webgid < 1 {
		return report, errors.New("invalid web service group")
	}
	service := New(Config{SitesDir: "/srv/panel/sites", ConfDir: "/etc/panel/sites-enabled", StateDir: "/var/lib/panel-executor", NginxBin: "/usr/sbin/nginx"})
	if !finished {
		for name, data := range plan.Certificates {
			mode := os.FileMode(0600)
			if strings.HasSuffix(name, "/chain.pem") {
				mode = 0644
			}
			if err = recoveryWebNewConfig(name, data, mode); err != nil {
				return report, err
			}
		}
		if err = recoveryWebNewConfig("etc/panel/nginx/active.json", plan.NginxConfig, 0600); err != nil {
			return report, err
		}
		if _, err = service.checkNginxConfig(ctx); err != nil {
			return report, err
		}
		if _, err = RunCommand(ctx, "/usr/bin/systemctl", "start", "nginx.service"); err != nil {
			return report, err
		}
	}
	for _, site := range plan.Sites {
		state := j.Sites[site.ID]
		if state.Phase == "" {
			if _, e := base.Lstat(site.ID); !errors.Is(e, os.ErrNotExist) {
				return report, errors.New("website home already exists; refusing to adopt it")
			}
			if err = PrepareSiteUser(site.ID); err != nil {
				return report, err
			}
			account, e := user.Lookup(siteUser(site.ID))
			if e != nil {
				return report, e
			}
			uid, e := strconv.Atoi(account.Uid)
			if e != nil || uid < 1 {
				return report, errors.New("invalid recovered website account")
			}
			if err = mkdirRootPathNoLinks(base, site.ID, 0755); err != nil {
				return report, err
			}
			f, e := openRootPathNoLinks(base, site.ID, os.O_RDONLY|unix.O_DIRECTORY, 0)
			if e != nil {
				return report, e
			}
			var st unix.Stat_t
			e = f.Chmod(0755)
			if e == nil {
				e = unix.Fstat(int(f.Fd()), &st)
			}
			if e == nil {
				e = f.Sync()
			}
			f.Close()
			if e != nil {
				return report, e
			}
			state = recoveryWebSiteState{Phase: "reserved", HomeDevice: uint64(st.Dev), HomeInode: st.Ino, UID: uint32(uid), GID: uint32(webgid), JobID: core.ID(), AttemptID: core.ID()}
			j.Sites[site.ID] = state
			if err = save(); err != nil {
				return report, err
			}
		}
		home, e := recoveryWebOwnedHome(base, site.ID, state)
		if e != nil {
			return report, e
		}
		// Close per-site descriptors promptly, including on every error path.
		e = func() error {
			defer home.Close()
			if state.Phase == "reserved" {
				marker, _ := json.Marshal(map[string]string{"id": site.ID, "domain": site.Domain})
				if old, e := home.ReadFile(".panel-site.json"); e == nil {
					if string(old) != string(marker) {
						return errors.New("reserved website marker differs")
					}
				} else if errors.Is(e, os.ErrNotExist) {
					if e = home.WriteFile(".panel-site.json", marker, 0600); e != nil {
						return e
					}
				} else {
					return e
				}
				if e = mkdirRootPathNoLinks(home, ".recovery-public", 0700); e != nil {
					return e
				}
				f, e := openRootPathNoLinks(home, ".recovery-public", os.O_RDONLY|unix.O_DIRECTORY, 0)
				if e != nil {
					return e
				}
				var st unix.Stat_t
				e = unix.Fstat(int(f.Fd()), &st)
				f.Close()
				if e != nil {
					return e
				}
				state.StageDevice, state.StageInode = uint64(st.Dev), st.Ino
				state.Phase = "extracting"
				j.Sites[site.ID] = state
				if e = save(); e != nil {
					return e
				}
			}
			if state.Phase == "extracting" {
				f, e := openRootPathNoLinks(home, ".recovery-public", os.O_RDONLY|unix.O_DIRECTORY, 0)
				if e != nil {
					return e
				}
				var st unix.Stat_t
				e = unix.Fstat(int(f.Fd()), &st)
				if e == nil && (uint64(st.Dev) != state.StageDevice || st.Ino != state.StageInode) {
					e = errors.New("reserved public extraction directory changed")
				}
				if e == nil {
					e = extractRecoveryWebZIP(ctx, archives[site.ID], f, int(state.UID), int(state.GID))
				}
				if e == nil {
					e = unix.Fstat(int(f.Fd()), &st)
				}
				e = errors.Join(e, f.Close())
				if e != nil {
					return e
				}
				state.PublicDevice = uint64(st.Dev)
				state.PublicInode = st.Ino
				staged, e := home.OpenRoot(".recovery-public")
				if e != nil {
					return e
				}
				state.TreeSHA256, e = recoveryWebTreeDigest(ctx, staged, state.UID, state.GID)
				staged.Close()
				if e != nil {
					return e
				}
				state.Phase = "extracted"
				j.Sites[site.ID] = state
				if e = save(); e != nil {
					return e
				}
			}
			if state.Phase == "extracted" {
				// Publication is no-replace and restartable by the recorded inode.
				if _, e := home.Lstat("public"); errors.Is(e, os.ErrNotExist) {
					f, e := home.Open(".")
					if e != nil {
						return e
					}
					e = unix.Renameat2(int(f.Fd()), ".recovery-public", int(f.Fd()), "public", unix.RENAME_NOREPLACE)
					if e == nil {
						e = f.Sync()
					}
					e = errors.Join(e, f.Close())
					if e != nil {
						return e
					}
				} else if e != nil {
					return e
				}
				state.Phase = "public_published"
				j.Sites[site.ID] = state
				if e = save(); e != nil {
					return e
				}
			}
			actual, e := recoveryWebPublic(ctx, home, state)
			if e != nil {
				return e
			}
			if actual != state.TreeSHA256 {
				return errors.New("restored website data changed; refusing to replay extraction")
			}
			if state.Phase == "complete" {
				for name, want := range state.Configs {
					actual, e := recoveryWebConfigDigest(name)
					if e != nil || actual != want {
						return errors.New("completed website configuration changed; preserving it")
					}
				}
				return nil
			}
			if finished || state.Phase != "public_published" {
				return errors.New("invalid website recovery phase")
			}
			in := core.ApplyRequest{Site: site, Enabled: site.Status == "running", JobID: state.JobID, AttemptID: state.AttemptID}
			// Include only already restored peers, so Apache cannot activate roots
			// that are still absent. The final apply includes every recovered peer.
			for _, peer := range plan.Sites {
				if j.Sites[peer.ID].Phase == "complete" || peer.ID == site.ID {
					in.Sites = append(in.Sites, peer)
				}
			}
			if _, e = service.applySite(ctx, in, true); e != nil {
				return e
			}
			actual, e = recoveryWebPublic(ctx, home, state)
			if e != nil || actual != state.TreeSHA256 {
				return errors.New("site apply changed restored public data")
			}
			state.Configs = map[string]string{}
			names := []string{filepath.Join("/etc/panel/sites-enabled", site.ID+".conf")}
			if site.PHPVersionID != "" {
				names = append(names, filepath.Join(phpConfigRoot, "bindings", site.ID+".json"), filepath.Join(phpConfigRoot, poolID(site), "fpm.conf"), filepath.Join(phpConfigRoot, poolID(site), "pool.json"))
			}
			for _, name := range names {
				state.Configs[name], e = recoveryWebConfigDigest(name)
				if e != nil {
					return e
				}
			}
			state.Phase = "complete"
			j.Sites[site.ID] = state
			return save()
		}()
		if e != nil {
			return report, e
		}
	}
	if !finished {
		j.Report.Phase = "websites_complete"
		j.Report.WebsitesReconstructed = true
		if err = save(); err != nil {
			return report, err
		}
	}
	return j.Report, nil
}
