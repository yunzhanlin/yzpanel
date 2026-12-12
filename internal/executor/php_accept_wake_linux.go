//go:build linux

package executor

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"local/panel/internal/core"
	"local/panel/internal/runtimecatalog"
	"log"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

type phpAcceptQueue struct {
	instance string
	inode    uint64 // Kernel socket identity, distinct from filesystem inode.
	waiting  int
}

func parsePHPAcceptQueues(output string) ([]phpAcceptQueue, error) {
	if len(output) > 1024*1024 {
		return nil, errors.New("Unix socket observation exceeds limit")
	}
	rows, seen := []phpAcceptQueue{}, map[string]bool{}
	for _, line := range strings.Split(output, "\n") {
		f := strings.Fields(line)
		if len(f) < 8 || f[0] != "u_str" || f[1] != "LISTEN" || !strings.HasPrefix(f[4], "/run/panel-php-") || !strings.HasSuffix(f[4], "/fpm.sock") {
			continue
		}
		instance := strings.TrimSuffix(strings.TrimPrefix(f[4], "/run/panel-php-"), "/fpm.sock")
		if len(instance) < 34 || !core.ValidID(instance[:32]) || instance[32] != '-' {
			continue
		}
		release, suffix, configured := strings.Cut(instance[33:], "-cfg-")
		r, ok := runtimecatalog.Find(release)
		if !ok || r.Family != "php" || configured && (len(suffix) != 24 || !core.ValidID(suffix+"00000000")) {
			continue
		}
		if seen[instance] {
			return nil, errors.New("duplicate managed socket path")
		}
		seen[instance] = true
		waiting, e1 := strconv.Atoi(f[2])
		inode, e2 := strconv.ParseUint(f[5], 10, 64)
		if e1 != nil || e2 != nil || waiting < 0 || waiting > 65535 || inode == 0 {
			return nil, errors.New("invalid managed socket observation")
		}
		if waiting > 0 {
			rows = append(rows, phpAcceptQueue{instance, inode, waiting})
		}
		if len(seen) > 2048 {
			return nil, errors.New("managed socket count exceeds limit")
		}
	}
	return rows, nil
}

type phpAcceptWakeSnapshot struct {
	queue       phpAcceptQueue
	site        core.Site
	pid         int
	startTime   uint64
	directory   unix.Stat_t
	socket      unix.Stat_t
	bindingHash string
	configHash  string
}

func (p phpAcceptWakeSnapshot) identity() string {
	return fmt.Sprintf("%s/%d/%d/%d/%d/%d/%d/%d/%s/%s", p.queue.instance, p.pid, p.startTime, p.queue.inode, p.directory.Dev, p.directory.Ino, p.socket.Dev, p.socket.Ino, p.bindingHash, p.configHash)
}

func phpWakeReadPrivate(dir *os.File, name string, limit int64) ([]byte, error) {
	f, err := openPrivateBackupFile(dir, name)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil || len(b) < 1 || int64(len(b)) > limit {
		return nil, errors.New("PHP wake record unavailable or oversized")
	}
	return b, nil
}

func phpWakeReadConfig(dir *os.File) ([]byte, error) {
	fd, err := unix.Openat(int(dir.Fd()), "fpm.conf", unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), "fpm.conf")
	defer f.Close()
	var st unix.Stat_t
	if unix.Fstat(fd, &st) != nil || st.Mode&unix.S_IFMT != unix.S_IFREG || st.Uid != 0 || st.Nlink != 1 || st.Mode&0777 != 0600 && st.Mode&0777 != 0640 || st.Size < 1 || st.Size > 131072 {
		return nil, errors.New("untrusted PHP configuration file")
	}
	b, err := io.ReadAll(io.LimitReader(f, 131073))
	if err != nil || len(b) < 1 || len(b) > 131072 {
		return nil, errors.New("PHP configuration unavailable or oversized")
	}
	return b, nil
}

func phpWakeReadSite(dir *os.File, instance string) (core.Site, []byte, error) {
	site, raw, err := readPHPPoolBinding(dir, instance)
	if err != nil {
		return site, nil, err
	}
	if site.Settings.PHP != nil && site.Settings.PHP.ProcessManager == "dynamic" {
		return site, nil, errors.New("PHP socket has no matching ondemand binding")
	}
	return site, raw, nil
}

func readPHPPoolBinding(dir *os.File, instance string) (core.Site, []byte, error) {
	var site core.Site
	if len(instance) < 34 || !core.ValidID(instance[:32]) {
		return site, nil, errors.New("invalid PHP pool instance")
	}
	b, err := phpWakeReadPrivate(dir, instance[:32]+".json", 131072)
	if err != nil {
		return site, nil, err
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err = dec.Decode(&site); err != nil {
		return site, nil, errors.New("invalid PHP pool binding")
	}
	var extra any
	if dec.Decode(&extra) != io.EOF || !validPoolSite(site) || site.ID != instance[:32] || core.PHPInstanceID(site) != instance {
		return site, nil, errors.New("PHP pool has no matching binding")
	}
	return site, b, nil
}

func phpWakeUnitPID(props string, site core.Site) (int, error) {
	values := map[string]string{}
	for _, line := range strings.Split(strings.TrimSpace(props), "\n") {
		key, value, ok := strings.Cut(line, "=")
		_, duplicate := values[key]
		if !ok || duplicate {
			return 0, errors.New("invalid PHP unit observation")
		}
		values[key] = value
	}
	pid, err := strconv.Atoi(values["MainPID"])
	if err != nil || pid <= 1 || len(values) != 4 || values["ActiveState"] != "active" || values["SubState"] != "running" || values["ControlGroup"] != poolControlGroup(site) {
		return 0, errors.New("PHP pool is not the active managed unit")
	}
	return pid, nil
}

func phpWakeSocketAt(dir *os.File) (unix.Stat_t, error) {
	var st unix.Stat_t
	err := unix.Fstatat(int(dir.Fd()), "fpm.sock", &st, unix.AT_SYMLINK_NOFOLLOW)
	// The parent is root-only writable; a website cannot replace this socket.
	// The socket itself is either root or Debian www-data owned.
	if err == nil && (st.Mode&unix.S_IFMT != unix.S_IFSOCK || st.Uid != 0 && st.Uid != 33 || st.Mode&0777 != 0600 && st.Mode&0777 != 0660 || st.Nlink != 1) {
		err = errors.New("untrusted PHP socket identity")
	}
	return st, err
}

func (s *Service) observePHPAcceptPool(ctx context.Context, queue phpAcceptQueue) (phpAcceptWakeSnapshot, error) {
	var out phpAcceptWakeSnapshot
	bindings, err := openMariaDBCredentialRoot(phpConfigRoot + "/bindings")
	if err != nil {
		return out, err
	}
	defer bindings.Close()
	site, b, err := phpWakeReadSite(bindings, queue.instance)
	if err != nil {
		return out, err
	}
	confDir, err := openMariaDBCredentialRoot(phpConfigRoot + "/" + queue.instance)
	if err != nil {
		return out, err
	}
	defer confDir.Close()
	config, err := phpWakeReadConfig(confDir)
	if err != nil || string(config) != phpPoolConfiguration(site, filepath.Join(s.Config.SitesDir, site.ID)) {
		return out, errors.New("PHP pool configuration was changed externally")
	}
	props, err := s.Config.Run(ctx, "/usr/bin/systemctl", "show", poolUnit(site), "--property=ActiveState,SubState,MainPID,ControlGroup")
	if err != nil {
		return out, err
	}
	pid, err := phpWakeUnitPID(props, site)
	if err != nil {
		return out, err
	}
	r, _ := runtimecatalog.Find(site.PHPVersionID)
	startTime, err := phpWakeMasterIdentity("/proc", pid, poolControlGroup(site), r.FPM(), queue.inode)
	if err != nil {
		return out, err
	}
	runDir, err := openMariaDBCredentialRoot("/run/panel-php-" + queue.instance)
	if err != nil {
		return out, err
	}
	defer runDir.Close()
	var directory unix.Stat_t
	if unix.Fstat(int(runDir.Fd()), &directory) != nil {
		return out, errors.New("PHP run directory unavailable")
	}
	socket, err := phpWakeSocketAt(runDir)
	if err != nil {
		return out, err
	}
	out = phpAcceptWakeSnapshot{queue, site, pid, startTime, directory, socket, core.Hash(string(b)), core.Hash(string(config))}
	return out, nil
}

// The production caller uses /proc and a catalog-selected executable only.
func phpWakeMasterIdentity(procRoot string, pid int, expectedGroup, expectedExe string, socketInode uint64) (uint64, error) {
	proc := filepath.Join(procRoot, strconv.Itoa(pid))
	var master unix.Stat_t
	if unix.Stat(proc, &master) != nil || master.Uid != 0 {
		return 0, errors.New("untrusted PHP master")
	}
	exe, err := os.Readlink(proc + "/exe")
	if err != nil || exe != expectedExe {
		return 0, errors.New("PHP master executable mismatch")
	}
	binDir, err := openMariaDBCredentialRoot(filepath.Dir(expectedExe))
	if err != nil {
		return 0, err
	}
	defer binDir.Close()
	var actualExe, trustedExe unix.Stat_t
	if unix.Fstatat(int(binDir.Fd()), "php-fpm", &trustedExe, unix.AT_SYMLINK_NOFOLLOW) != nil || trustedExe.Mode&unix.S_IFMT != unix.S_IFREG || trustedExe.Uid != 0 || trustedExe.Mode&0022 != 0 || unix.Stat(proc+"/exe", &actualExe) != nil || actualExe.Dev != trustedExe.Dev || actualExe.Ino != trustedExe.Ino {
		return 0, errors.New("PHP executable identity changed")
	}
	statBytes, err := os.ReadFile(proc + "/stat")
	if err != nil {
		return 0, err
	}
	stat, err := parseProcStat(pid, string(statBytes), uint64(os.Getpagesize()))
	if err != nil || stat.StartTime == 0 || stat.State != "S" && stat.State != "R" {
		return 0, errors.New("PHP master is not accepting normal work")
	}
	children, err := os.ReadFile(fmt.Sprintf("%s/task/%d/children", proc, pid))
	if err != nil || strings.TrimSpace(string(children)) != "" {
		return 0, errors.New("PHP pool has children or cannot be observed")
	}
	cgroup, err := os.ReadFile(proc + "/cgroup")
	if err != nil || strings.TrimSpace(string(cgroup)) != "0::"+expectedGroup {
		return 0, errors.New("PHP master cgroup mismatch")
	}
	fds, err := os.ReadDir(proc + "/fd")
	if err != nil || len(fds) > 128 {
		return 0, errors.New("PHP file descriptor observation unavailable")
	}
	ownsSocket := false
	for _, fd := range fds {
		target, _ := os.Readlink(proc + "/fd/" + fd.Name())
		if target == fmt.Sprintf("socket:[%d]", socketInode) {
			ownsSocket = true
		}
	}
	if !ownsSocket {
		return 0, errors.New("PHP master does not own observed socket")
	}
	return stat.StartTime, nil
}

func wakePHPAcceptSocket(ctx context.Context, snapshot phpAcceptWakeSnapshot) error {
	dir, err := openMariaDBCredentialRoot("/run/panel-php-" + snapshot.queue.instance)
	if err != nil {
		return err
	}
	defer dir.Close()
	return wakePHPAcceptSocketAt(ctx, dir, snapshot)
}

func wakePHPAcceptSocketAt(ctx context.Context, dir *os.File, snapshot phpAcceptWakeSnapshot) error {
	var st unix.Stat_t
	if unix.Fstat(int(dir.Fd()), &st) != nil || st.Dev != snapshot.directory.Dev || st.Ino != snapshot.directory.Ino {
		return errors.New("PHP run directory changed before wake")
	}
	current, err := phpWakeSocketAt(dir)
	if err != nil || current.Dev != snapshot.socket.Dev || current.Ino != snapshot.socket.Ino {
		return errors.New("PHP socket changed before wake")
	}
	// Pin the root-owned parent during connect. Send no FastCGI record, HTTP
	// request or application payload, and never restart or signal a process.
	dialer := net.Dialer{Timeout: 500 * time.Millisecond}
	conn, err := dialer.DialContext(ctx, "unix", fmt.Sprintf("/proc/self/fd/%d/fpm.sock", dir.Fd()))
	if err != nil {
		return err
	}
	return conn.Close()
}

func (s *Service) runPHPAcceptWakeScan(ctx context.Context) {
	// Pool changes, archival and worker operations hold the same admission
	// lock. Skip busy scans rather than interfere with their stop/drain work.
	if !s.mu.TryLock() {
		// A readiness check owns this mutex while it makes its own bounded
		// observations. Do not invalidate that pair from the idle worker.
		// Other lifecycle work still breaks idle observation evidence.
		if s.phpAcceptWakePolicyMu.TryLock() {
			expirePHPWakeObservations(s.phpAcceptWakePolicies, nil, time.Now())
			s.phpAcceptWakePolicyMu.Unlock()
		}
		return
	}
	defer s.mu.Unlock()
	s.phpAcceptWakePolicyMu.Lock()
	defer s.phpAcceptWakePolicyMu.Unlock()
	s.runPHPAcceptWakeScanLocked(ctx)
}

// The caller owns both mu and phpAcceptWakePolicyMu. The lifecycle admission
// lock is retained throughout every observation and the zero-payload wake.
func (s *Service) runPHPAcceptWakeScanLocked(ctx context.Context) {
	if s.phpAcceptWakePolicies == nil {
		s.phpAcceptWakePolicies = map[string]*phpAcceptWakePolicy{}
	}
	policies := s.phpAcceptWakePolicies
	output, err := s.Config.Run(ctx, "/usr/bin/ss", "-H", "-x", "-l", "-n")
	if err != nil {
		expirePHPWakeObservations(policies, nil, time.Now())
		return
	}
	queues, err := parsePHPAcceptQueues(output)
	if err != nil {
		expirePHPWakeObservations(policies, nil, time.Now())
		return
	}
	seen := map[string]bool{}
	for _, queue := range queues {
		if ctx.Err() != nil {
			break
		}
		snapshot, err := s.observePHPAcceptPool(ctx, queue)
		if err != nil {
			continue
		}
		seen[queue.instance] = true
		policy := policies[queue.instance]
		if policy == nil {
			policy = &phpAcceptWakePolicy{}
			policies[queue.instance] = policy
		}
		if !policy.observe(snapshot.identity(), time.Now()) {
			continue
		}
		// Re-observe the listener and all process/binding identities before
		// opening a connection. A start, stop or configuration change cancels it.
		fresh, err := s.Config.Run(ctx, "/usr/bin/ss", "-H", "-x", "-l", "-n")
		if err != nil {
			continue
		}
		freshQueues, err := parsePHPAcceptQueues(fresh)
		if err != nil {
			continue
		}
		for _, candidate := range freshQueues {
			if candidate.instance != queue.instance {
				continue
			}
			current, err := s.observePHPAcceptPool(ctx, candidate)
			if err != nil || current.identity() != snapshot.identity() {
				break
			}
			if err = wakePHPAcceptSocket(ctx, current); err == nil {
				log.Printf("PHP accept queue wake attempted site=%s instance=%s master=%d queued=%d payload_bytes=0", current.site.ID, candidate.instance, current.pid, candidate.waiting)
			}
			break
		}
	}
	expirePHPWakeObservations(policies, seen, time.Now())
}

func (s *Service) StartPHPOnDemandWakeWorker(ctx context.Context) {
	s.phpAcceptWakeMu.Lock()
	defer s.phpAcceptWakeMu.Unlock()
	if s.phpAcceptWakeStarted {
		return
	}
	s.phpAcceptWakeStarted = true
	go func() {
		ticker := time.NewTicker(time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				scanCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
				s.runPHPAcceptWakeScan(scanCtx)
				cancel()
			}
		}
	}()
}
