//go:build linux

package executor

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
	"local/panel/internal/core"
)

const intrusionStartupVendor = "usr/lib/systemd/system/fail2ban.service"
const intrusionStartupVendorSHA = "1ce60983492b5059aea6ae74ac24b118ce00a18b40c3677d56ce3eba02551119"
const intrusionStartupLauncher = "etc/panel/security-apps/intrusion-journal-launcher.py"
const intrusionStartupDropIn = "etc/systemd/system/fail2ban.service.d/90-panel-journal.conf"
const intrusionStartupProperties = "--property=Id,MainPID,ControlPID,ActiveState,SubState,InvocationID,ControlGroup,Type,Restart,FragmentPath,DropInPaths,ExecStart,ExecStartPre,ExecStartPost,ExecCondition,ExecStop,ExecStopPost,ExecReload,Environment,EnvironmentFiles,RootDirectory,RootImage,User,Group,NeedDaemonReload,WorkingDirectory"

var intrusionStartupDropInDirectories = []string{
	"etc/systemd/system/fail2ban.service.d", "run/systemd/system/fail2ban.service.d", "usr/lib/systemd/system/fail2ban.service.d", "usr/local/lib/systemd/system/fail2ban.service.d",
	"etc/systemd/system/service.d", "run/systemd/system/service.d", "usr/lib/systemd/system/service.d", "usr/local/lib/systemd/system/service.d",
	"etc/systemd/system.control/fail2ban.service.d", "run/systemd/system.control/fail2ban.service.d",
}
var intrusionStartupOverrides = []string{"etc/systemd/system/fail2ban.service", "run/systemd/system/fail2ban.service", "usr/local/lib/systemd/system/fail2ban.service", "run/systemd/transient/fail2ban.service"}
var intrusionStartupPrograms = []string{"usr/bin/python3.11", "usr/bin/fail2ban-server", "usr/bin/fail2ban-client"}

type intrusionStartupImage struct {
	Pins []intrusionRejoinPin `json:"pins"`
	Data map[string][]byte    `json:"data"`
}

// Embedded in the ORIGINAL backend execution guard. There is no second job,
// caller-selected path, arbitrary unit fragment, command or executable. This
// is a BEFORE/derived-target contract, not authority to restart or write files.
type intrusionStartupPlan struct {
	Format            int                            `json:"format"`
	ID                string                         `json:"id"`
	Attempt           string                         `json:"attempt"`
	PreparationSHA256 string                         `json:"preparation_sha256"`
	BootID            string                         `json:"boot_id"`
	Manager           intrusionRejoinManagerIdentity `json:"manager"`
	Properties        map[string]string              `json:"properties"`
	Before            intrusionStartupImage          `json:"before"`
	Files             []hardeningJournalChange       `json:"files"`
	HandoffRoot       string                         `json:"handoff_root,omitempty"`
	TicketMetadata    int                            `json:"ticket_metadata,omitempty"`
}

func intrusionStartupCommand(value, program, arguments string) bool {
	if len(value) > 1024 || strings.Count(value, "{") != 1 || strings.Count(value, "}") != 1 || strings.ContainsAny(value, "\r\n\x00") || !strings.HasPrefix(value, "{ path="+program+" ; argv[]="+program+" "+arguments+" ; ignore_errors=no ; ") || !strings.HasSuffix(value, " }") {
		return false
	}
	parts := strings.Split(strings.TrimSuffix(strings.TrimPrefix(value, "{ "), " }"), " ; ")
	if len(parts) != 8 {
		return false
	}
	for i, key := range []string{"path", "argv[]", "ignore_errors", "start_time", "stop_time", "pid", "code", "status"} {
		k, v, ok := strings.Cut(parts[i], "=")
		if !ok || k != key || v == "" || len(v) > 256 {
			return false
		}
	}
	pid, _ := strings.CutPrefix(parts[5], "pid=")
	number, err := strconv.ParseUint(pid, 10, 32)
	if err != nil || number > 1<<22 || strconv.FormatUint(number, 10) != pid || parts[6] != "code=(null)" && parts[6] != "code=exited" || parts[7] != "status=0/0" {
		return false
	}
	return true
}

func intrusionStartupService(raw string) (map[string]string, error) {
	bad := errors.New("Fail2ban启动定义不是已核Debian12固定发行服务，未接管自定义启动")
	if len(raw) == 0 || len(raw) > 16384 || !strings.HasSuffix(raw, "\n") || strings.ContainsAny(raw, "\x00\r") {
		return nil, bad
	}
	keys := strings.Split(strings.TrimPrefix(intrusionStartupProperties, "--property="), ",")
	out := map[string]string{}
	for _, line := range strings.Split(strings.TrimSuffix(raw, "\n"), "\n") {
		key, value, ok := strings.Cut(line, "=")
		if !ok || !slices.Contains(keys, key) {
			return nil, bad
		}
		if _, seen := out[key]; seen {
			return nil, bad
		}
		out[key] = value
	}
	// systemd252 omits unset command/array properties even with --all.
	for _, key := range []string{"ExecStartPre", "ExecStartPost", "ExecCondition", "ExecStopPost", "EnvironmentFiles"} {
		if _, ok := out[key]; !ok {
			out[key] = ""
		}
	}
	if len(out) != len(keys) {
		return nil, bad
	}
	for key, want := range map[string]string{"Id": "fail2ban.service", "ControlPID": "0", "ActiveState": "active", "SubState": "running", "Type": "simple", "Restart": "on-failure", "DropInPaths": "", "Environment": "PYTHONNOUSERSITE=yes", "RootDirectory": "", "RootImage": "", "User": "", "Group": "", "NeedDaemonReload": "no", "WorkingDirectory": "", "ExecStartPre": "", "ExecStartPost": "", "ExecCondition": "", "ExecStopPost": "", "EnvironmentFiles": ""} {
		if out[key] != want {
			return nil, bad
		}
	}
	if out["FragmentPath"] != "/lib/systemd/system/fail2ban.service" && out["FragmentPath"] != "/usr/lib/systemd/system/fail2ban.service" {
		return nil, bad
	}
	if !intrusionStartupCommand(out["ExecStart"], "/usr/bin/fail2ban-server", "-xf start") || !intrusionStartupCommand(out["ExecStop"], "/usr/bin/fail2ban-client", "stop") || !intrusionStartupCommand(out["ExecReload"], "/usr/bin/fail2ban-client", "reload") {
		return nil, bad
	}
	if _, err := intrusionFail2banProcess("MainPID=" + out["MainPID"] + "\nActiveState=active\n"); err != nil || !core.ValidID(out["InvocationID"]) || out["InvocationID"] == strings.Repeat("0", 32) {
		return nil, bad
	}
	return out, nil
}

// Directory pins bind identity/ownership/mode only: unrelated entries in a
// shared /etc parent may change. The selected leaves and drop-in inventories
// are independently observed in full; no missing ancestor is blindly skipped.
func intrusionStartupPin(label string, info os.FileInfo, digest string) (intrusionRejoinPin, error) {
	if info == nil {
		return intrusionRejoinPin{Label: label}, nil
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || st.Uid != 0 || st.Gid != 0 || info.IsDir() && !intrusionAdmissionDirectory(info) || !info.IsDir() && !hardeningFileInfo(info, false) {
		return intrusionRejoinPin{}, errors.New("启动图像路径类型或归属不可信")
	}
	p := intrusionRejoinPin{Label: label, Exists: true, Device: uint64(st.Dev), Inode: st.Ino, Mode: uint32(info.Mode()), UID: st.Uid, GID: st.Gid}
	if !info.IsDir() {
		p.Size, p.Modified, p.Changed, p.SHA256 = info.Size(), info.ModTime().UnixNano(), st.Ctim.Nano(), digest
	}
	return p, nil
}

func (s *Service) readIntrusionStartupImage() (intrusionStartupImage, error) {
	out := intrusionStartupImage{Pins: []intrusionRejoinPin{}, Data: map[string][]byte{}}
	pins := map[string]intrusionRejoinPin{}
	observe := func(relative string, directory, program bool) error {
		root, err := os.OpenRoot(s.Config.SystemRoot)
		if err != nil {
			return err
		}
		defer func() { root.Close() }()
		parts := strings.Split(relative, "/")
		prefix := ""
		for i, part := range parts {
			if prefix != "" {
				prefix += "/"
			}
			prefix += part
			info, err := root.Lstat(part)
			if errors.Is(err, os.ErrNotExist) {
				pin, _ := intrusionStartupPin(prefix, nil, "")
				pins[prefix] = pin
				return nil
			}
			if err != nil {
				return err
			}
			if i < len(parts)-1 || directory {
				pin, err := intrusionStartupPin(prefix+"/", info, "")
				if err != nil || !info.IsDir() {
					return errors.New("启动图像祖先不是可信目录")
				}
				pins[pin.Label] = pin
				child, err := root.OpenRoot(part)
				if err != nil {
					return err
				}
				opened, err := child.Stat(".")
				if err != nil || !intrusionUpgradeSame(info, opened) {
					child.Close()
					return errors.New("启动图像目录打开期间改变")
				}
				root.Close()
				root = child
				if i == len(parts)-1 {
					f, err := root.Open(".")
					if err != nil {
						return err
					}
					entries, err := f.ReadDir(2)
					f.Close()
					if err != nil && !errors.Is(err, io.EOF) || len(entries) > 1 || len(entries) == 1 && (relative != strings.TrimSuffix(intrusionStartupDropIn, "/90-panel-journal.conf") || entries[0].Name() != "90-panel-journal.conf") {
						return errors.New("存在非空Fail2ban启动drop-in目录，未接管")
					}
				}
				continue
			}
			limit := int64(256 << 10)
			if program {
				limit = 32 << 20
			}
			if !hardeningFileInfo(info, false) || info.Size() < 1 || info.Size() > limit {
				return errors.New("启动图像文件类型或容量未知")
			}
			f, err := openRootPathNoLinks(root, part, unix.O_RDONLY|unix.O_NONBLOCK, 0)
			if err != nil {
				return err
			}
			opened, err := f.Stat()
			if err != nil || !intrusionUpgradeSame(info, opened) {
				f.Close()
				return errors.New("启动图像文件打开期间改变")
			}
			h := sha256.New()
			var raw bytes.Buffer
			writer := io.Writer(h)
			if !program {
				writer = io.MultiWriter(h, &raw)
			}
			n, err := io.Copy(writer, io.LimitReader(f, limit+1))
			after, ae := f.Stat()
			f.Close()
			visible, ve := root.Lstat(part)
			if err != nil || ae != nil || ve != nil || n != info.Size() || !intrusionUpgradeSame(info, after) || !intrusionUpgradeSame(info, visible) {
				return errors.New("启动图像文件读取期间改变")
			}
			pin, err := intrusionStartupPin(prefix, info, hex.EncodeToString(h.Sum(nil)))
			if err != nil {
				return err
			}
			pins[prefix] = pin
			if !program {
				out.Data[prefix] = raw.Bytes()
			}
		}
		return nil
	}
	for _, name := range append(append([]string{intrusionStartupVendor, intrusionStartupLauncher, intrusionStartupDropIn}, intrusionStartupOverrides...), intrusionStartupPrograms...) {
		if err := observe(name, false, slices.Contains(intrusionStartupPrograms, name)); err != nil {
			return out, err
		}
	}
	for _, name := range intrusionStartupDropInDirectories {
		if err := observe(name, true, false); err != nil {
			return out, err
		}
	}
	for _, p := range pins {
		out.Pins = append(out.Pins, p)
	}
	slices.SortFunc(out.Pins, func(a, b intrusionRejoinPin) int { return strings.Compare(a.Label, b.Label) })
	return out, nil
}

func intrusionStartupStockImage(v intrusionStartupImage) error {
	bad := errors.New("启动原图像不是完整固定发行程序或存在未接管启动文件")
	if len(v.Pins) < 1 || len(v.Pins) > 128 || len(v.Data) != 1 || hardeningJournalDigest(v.Data[intrusionStartupVendor]) != intrusionStartupVendorSHA {
		return bad
	}
	pins := map[string]intrusionRejoinPin{}
	paths := append(append(append([]string{intrusionStartupVendor, intrusionStartupLauncher, intrusionStartupDropIn}, intrusionStartupOverrides...), intrusionStartupPrograms...), intrusionStartupDropInDirectories...)
	known := map[string]bool{}
	for _, name := range paths {
		parts := strings.Split(name, "/")
		for i := range parts {
			prefix := strings.Join(parts[:i+1], "/")
			known[prefix] = true
			known[prefix+"/"] = true
		}
	}
	for i, p := range v.Pins {
		if p.Label == "" || !known[p.Label] || i > 0 && p.Label <= v.Pins[i-1].Label || p.UID != 0 || p.GID != 0 {
			return bad
		}
		if p.Exists {
			mode := os.FileMode(p.Mode)
			if p.Inode == 0 || mode&(os.ModeSymlink|os.ModeSetuid|os.ModeSetgid|os.ModeSticky) != 0 || mode.Perm()&0022 != 0 {
				return bad
			}
			if strings.HasSuffix(p.Label, "/") {
				if !mode.IsDir() || mode.Perm()&0700 != 0700 || p.Size != 0 || p.Modified != 0 || p.Changed != 0 || p.SHA256 != "" {
					return bad
				}
			} else if !mode.IsRegular() || p.Size < 1 || !intrusionBackendDigestValid(p.SHA256) {
				return bad
			}
		} else if p != (intrusionRejoinPin{Label: p.Label}) {
			return bad
		}
		pins[p.Label] = p
	}
	for name := range pins {
		parts := strings.Split(strings.TrimSuffix(name, "/"), "/")
		for i := 0; i < len(parts)-1; i++ {
			if !pins[strings.Join(parts[:i+1], "/")+"/"].Exists {
				return bad
			}
		}
		if strings.HasSuffix(name, "/") {
			if _, conflict := pins[strings.TrimSuffix(name, "/")]; conflict {
				return bad
			}
		}
	}
	for _, name := range paths {
		parts := strings.Split(name, "/")
		covered := false
		for i := range parts {
			prefix := strings.Join(parts[:i+1], "/")
			if pin, ok := pins[prefix]; ok && !pin.Exists {
				covered = true
				break
			}
			if i == len(parts)-1 {
				if pin, ok := pins[prefix]; ok && pin.Exists {
					covered = true
				}
				if pin, ok := pins[prefix+"/"]; ok && pin.Exists {
					covered = true
				}
				break
			}
			if !pins[prefix+"/"].Exists {
				return bad
			}
		}
		if !covered {
			return bad
		}
	}
	for _, name := range append([]string{intrusionStartupVendor}, intrusionStartupPrograms...) {
		p := pins[name]
		if !p.Exists || p.Inode == 0 || p.Size < 1 || !intrusionBackendDigestValid(p.SHA256) {
			return bad
		}
	}
	if pins[intrusionStartupVendor].SHA256 != intrusionStartupVendorSHA {
		return bad
	}
	if pins[intrusionStartupVendor].Size != int64(len(v.Data[intrusionStartupVendor])) {
		return bad
	}
	for _, name := range append([]string{intrusionStartupLauncher, intrusionStartupDropIn}, intrusionStartupOverrides...) {
		if pins[name].Exists || v.Data[name] != nil {
			return bad
		}
	}
	return nil
}

func (s *Service) readIntrusionStartupStock(ctx context.Context) (intrusionStartupPlan, error) {
	var out intrusionStartupPlan
	ctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	if s.Config.Inspect == nil {
		return out, errors.New("启动观察缺固定只读执行器")
	}
	read := func() (map[string]string, error) {
		raw, err := s.Config.Inspect(ctx, "/usr/bin/systemctl", "show", "fail2ban.service", "--all", intrusionStartupProperties)
		if err != nil {
			return nil, err
		}
		return intrusionStartupService(raw)
	}
	properties, err := read()
	if err != nil {
		return out, err
	}
	pid := properties["MainPID"]
	stat, err := os.ReadFile(s.systemPath("/proc/" + pid + "/stat"))
	if err != nil {
		return out, err
	}
	cut := bytes.LastIndex(stat, []byte(") "))
	if cut < 0 {
		return out, errors.New("启动观察缺原进程起始身份")
	}
	fields := strings.Fields(string(stat[cut+2:]))
	if len(fields) < 20 || !intrusionProcessTicksValid(fields[19]) {
		return out, errors.New("启动观察进程字段不完整")
	}
	current := intrusionBackendObservation{Legacy: intrusionLegacyActionObservation{PID: pid, ProcessStart: fields[19]}}
	manager, err := s.readIntrusionRejoinManager(ctx, current)
	if err != nil {
		return out, err
	}
	if manager.InvocationID != properties["InvocationID"] || manager.ControlGroup != properties["ControlGroup"] {
		return out, errors.New("启动观察的两管理器身份不同")
	}
	image, err := s.readIntrusionStartupImage()
	if err != nil {
		return out, err
	}
	if err = intrusionStartupStockImage(image); err != nil {
		return out, err
	}
	// Proc is kernel-owned. This fixed link is intentionally followed only to
	// compare the running interpreter's inode with the separately pinned ELF.
	program, err := os.Stat(s.systemPath("/proc/" + pid + "/exe"))
	if err != nil {
		return out, err
	}
	var executable intrusionRejoinPin
	var vendor intrusionRejoinPin
	for _, p := range image.Pins {
		if p.Label == intrusionStartupPrograms[0] {
			executable = p
		}
		if p.Label == intrusionStartupVendor {
			vendor = p
		}
	}
	st, ok := program.Sys().(*syscall.Stat_t)
	if !ok || uint64(st.Dev) != executable.Device || st.Ino != executable.Inode {
		return out, errors.New("运行解释器与固定Debian12启动ELF不同")
	}
	cmdline, err := os.ReadFile(s.systemPath("/proc/" + pid + "/cmdline"))
	if err != nil || !bytes.Equal(cmdline, []byte("/usr/bin/python3\x00/usr/bin/fail2ban-server\x00-xf\x00start\x00")) {
		return out, errors.New("运行启动参数不是固定发行服务")
	}
	fragmentMatches := func() bool {
		info, e := os.Stat(s.systemPath(properties["FragmentPath"]))
		if e != nil {
			return false
		}
		st, ok := info.Sys().(*syscall.Stat_t)
		return ok && uint64(st.Dev) == vendor.Device && st.Ino == vendor.Inode
	}
	if !fragmentMatches() {
		return out, errors.New("实际加载的发行unit别名与固定原文件不是同一inode")
	}
	again, err := read()
	if err != nil || !reflect.DeepEqual(properties, again) {
		return out, errors.New("启动定义在观察期间改变")
	}
	manager2, err := s.readIntrusionRejoinManager(ctx, current)
	if err != nil || manager != manager2 {
		return out, errors.New("启动管理器生命期在观察期间改变")
	}
	image2, err := s.readIntrusionStartupImage()
	if err != nil || !reflect.DeepEqual(image, image2) {
		return out, errors.New("完整启动图像在观察期间改变")
	}
	program2, err := os.Stat(s.systemPath("/proc/" + pid + "/exe"))
	cmdline2, ce := os.ReadFile(s.systemPath("/proc/" + pid + "/cmdline"))
	if err != nil || ce != nil || !os.SameFile(program, program2) || !bytes.Equal(cmdline, cmdline2) || !fragmentMatches() {
		return out, errors.New("加载的unit或实际进程执行图像在观察期间改变")
	}
	out.Manager, out.Properties, out.Before = manager, properties, image
	return out, ctx.Err()
}

func intrusionStartupDerive(g intrusionBackendGuard, v intrusionStartupPlan) (intrusionStartupPlan, error) {
	bad := errors.New("启动子计划未绑定原后端任务、准备、服务或固定文件图像")
	p, err := intrusionBackendPlanDecode(g.Preparation, g.ID)
	if err != nil || intrusionStartupTicketProfile(&v) != nil || (v.Format != 1 && !v.usesHandoff()) || v.Format == 1 && v.HandoffRoot != "" || v.ID != g.ID || v.Attempt != g.Attempt || v.PreparationSHA256 != hardeningJournalDigest(g.Preparation) || v.BootID != p.BootID || !intrusionRejoinManagerValid(v.Manager, p.Observation) || v.Manager.PID != g.Kernel.CurrentTiming.PID || v.Manager.Start != g.Kernel.CurrentTiming.ProcessStart || intrusionStartupStockImage(v.Before) != nil {
		return v, bad
	}
	keys := make([]string, 0, len(v.Properties))
	for k := range v.Properties {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	var body strings.Builder
	for _, k := range keys {
		body.WriteString(k + "=" + v.Properties[k] + "\n")
	}
	properties, err := intrusionStartupService(body.String())
	if err != nil || !reflect.DeepEqual(properties, v.Properties) || properties["MainPID"] != v.Manager.PID || properties["InvocationID"] != v.Manager.InvocationID || properties["ControlGroup"] != v.Manager.ControlGroup {
		return v, bad
	}
	if len(v.Files) != 2 || v.Files[0].Name != "launcher" || v.Files[1].Name != "service-dropin" || v.Files[0].Before.Exists || v.Files[1].Before.Exists || hardeningJournalStoredFile(v.Files[0].Before, true) != nil || hardeningJournalStoredFile(v.Files[1].Before, false) != nil {
		return v, bad
	}
	v.Files = slices.Clone(v.Files)
	steady, err := intrusionStartupSteadyImagesForPlan(&v)
	if err != nil {
		return v, err
	}
	v.Files[0].After, v.Files[1].After = steady[0], steady[1]
	if v.usesHandoff() {
		launcher, extra, err := intrusionStartupHandoffRender(g, v)
		if err != nil {
			return v, err
		}
		v.Files[0].After.Data = []byte(launcher)
		v.Files[1].After.Data = append(v.Files[1].After.Data, extra...)
	}
	return v, nil
}

func (s *Service) prepareIntrusionStartup(ctx context.Context, lock *os.File, g intrusionBackendGuard) (intrusionBackendGuard, error) {
	id, err := intrusionOriginalJob(ctx)
	if err != nil || id != g.ID || g.Startup != nil {
		return g, errors.New("启动准备缺原任务或已有子计划，未重提")
	}
	if err = s.intrusionJournalRequireLock(lock); err != nil {
		return g, err
	}
	if err = s.intrusionJournalRequireClosed(); err != nil {
		return g, err
	}
	if _, err = intrusionBackendGuardDerive(g); err != nil {
		return g, err
	}
	v, err := s.readIntrusionStartupStock(ctx)
	if err != nil {
		return g, err
	}
	p, _ := intrusionBackendPlanDecode(g.Preparation, g.ID)
	v.Format, v.ID, v.Attempt, v.PreparationSHA256, v.BootID = 1, g.ID, g.Attempt, hardeningJournalDigest(g.Preparation), p.BootID
	v.Files = []hardeningJournalChange{{Name: "launcher"}, {Name: "service-dropin"}}
	v, err = intrusionStartupDerive(g, v)
	if err != nil {
		return g, err
	}
	g.Startup = &v
	return intrusionBackendGuardDerive(g)
}

// Until controlled cold publication/recovery exists, an attached plan must
// remain strictly in its BEFORE state. This binds it to normal Save/Require
// and close, preventing an older recovery path from ignoring startup changes.
// It never interprets target files as successful startup or closes mixed state.
func (s *Service) intrusionStartupRequireBefore(ctx context.Context, g intrusionBackendGuard) error {
	if g.Startup == nil {
		return nil
	}
	current, err := s.readIntrusionStartupStock(ctx)
	if err != nil {
		return err
	}
	if current.Manager != g.Startup.Manager || !reflect.DeepEqual(current.Properties, g.Startup.Properties) || !reflect.DeepEqual(current.Before, g.Startup.Before) {
		return errors.New("原启动子计划的BEFORE已改变，保留原guard；旧恢复协议不能忽略启动切换")
	}
	return nil
}
