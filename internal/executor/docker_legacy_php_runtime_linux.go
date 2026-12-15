//go:build linux

package executor

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os/exec"
	"sort"
	"time"

	"local/panel/internal/core"
)

var legacyPHPInfoSlots = make(chan struct{}, 2)

func readLegacyPHP8Runtime(ctx context.Context, id string) (core.LegacyPHP8RuntimeReport, error) {
	var out core.LegacyPHP8RuntimeReport
	unavailable := errors.New("原 PHP 项目、固定镜像或当前运行详情无法核对")
	select {
	case legacyPHPInfoSlots <- struct{}{}:
		defer func() { <-legacyPHPInfoSlots }()
	default:
		return out, errors.New("隔离 PHP 检查繁忙，请稍后重试")
	}
	authority, err := openLegacySyncAuthority(dockerProjects, id)
	if err != nil {
		return out, unavailable
	}
	defer authority.directory.Close()
	project := authority.metadata
	if !core.IsLegacyPHP8Template(project.TemplateID) || authority.check(ctx, legacySyncDockerRead) != nil {
		return out, unavailable
	}
	const report = `$limits=[]; foreach (["memory_limit","upload_max_filesize","post_max_size","max_execution_time","max_input_vars"] as $key) { $limits[$key]=ini_get($key); }
$pool=null;
if (trim((string)@file_get_contents("/proc/1/comm"))==="php-fpm") {
 $count=0; $rss=0; $complete=true;
 $files=glob("/proc/[0-9]*/status",GLOB_NOSORT);
 if ($files && count($files)<=512) {
  foreach ($files as $file) {
   $s=@file_get_contents($file,false,null,0,8192);
   if ($s===false) {$complete=false;break;}
   if (!preg_match('/^Name:\s*php-fpm$/m',$s) || !preg_match('/^PPid:\s*1$/m',$s)) continue;
   if (!preg_match('/^VmRSS:\s*(\d+) kB$/m',$s,$m)) {$complete=false;break;}
   $rss+=(int)$m[1]; $count++;
  }
  if ($complete) $pool=["workers"=>$count,"rss_kib"=>$rss,"queue"=>null];
 }
 if ($pool!==null) {
  $listeners=[];
  foreach (["tcp","tcp6"] as $protocol) {
   $table=@file_get_contents("/proc/net/".$protocol,false,null,0,262145);
   if ($table===false || strlen($table)>262144) {$complete=false;break;}
   foreach (explode("\n",$table) as $row) {
    $f=preg_split('/\s+/',trim($row));
    if (count($f)<5 || $f[3]!=="0A" || !str_ends_with($f[1],":2328")) continue;
    if (preg_match('/^[0-9A-F]+:([0-9A-F]{8})$/D',$f[4],$m)) $listeners[]=hexdec($m[1]);
   }
  }
  if ($complete && count($listeners)===1) $pool["queue"]=$listeners[0];
 }
}
echo json_encode(["pool"=>$pool,"runtime"=>["version"=>PHP_VERSION,"extensions"=>array_values(array_unique(array_merge(get_loaded_extensions(),get_loaded_extensions(true))))],"limits"=>$limits], JSON_THROW_ON_ERROR);`
	probe, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	command := exec.CommandContext(probe, "/usr/bin/docker", "--host", "unix:///run/docker.sock", "exec", "--user", "1000:1000",
		"--workdir", "/tmp", authority.container, "/usr/local/bin/php", "-r", report)
	command.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LANG=C"}
	output := &boundedBuffer{max: 16 << 10}
	command.Stdout, command.WaitDelay = output, time.Second
	if command.Run() != nil || output.truncated || memcachedDaemonJSON(output.Bytes()) != nil {
		return out, unavailable
	}
	var decoded struct {
		Pool    *core.LegacyPHP8Pool    `json:"pool"`
		Runtime core.PhpMyAdminRuntime  `json:"runtime"`
		Limits  core.LegacyPHPIniLimits `json:"limits"`
	}
	decoder := json.NewDecoder(bytes.NewReader(output.Bytes()))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&decoded) != nil || decoder.Decode(new(any)) != io.EOF {
		return out, unavailable
	}
	sort.Strings(decoded.Runtime.Extensions)
	image, _ := core.LegacyPHPImage(project.TemplateID)
	out = core.LegacyPHP8RuntimeReport{
		ProjectID: id, TemplateID: project.TemplateID, Image: image, ObservedAt: core.Now(),
		Pool: decoded.Pool, Runtime: decoded.Runtime, Limits: decoded.Limits,
	}
	if !out.ValidFor(id) || authority.check(ctx, legacySyncDockerRead) != nil {
		return core.LegacyPHP8RuntimeReport{}, unavailable
	}
	return out, nil
}

func serveLegacyPHP8Runtime(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	id := r.PathValue("id")
	if !core.ValidID(id) || r.URL.RawQuery != "" || r.URL.ForceQuery {
		respond(w, http.StatusBadRequest, map[string]string{"error": "PHP 项目标识或查询参数无效"})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 19*time.Second)
	defer cancel()
	out, err := readLegacyPHP8Runtime(ctx, id)
	if err != nil {
		respond(w, http.StatusConflict, map[string]string{"error": err.Error()})
		return
	}
	respond(w, http.StatusOK, out)
}
