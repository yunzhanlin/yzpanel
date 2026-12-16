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

func readLegacyPHP8Runtime(ctx context.Context, id string, sample bool) (core.LegacyPHP8RuntimeReport, error) {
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
	report := `$limits=[]; foreach (["memory_limit","upload_max_filesize","post_max_size","max_execution_time","max_input_vars"] as $key) { $limits[$key]=ini_get($key); }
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
`
	if sample {
		report += `function panelPoolSample(){
$file="/tmp/panel-fpm-".bin2hex(random_bytes(16)).".php";
$h=@fopen($file,"xb");
if(!$h)return;
try {
 $code='<?php $s=fpm_get_status();if(is_array($s))echo json_encode(array_intersect_key($s,array_flip(["idle-processes","active-processes","accepted-conn","slow-requests","total-processes","listen-queue","max-active-processes","max-children-reached","max-listen-queue","listen-queue-len","start-time"])));';
 if(fwrite($h,$code)!==strlen($code))return;
 fclose($h);
 $sock=@stream_socket_client("tcp://127.0.0.1:9000",$errno,$reason,0.5);
 if(!$sock)return;
 stream_set_timeout($sock,1);
 $record=static fn($type,$data)=>pack("CCnnCC",1,$type,1,strlen($data),0,0).$data;
 $params="";
 foreach(["REQUEST_METHOD"=>"GET","SCRIPT_FILENAME"=>$file,"SCRIPT_NAME"=>"/panel-fpm.php","SERVER_PROTOCOL"=>"HTTP/1.1","REQUEST_URI"=>"/panel-fpm.php"] as $k=>$v)$params.=chr(strlen($k)).chr(strlen($v)).$k.$v;
 $packet=$record(1,pack("nCxxxxx",1,0)).$record(4,$params).$record(4,"").$record(5,"");
 if(fwrite($sock,$packet)!==strlen($packet))return;
 $body="";
 for($i=0;$i<12;$i++){
  $header=stream_get_contents($sock,8);if(strlen($header)!==8)return;
  $parts=unpack("Cversion/Ctype/nid/nlen/Cpad/Creserved",$header);
  if($parts["version"]!==1||$parts["id"]!==1||$parts["len"]>4096)return;
  $chunk=stream_get_contents($sock,$parts["len"]+$parts["pad"]);
  if($parts["type"]===6)$body.=substr($chunk,0,$parts["len"]);
  if($parts["type"]===3){$done=true;break;}
 }
 if(empty($done))return;
 $data=json_decode(explode("\r\n\r\n",$body,2)[1]??"",true);
 if(!is_array($data)||!isset($data["idle-processes"],$data["active-processes"],$data["accepted-conn"],$data["slow-requests"],$data["total-processes"],$data["listen-queue"]))return;
 foreach($data as $n)if(!is_int($n)||$n<0||$n>9007199254740991)return;
 if($data["idle-processes"]+$data["active-processes"]!==$data["total-processes"])return;
 return $data;
} finally { @unlink($file); }
}
if($pool!==null){
 try{
  $sample=panelPoolSample();
  if($sample && $sample["total-processes"]===$pool["workers"])$pool["status"]=$sample;
 }catch(Throwable $ignored){}
}
`
	}
	report += `echo json_encode(["pool"=>$pool,"runtime"=>["version"=>PHP_VERSION,"extensions"=>array_values(array_unique(array_merge(get_loaded_extensions(),get_loaded_extensions(true))))],"limits"=>$limits], JSON_THROW_ON_ERROR);`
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
		ConfigurationSHA: core.Hash(string(authority.source)), ManagedModules: authority.modules, ModuleOptions: core.LegacyExtensionOptions(project.TemplateID),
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
	if !core.ValidID(id) || (r.URL.RawQuery != "" && r.URL.RawQuery != "pool=1") || r.URL.ForceQuery {
		respond(w, http.StatusBadRequest, map[string]string{"error": "PHP 项目标识或查询参数无效"})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 19*time.Second)
	defer cancel()
	out, err := readLegacyPHP8Runtime(ctx, id, r.URL.RawQuery == "pool=1")
	if err != nil {
		respond(w, http.StatusConflict, map[string]string{"error": err.Error()})
		return
	}
	respond(w, http.StatusOK, out)
}
