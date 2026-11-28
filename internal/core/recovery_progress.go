package core

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"net/http"
	"regexp"
	"time"
)

type RecoveryRunPhase struct {
	Name          string `json:"name"`
	State         string `json:"state"`
	NotApplicable bool   `json:"not_applicable,omitempty"`
}
type RecoveryRunStatus struct {
	ID          string             `json:"id"`
	State       string             `json:"state"`
	Phases      []RecoveryRunPhase `json:"phases"`
	UpdatedAt   string             `json:"updated_at"`
	ExpiresAt   string             `json:"expires_at"`
	EntryPaths  []string           `json:"entry_paths"`
	Error       string             `json:"error,omitempty"`
	DataApplied bool               `json:"data_applied"`
}

func ValidRecoveryProgressToken(token string) bool {
	b, e := hex.DecodeString(token)
	return e == nil && len(b) == 32 && regexp.MustCompile(`^[a-f0-9]{64}$`).MatchString(token)
}
func ValidRecoveryRunStatus(v RecoveryRunStatus) bool {
	if !ValidID(v.ID) || len(v.Phases) > 16 || len(v.EntryPaths) > 2 || len(v.Error) > 200 {
		return false
	}
	switch v.State {
	case "queued", "authenticating", "running", "needs_attention", "complete":
	default:
		return false
	}
	if _, e := time.Parse(time.RFC3339, v.UpdatedAt); e != nil {
		return false
	}
	if _, e := time.Parse(time.RFC3339, v.ExpiresAt); e != nil {
		return false
	}
	for _, p := range v.EntryPaths {
		if p != "/" && !regexp.MustCompile(`^/[A-Za-z0-9]{8,10}/$`).MatchString(p) {
			return false
		}
	}
	for _, p := range v.Phases {
		if !regexp.MustCompile(`^[a-z][a-z-]{1,25}$`).MatchString(p.Name) || (p.State != "pending" && p.State != "running" && p.State != "complete") {
			return false
		}
	}
	return true
}

const recoveryProgressScript = `(()=>{const parts=location.pathname.split('/').filter(Boolean),token=parts.pop(),id=parts.pop(),at=location.pathname.indexOf('/_recovery/');let paths=[at<0?'':location.pathname.slice(0,at)];const text=(id,v)=>document.getElementById(id).textContent=v;async function poll(){for(const base of paths){try{const r=await fetch(base+'/api/recovery-progress/'+id+'/'+token,{cache:'no-store',credentials:'omit',signal:AbortSignal.timeout(8000)});if(!r.ok)continue;const s=await r.json();text('state',({queued:'任务已登记',authenticating:'正在认证原集合',running:'恢复执行中',needs_attention:'任务需要处理',complete:'恢复执行完成'})[s.state]||'正在读取');text('detail',s.error||'进度页面只读，关闭页面不会取消任务。');const list=document.getElementById('phases');list.replaceChildren();for(const p of(s.phases||[])){const li=document.createElement('li');li.textContent=({complete:'✓ ',running:'● ',pending:'○ '})[p.state]+p.name+(p.not_applicable?'（原集合无此组件）':'');list.appendChild(li)}paths=[...new Set([...paths,...(s.entry_paths||[]).map(p=>p==='/'?'':p.slice(0,-1))])];const a=document.getElementById('login');if(s.state==='complete'){a.href=(s.entry_paths.at(-1)||'/');a.hidden=false;text('detail','请使用原服务器的管理员账户重新登录。恢复范围仍以原集合为准。')}return}catch{}}text('detail','正在重新连接恢复任务；请保留原任务链接。')}poll();setInterval(poll,3000)})();`
const recoveryProgressHTML = `<!doctype html><html lang="zh-CN"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>云栈面板 · 恢复任务</title><style>body{margin:0;background:#f0f4f8;color:#172636;font:14px -apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif}main{max-width:780px;margin:8vh auto;padding:30px;background:white;border:1px solid #e3e9ef;border-radius:8px}header{color:#00ad58;font-weight:600;font-size:18px}h1{font-size:25px}p{color:#617286;line-height:1.8}ul{padding:0;list-style:none;line-height:2.1}a{display:inline-block;background:#00b65b;color:white;padding:10px 18px;border-radius:4px;text-decoration:none}a[hidden]{display:none}@media(max-width:600px){main{margin:16px;padding:20px}}</style><main><header>云栈面板 · 恢复任务</header><h1 id="state">正在读取任务</h1><p id="detail">此页面只显示已授权恢复任务的进度。</p><ul id="phases"></ul><a id="login" hidden>打开恢复后的面板</a></main><script>` + recoveryProgressScript + `</script></html>`

// Shared by normal Core and the short-lived loopback replacement while Core
// is stopped. This handler offers no mutation, login or general proxy route.
func RecoveryProgressHandler(read func(context.Context, string, string) (RecoveryRunStatus, error)) http.Handler {
	m := http.NewServeMux()
	common := func(w http.ResponseWriter, r *http.Request) (RecoveryRunStatus, bool) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		id, token := r.PathValue("id"), r.PathValue("token")
		if !ValidID(id) || !ValidRecoveryProgressToken(token) || r.URL.RawQuery != "" {
			http.NotFound(w, r)
			return RecoveryRunStatus{}, false
		}
		v, e := read(r.Context(), id, token)
		if e != nil || !ValidRecoveryRunStatus(v) || v.ID != id {
			http.NotFound(w, r)
			return v, false
		}
		expires, _ := time.Parse(time.RFC3339, v.ExpiresAt)
		if !time.Now().Before(expires) || expires.After(time.Now().Add(24*time.Hour)) {
			http.NotFound(w, r)
			return v, false
		}
		return v, true
	}
	m.HandleFunc("GET /api/recovery-progress/{id}/{token}", func(w http.ResponseWriter, r *http.Request) {
		v, ok := common(w, r)
		if ok {
			send(w, 200, v)
		}
	})
	m.HandleFunc("GET /_recovery/{id}/{token}", func(w http.ResponseWriter, r *http.Request) {
		if _, ok := common(w, r); !ok {
			return
		}
		sum := sha256.Sum256([]byte(recoveryProgressScript))
		w.Header().Set("Content-Security-Policy", fmt.Sprintf("default-src 'none'; script-src 'sha256-%s'; style-src 'unsafe-inline'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'", base64.StdEncoding.EncodeToString(sum[:])))
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Write([]byte(recoveryProgressHTML))
	})
	m.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) { http.NotFound(w, r) })
	return m
}

func (a *Server) recoveryProgressRoutes(m *http.ServeMux) {
	h := RecoveryProgressHandler(func(ctx context.Context, id, token string) (RecoveryRunStatus, error) {
		var out RecoveryRunStatus
		e := a.Executor.Call(ctx, http.MethodGet, "/v1/recovery-progress/"+id+"/"+token, nil, &out)
		return out, e
	})
	m.Handle("GET /api/recovery-progress/{id}/{token}", h)
	m.Handle("GET /_recovery/{id}/{token}", h)
}
