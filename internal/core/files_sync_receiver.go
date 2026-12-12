package core

import (
	"bytes"
	"errors"
	"net/http"
	"net/netip"
	"net/url"
	"path"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"golang.org/x/crypto/ssh"
)

const FilesSyncReceiverRoot = "/payload"
const FilesSyncReceiverBackups = "/backups"

type FilesSyncReceiverConfig struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	Address   string `json:"address"`
	Port      int    `json:"port"`
	Source    string `json:"source"`
	PublicKey string `json:"public_key"`
}

func (v FilesSyncReceiverConfig) Normalize() (FilesSyncReceiverConfig, error) {
	v.Name = strings.TrimSpace(v.Name)
	addr, addressErr := netip.ParseAddr(v.Address)
	source, sourceErr := netip.ParsePrefix(v.Source)
	if sourceErr != nil {
		if ip, err := netip.ParseAddr(v.Source); err == nil && ip.Zone() == "" {
			source, sourceErr = netip.PrefixFrom(ip, ip.BitLen()), nil
		}
	}
	if !ValidID(v.ID) || !utf8.ValidString(v.Name) || len(v.Name) == 0 || utf8.RuneCountInString(v.Name) > 40 ||
		strings.ContainsFunc(v.Name, unicode.IsControl) || addressErr != nil || addr.Zone() != "" || addr.Is4In6() || !addr.IsGlobalUnicast() && !addr.IsLoopback() ||
		sourceErr != nil || !source.IsValid() || source.Bits() == 0 || source.Addr().Is4In6() ||
		!source.Addr().IsGlobalUnicast() && !source.Addr().IsLoopback() || source != source.Masked() ||
		v.Port < 1024 || v.Port > 65535 {
		return v, errors.New("接收名称、固定监听 IP、端口或来源 IP/CIDR 无效")
	}
	if len(v.PublicKey) > 1024 || strings.ContainsAny(strings.TrimSpace(v.PublicKey), "\r\n\x00") {
		return v, errors.New("请填写单行 Ed25519 格式的发送端公钥")
	}
	key, _, options, rest, err := ssh.ParseAuthorizedKey([]byte(v.PublicKey))
	if err != nil || key.Type() != ssh.KeyAlgoED25519 || len(options) != 0 || len(bytes.TrimSpace(rest)) != 0 {
		return v, errors.New("接收端需要单个 Ed25519 公钥，不含额外授权选项")
	}
	v.Address, v.Source, v.PublicKey = addr.String(), source.String(), strings.TrimSpace(string(ssh.MarshalAuthorizedKey(key)))
	return v, nil
}

func FilesSyncReceiverUsername(id string) string { return "pfs" + id[:24] }

type FilesSyncReceiver struct {
	ID          string           `json:"id"`
	Name        string           `json:"name"`
	Source      string           `json:"source"`
	Peer        RemoteSyncTarget `json:"peer"`
	Fingerprint string           `json:"fingerprint,omitempty"`
	Status      string           `json:"status"`
	Revision    string           `json:"revision"`
	ObservedAt  time.Time        `json:"observed_at"`
}

type FilesSyncReceiverChange struct {
	ExpectedRevision  string `json:"expected_revision"`
	Enabled           *bool  `json:"enabled,omitempty"`
	ResumePreparation bool   `json:"resume_preparation,omitempty"`
}

func (v FilesSyncReceiverChange) Valid() bool {
	return validLowerSHA256(v.ExpectedRevision) && (v.Enabled != nil) != v.ResumePreparation
}

type FilesSyncReceiverList struct {
	Receivers []FilesSyncReceiver `json:"receivers"`
}

func (v FilesSyncReceiver) valid() bool {
	if !ValidID(v.ID) || !validLowerSHA256(v.Revision) || v.Peer.Username != FilesSyncReceiverUsername(v.ID) ||
		v.Peer.Root != FilesSyncReceiverRoot || v.Peer.BackupRoot != FilesSyncReceiverBackups || v.ObservedAt.IsZero() {
		return false
	}
	switch v.Status {
	case "preparing", "stopped", "running", "attention":
		return true
	default:
		return false
	}
}

const FilesSyncInventoryLimit = 250

type FilesSyncInventoryEntry struct {
	Name       string    `json:"name"`
	Directory  bool      `json:"directory"`
	Bytes      int64     `json:"bytes"`
	ModifiedAt time.Time `json:"modified_at"`
}

type FilesSyncInventory struct {
	ReceiverID string                    `json:"receiver_id"`
	Path       string                    `json:"path"`
	Entries    []FilesSyncInventoryEntry `json:"entries"`
	Truncated  bool                      `json:"truncated"`
	Skipped    int                       `json:"skipped"`
	ObservedAt time.Time                 `json:"observed_at"`
}

func FilesSyncInventoryPath(query string) (string, bool) {
	if query == "" {
		return "", true
	}
	values, err := url.ParseQuery(query)
	current := values["path"]
	if err != nil || len(values) != 1 || len(current) != 1 || current[0] == "." || !ValidFilePath(current[0], true) {
		return "", false
	}
	return current[0], true
}

func (v FilesSyncInventory) validFor(receiver, directory string) bool {
	if v.ReceiverID != receiver || v.Path != directory || v.ObservedAt.IsZero() || v.Entries == nil ||
		v.Skipped < 0 || len(v.Entries)+v.Skipped > FilesSyncInventoryLimit {
		return false
	}
	names := map[string]bool{}
	for _, entry := range v.Entries {
		if entry.Name != path.Base(entry.Name) || !ValidFilePath(entry.Name, false) || !ValidFilePath(path.Join(directory, entry.Name), false) ||
			entry.Bytes < 0 || entry.ModifiedAt.IsZero() || names[entry.Name] {
			return false
		}
		names[entry.Name] = true
	}
	return true
}

func (a *Server) filesSyncReceiversRoutes(m *http.ServeMux) {
	base := "/api/app-modules/files-sync/receivers"
	m.HandleFunc("GET "+base, a.authorize(a.filesSyncReceivers))
	m.HandleFunc("GET "+base+"/{receiver}/inventory", a.authorize(a.filesSyncReceivers))
	m.HandleFunc("POST "+base, a.authorize(a.filesSyncReceivers))
	m.HandleFunc("PUT "+base+"/{receiver}", a.authorize(a.filesSyncReceivers))
}

func (a *Server) filesSyncReceivers(w http.ResponseWriter, r *http.Request, u identity) {
	w.Header().Set("Cache-Control", "no-store")
	access, err := a.Store.UserAccess(u.ID)
	if err != nil || !fullAdministrator(access) || len(access.SiteIDs) != 0 {
		fail(w, http.StatusForbidden, "文件同步接收端需要完整服务器管理权限")
		return
	}
	inventory := r.Method == http.MethodGet && r.PathValue("receiver") != ""
	if !inventory && r.URL.RawQuery != "" || a.Executor == nil {
		fail(w, http.StatusBadRequest, "文件同步接收请求不可用")
		return
	}
	current := func() bool {
		latest, err := a.Store.UserAccess(u.ID)
		if err != nil || latest.Revision != access.Revision {
			fail(w, http.StatusForbidden, "文件同步接收权限已变化")
			return false
		}
		return true
	}
	const path = "/v1/app-modules/files-sync/receivers"
	if inventory {
		id := r.PathValue("receiver")
		directory, ok := FilesSyncInventoryPath(r.URL.RawQuery)
		if !ValidID(id) || !ok {
			fail(w, http.StatusBadRequest, "接收端或目录路径无效")
			return
		}
		target := path + "/" + id + "/inventory"
		if directory != "" {
			target += "?" + url.Values{"path": {directory}}.Encode()
		}
		var out FilesSyncInventory
		if err := a.Executor.Call(r.Context(), http.MethodGet, target, nil, &out); err != nil || !out.validFor(id, directory) {
			fail(w, http.StatusConflict, "无法核对该接收端的收件目录")
			return
		}
		if current() {
			send(w, http.StatusOK, out)
		}
		return
	}
	if r.Method == http.MethodGet {
		var out FilesSyncReceiverList
		err := a.Executor.Call(r.Context(), http.MethodGet, path, nil, &out)
		if err != nil || out.Receivers == nil || len(out.Receivers) > 16 {
			fail(w, http.StatusConflict, "文件同步接收端列表无法核对")
			return
		}
		for _, item := range out.Receivers {
			if !item.valid() {
				fail(w, http.StatusBadGateway, "文件同步接收端状态不完整")
				return
			}
		}
		if current() {
			send(w, http.StatusOK, out)
		}
		return
	}
	id, target, action := r.PathValue("receiver"), path, "files_sync.receiver.prepare"
	var input any
	if r.Method == http.MethodPost {
		var in FilesSyncReceiverConfig
		if !decode(w, r, &in) {
			return
		}
		in, err = in.Normalize()
		if err != nil {
			fail(w, http.StatusBadRequest, err.Error())
			return
		}
		id, input = in.ID, in
	} else {
		var in FilesSyncReceiverChange
		if !decode(w, r, &in) {
			return
		}
		if !ValidID(id) || !in.Valid() {
			fail(w, http.StatusBadRequest, "接收端修订或启停动作无效")
			return
		}
		target = path + "/" + id
		input, action = in, "files_sync.receiver.stop"
		if in.ResumePreparation {
			action = "files_sync.receiver.prepare.resume"
		} else if *in.Enabled {
			action = "files_sync.receiver.start"
		}
	}
	if a.Store.Audit(u.Username, action+".requested", id, "requested") != nil {
		fail(w, http.StatusServiceUnavailable, "无法记录文件同步接收操作")
		return
	}
	var out FilesSyncReceiver
	err = a.Executor.Call(r.Context(), r.Method, target, input, &out)
	if err != nil || out.ID != id || !out.valid() {
		_ = a.Store.Audit(u.Username, action, id, "unverified")
		message := "文件同步接收端结果待核对，请重新读取"
		var response *ExecutorHTTPError
		if errors.As(err, &response) && response.Status == http.StatusConflict {
			message = response.Message
		}
		fail(w, http.StatusConflict, message)
		return
	}
	if a.Store.Audit(u.Username, action, id, out.Status) != nil {
		fail(w, http.StatusServiceUnavailable, "接收端回执记录失败，请刷新")
	} else if current() {
		send(w, http.StatusOK, out)
	}
}
