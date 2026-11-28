// Package sshconfig prepares bounded SSH configuration candidates. It never
// writes live files or invokes sshd. OpenSSH remains the syntax authority.
package sshconfig

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"path"
	"slices"
	"strconv"
	"strings"
)

const Main = "/etc/ssh/sshd_config"
const MaxFiles = 32
const MaxFileBytes = 64 * 1024
const MaxBytes = 1024 * 1024
const begin = "# BEGIN PANEL MANAGED SSH v1"
const end = "# END PANEL MANAGED SSH v1"

type Settings struct {
	Ports                  []int  `json:"ports"`
	PasswordAuthentication string `json:"password_authentication"`
	PermitRootLogin        string `json:"permit_root_login"`
	PubkeyAuthentication   string `json:"pubkey_authentication"`
	MaxAuthTries           int    `json:"max_auth_tries"`
}

func Normalize(v Settings) (Settings, error) {
	if len(v.Ports) < 1 || len(v.Ports) > 8 {
		return v, errors.New("SSH 端口数量应为 1–8 个")
	}
	v.Ports = slices.Clone(v.Ports)
	slices.Sort(v.Ports)
	for i, port := range v.Ports {
		if port < 1 || port > 65535 || i > 0 && v.Ports[i-1] == port {
			return v, errors.New("SSH 端口应为 1–65535 且不可重复")
		}
	}
	if v.PasswordAuthentication != "yes" && v.PasswordAuthentication != "no" || v.PubkeyAuthentication != "yes" && v.PubkeyAuthentication != "no" {
		return v, errors.New("SSH 认证选项只能为 yes 或 no")
	}
	if v.PermitRootLogin == "without-password" {
		v.PermitRootLogin = "prohibit-password"
	}
	if !slices.Contains([]string{"yes", "no", "prohibit-password", "forced-commands-only"}, v.PermitRootLogin) {
		return v, errors.New("root 登录策略无效")
	}
	if v.PasswordAuthentication == "no" && v.PubkeyAuthentication == "no" {
		return v, errors.New("不可同时禁用密码与公钥认证")
	}
	if v.MaxAuthTries < 1 || v.MaxAuthTries > 20 {
		return v, errors.New("SSH 最大认证次数应为 1–20")
	}
	return v, nil
}

// Identity is opaque loader-supplied metadata included in the revision. Native
// loaders bind inode/device/mode/ownership as well as the complete file bytes.
type File struct {
	Name     string `json:"name"`
	Data     []byte `json:"data"`
	Identity string `json:"identity"`
}
type Loader struct {
	Read func(string) (File, error)
	Glob func(string) ([]string, error)
}
type include struct {
	Line    int      `json:"line"`
	Pattern string   `json:"pattern"`
	Names   []string `json:"names"`
}
type node struct {
	File
	Includes []include `json:"includes"`
}
type Snapshot struct {
	nodes []node
}

func fixedPath(name string) bool {
	return strings.HasPrefix(name, "/etc/ssh/") && path.Clean(name) == name && !strings.ContainsAny(name, "\x00\r\n\\")
}

func directive(line string) (string, string, error) {
	line = strings.TrimSpace(line)
	if line == "" || strings.HasPrefix(line, "#") {
		return "", "", nil
	}
	i := strings.IndexAny(line, " \t=")
	if i < 0 {
		i = len(line)
	}
	key := line[:i]
	for _, c := range key {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9') {
			return "", "", errors.New("SSH 指令格式无法安全解析")
		}
	}
	value := strings.TrimLeft(line[i:], " \t")
	value = strings.TrimPrefix(value, "=")
	return strings.ToLower(key), strings.TrimLeft(value, " \t"), nil
}

// Only Include arguments need tokenization; all other source text stays intact.
// Exotic escaping is explicitly refused rather than interpreted differently
// from OpenSSH. Standard quoted file names and trailing comments are supported.
func includePatterns(value string) ([]string, error) {
	var out []string
	for value = strings.TrimSpace(value); value != ""; value = strings.TrimSpace(value) {
		if value[0] == '#' {
			break
		}
		var name string
		if value[0] == '"' {
			i := strings.IndexByte(value[1:], '"')
			if i < 0 {
				return nil, errors.New("Include 引号未闭合")
			}
			name, value = value[1:i+1], value[i+2:]
			if value != "" && value[0] != ' ' && value[0] != '\t' {
				return nil, errors.New("Include 参数分隔无效")
			}
		} else {
			i := strings.IndexAny(value, " \t")
			if i < 0 {
				i = len(value)
			}
			name, value = value[:i], value[i:]
		}
		if name == "" || strings.ContainsAny(name, "\\\"'\x00\r\n#") {
			return nil, errors.New("Include 含暂不支持的转义或路径")
		}
		if !path.IsAbs(name) {
			name = "/etc/ssh/" + name
		}
		if !fixedPath(name) || strings.ContainsAny(path.Dir(name), "*?[") {
			return nil, errors.New("Include 仅支持 /etc/ssh 内可信目录的文件或文件名通配符")
		}
		out = append(out, name)
		if len(out) > MaxFiles {
			return nil, errors.New("Include 参数超过限制")
		}
	}
	if len(out) == 0 {
		return nil, errors.New("Include 缺少路径")
	}
	return out, nil
}

func managed(key string) bool {
	return slices.Contains([]string{"port", "passwordauthentication", "permitrootlogin", "pubkeyauthentication", "maxauthtries"}, key)
}

// Load rejects shared/cyclic includes, conditional Includes, and managed values
// inside Match. Such profiles require an explicit adapter; silently flattening
// them would change existing authentication rules.
func Load(loader Loader) (*Snapshot, error) {
	s := &Snapshot{}
	seen := map[string]bool{}
	total := 0
	var visit func(string, int) error
	visit = func(name string, depth int) error {
		if !fixedPath(name) || seen[name] || depth > 8 || len(s.nodes) >= MaxFiles {
			return errors.New("SSH Include 路径重复、循环、层数或数量超出支持范围")
		}
		seen[name] = true
		file, err := loader.Read(name)
		if err != nil {
			return err
		}
		total += len(file.Data)
		if file.Name != name || len(file.Data) > MaxFileBytes || total > MaxBytes || strings.ContainsAny(string(file.Data), "\x00\r") {
			return errors.New("SSH 配置内容或大小不受支持")
		}
		index := len(s.nodes)
		s.nodes = append(s.nodes, node{File: file})
		conditional := false
		for lineNo, line := range strings.Split(string(file.Data), "\n") {
			key, value, err := directive(line)
			if err != nil {
				return err
			}
			if key == "match" {
				// A Match in an included file can affect its caller. Refuse this
				// ambiguous graph until per-connection Match evaluation exists.
				if name != Main {
					return errors.New("Include 文件中的 Match 策略暂不支持面板修改")
				}
				conditional = true
			}
			if conditional && (managed(key) || key == "include") {
				return errors.New("Match 中存在认证或 Include 策略，请先人工核对，面板不会覆盖")
			}
			if key != "include" {
				continue
			}
			patterns, err := includePatterns(value)
			if err != nil {
				return err
			}
			for _, pattern := range patterns {
				names, err := loader.Glob(pattern)
				if err != nil {
					return err
				}
				if len(names) > MaxFiles {
					return errors.New("Include 匹配文件超过限制")
				}
				names = slices.Clone(names)
				slices.Sort(names)
				s.nodes[index].Includes = append(s.nodes[index].Includes, include{Line: lineNo, Pattern: pattern, Names: names})
				for _, child := range names {
					if !fixedPath(child) || path.Dir(child) != path.Dir(pattern) {
						return errors.New("Include 返回了越界文件")
					}
					if err := visit(child, depth+1); err != nil {
						return err
					}
				}
			}
		}
		return nil
	}
	if err := visit(Main, 0); err != nil {
		return nil, err
	}
	return s, nil
}

func (s *Snapshot) Revision() string {
	raw, _ := json.Marshal(s.nodes)
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

func (s *Snapshot) Files() []File {
	out := make([]File, 0, len(s.nodes))
	for _, node := range s.nodes {
		f := node.File
		f.Data = slices.Clone(f.Data)
		out = append(out, f)
	}
	return out
}

// FromFiles reconstitutes exactly a captured graph for durable recovery. It
// never consults the live filesystem; additional, missing or duplicate inputs
// are refused, so a receipt cannot silently change its Include membership.
func FromFiles(files []File) (*Snapshot, error) {
	if len(files) == 0 || len(files) > MaxFiles {
		return nil, errors.New("SSH 恢复文件数量无效")
	}
	byName := make(map[string]File, len(files))
	for _, f := range files {
		if _, exists := byName[f.Name]; exists || !fixedPath(f.Name) {
			return nil, errors.New("SSH 恢复文件重复或越界")
		}
		byName[f.Name] = f
	}
	s, err := Load(Loader{
		Read: func(name string) (File, error) {
			f, exists := byName[name]
			if !exists {
				return File{}, errors.New("SSH 恢复输入不完整")
			}
			f.Data = slices.Clone(f.Data)
			return f, nil
		},
		Glob: func(pattern string) ([]string, error) {
			var names []string
			for name := range byName {
				ok, err := path.Match(pattern, name)
				if err != nil {
					return nil, err
				}
				if ok && (!strings.HasPrefix(path.Base(name), ".") || strings.HasPrefix(path.Base(pattern), ".")) {
					names = append(names, name)
				}
			}
			return names, nil
		},
	})
	if err != nil {
		return nil, err
	}
	if len(s.nodes) != len(files) {
		return nil, errors.New("SSH 恢复输入含未引用的文件")
	}
	return s, nil
}

func block(v Settings) string {
	var b strings.Builder
	b.WriteString(begin + "\n")
	for _, port := range v.Ports {
		fmt.Fprintf(&b, "Port %d\n", port)
	}
	fmt.Fprintf(&b, "PasswordAuthentication %s\nPermitRootLogin %s\nPubkeyAuthentication %s\nMaxAuthTries %d\n", v.PasswordAuthentication, v.PermitRootLogin, v.PubkeyAuthentication, v.MaxAuthTries)
	b.WriteString(end + "\n")
	return b.String()
}

// Candidate returns live-path content; mirror=true changes only Include paths
// into a private directory. Every Include is expanded to the captured file list,
// so validation never silently reads live include files outside the snapshot.
func (s *Snapshot) Candidate(v Settings, mirror string) (map[string][]byte, error) {
	v, err := Normalize(v)
	if err != nil {
		return nil, err
	}
	if mirror != "" && (path.Clean(mirror) != mirror || !path.IsAbs(mirror) || strings.ContainsAny(mirror, "\"\\\x00\r\n")) {
		return nil, errors.New("SSH 预览目录无效")
	}
	out := map[string][]byte{}
	total := 0
	for _, n := range s.nodes {
		var b strings.Builder
		if n.Name == Main {
			b.WriteString(block(v))
		}
		inBlock := false
		blockLines := []string{}
		seenBlock := false
		lines := strings.SplitAfter(string(n.Data), "\n")
		for i, line := range lines {
			trim := strings.TrimSpace(line)
			if trim == begin {
				if n.Name != Main || inBlock || seenBlock || i != 0 {
					return nil, errors.New("面板 SSH 配置块位置或标记异常")
				}
				inBlock, seenBlock = true, true
				continue
			}
			if trim == end {
				if !inBlock || !validOldBlock(blockLines) {
					return nil, errors.New("面板 SSH 配置块被人工修改，请先核对")
				}
				inBlock = false
				continue
			}
			if inBlock {
				blockLines = append(blockLines, line)
				continue
			}
			key, _, err := directive(line)
			if err != nil {
				return nil, err
			}
			if managed(key) {
				b.WriteString("# panel-original: " + line)
				continue
			}
			if mirror != "" && key == "include" {
				var names []string
				for _, entry := range n.Includes {
					if entry.Line == i {
						names = append(names, entry.Names...)
					}
				}
				if len(names) == 0 {
					b.WriteString("# panel-preview: Include matched no files\n")
				} else {
					for _, name := range names {
						fmt.Fprintf(&b, "Include %q\n", mirror+strings.TrimPrefix(name, "/etc/ssh"))
					}
				}
				continue
			}
			b.WriteString(line)
		}
		if inBlock {
			return nil, errors.New("面板 SSH 配置块未闭合")
		}
		total += b.Len()
		if b.Len() > MaxFileBytes || total > MaxBytes {
			return nil, errors.New("SSH 候选配置展开后超过大小限制")
		}
		out[n.Name] = []byte(b.String())
	}
	return out, nil
}

func validOldBlock(lines []string) bool {
	v := Settings{}
	seen := map[string]bool{}
	for _, line := range lines {
		key, value, err := directive(line)
		if err != nil || !managed(key) || key != "port" && seen[key] {
			return false
		}
		seen[key] = true
		switch key {
		case "port":
			n, err := strconv.Atoi(value)
			if err != nil {
				return false
			}
			v.Ports = append(v.Ports, n)
		case "passwordauthentication":
			v.PasswordAuthentication = value
		case "permitrootlogin":
			v.PermitRootLogin = value
		case "pubkeyauthentication":
			v.PubkeyAuthentication = value
		case "maxauthtries":
			v.MaxAuthTries, err = strconv.Atoi(value)
			if err != nil {
				return false
			}
		}
	}
	_, err := Normalize(v)
	return err == nil
}
