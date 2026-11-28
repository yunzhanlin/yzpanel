//go:build linux

package executor

import (
	"errors"
	"fmt"
	"local/panel/internal/core"
	"os"
	"path/filepath"
	"strings"
)

type archiveNginxToken struct {
	value     string
	delimiter bool
}

// This parser only inspects literal server_name directives. It does not execute
// configuration, follow include paths, or return the surrounding private text.
func archiveNginxTokens(text string) ([]archiveNginxToken, error) {
	var out []archiveNginxToken
	var word strings.Builder
	started, quote := false, byte(0)
	flush := func() {
		if started {
			out = append(out, archiveNginxToken{value: word.String()})
			word.Reset()
			started = false
		}
	}
	for i := 0; i < len(text); i++ {
		b := text[i]
		if b == '\\' {
			if i+1 >= len(text) {
				return nil, errors.New("现有 Nginx 配置转义不完整")
			}
			i++
			word.WriteByte(text[i])
			started = true
			continue
		}
		if quote != 0 {
			if b == quote {
				quote = 0
			} else {
				word.WriteByte(b)
			}
			continue
		}
		switch b {
		case '\'', '"':
			quote = b
			started = true
		case '#':
			flush()
			for i < len(text) && text[i] != '\n' {
				i++
			}
		case ' ', '\t', '\r', '\n':
			flush()
		case ';', '{', '}':
			flush()
			out = append(out, archiveNginxToken{value: string(b), delimiter: true})
		default:
			word.WriteByte(b)
			started = true
		}
	}
	if quote != 0 {
		return nil, errors.New("现有 Nginx 配置引号不完整")
	}
	flush()
	return out, nil
}

func archiveServerNames(text string) ([]string, error) {
	tokens, e := archiveNginxTokens(text)
	if e != nil {
		return nil, e
	}
	var directive []string
	var out []string
	for _, token := range tokens {
		if !token.delimiter {
			directive = append(directive, token.value)
			continue
		}
		if len(directive) > 0 && directive[0] == "server_name" {
			if token.value != ";" || len(directive) < 2 {
				return nil, errors.New("现有 Nginx 域名指令无法核对")
			}
			out = append(out, directive[1:]...)
		}
		directive = nil
	}
	if len(directive) > 0 {
		return nil, errors.New("现有 Nginx 配置指令不完整")
	}
	return out, nil
}

func (s *Service) archiveRestoreManagedDomains(site core.Site) error {
	if e := ordinary(s.Config.ConfDir, true); e != nil {
		return e
	}
	entries, e := os.ReadDir(s.Config.ConfDir)
	if e != nil {
		return e
	}
	if len(entries) > 1024 {
		return errors.New("实际网站配置数量超限，请先核对")
	}
	domains := append([]string{site.Domain}, site.Settings.Domains...)
	for _, entry := range entries {
		if !strings.HasSuffix(entry.Name(), ".conf") {
			continue
		}
		b, e := workerSnapshotBytes(filepath.Join(s.Config.ConfDir, entry.Name()), false)
		if e != nil {
			return e
		}
		if len(b.Data) > 65536 {
			return errors.New("现有网站配置超限，请先核对")
		}
		names, e := archiveServerNames(string(b.Data))
		if e != nil {
			return e
		}
		for _, name := range names {
			name = strings.ToLower(name)
			if strings.HasPrefix(name, "~") || strings.Contains(name, "$") {
				return errors.New("实际网站配置包含正则或动态域名，需先人工核对")
			}
			for _, domain := range domains {
				matches := name == domain || strings.HasPrefix(name, "*.") && strings.HasSuffix(domain, name[1:]) || strings.HasSuffix(name, ".*") && strings.HasPrefix(domain, strings.TrimSuffix(name, "*")) || strings.HasPrefix(name, ".") && (domain == name[1:] || strings.HasSuffix(domain, name))
				if matches {
					return fmt.Errorf("域名 %s 已出现在实际网站配置中", domain)
				}
			}
		}
	}
	return nil
}
