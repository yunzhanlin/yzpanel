package core

import (
	"encoding/json"
	"errors"
	"io"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"
)

type DatabaseBackupDefiner struct {
	User string `json:"user"`
	Host string `json:"host"`
}
type DatabaseBackupStoredObjects struct {
	Format   int                     `json:"format"`
	Views    int64                   `json:"views"`
	Routines int64                   `json:"routines"`
	Triggers int64                   `json:"triggers"`
	Events   int64                   `json:"events"`
	Definers []DatabaseBackupDefiner `json:"definers"`
}

func definerLess(a, b DatabaseBackupDefiner) bool {
	if a.User != b.User {
		return a.User < b.User
	}
	return a.Host < b.Host
}
func ValidDatabaseBackupDefiner(a DatabaseBackupDefiner) bool {
	for i, s := range []string{a.User, a.Host} {
		max := 32
		if i == 1 {
			max = 255
		}
		if !utf8.ValidString(s) || utf8.RuneCountInString(s) > max || i == 1 && s == "" {
			return false
		}
		for _, r := range s {
			if unicode.IsControl(r) {
				return false
			}
		}
	}
	return true
}

func ParseDatabaseBackupStoredObjects(raw string) (*DatabaseBackupStoredObjects, error) {
	if raw == "" {
		return nil, nil
	}
	if len(raw) > 4096 {
		return nil, errors.New("MySQL 存储对象来源清单超过4096字节")
	}
	var v DatabaseBackupStoredObjects
	d := json.NewDecoder(strings.NewReader(raw))
	d.DisallowUnknownFields()
	if d.Decode(&v) != nil || d.Decode(new(any)) != io.EOF || v.Format != 1 || v.Definers == nil || len(v.Definers) > 128 {
		return nil, errors.New("MySQL 存储对象来源清单格式无效")
	}
	total := int64(0)
	for _, n := range []int64{v.Views, v.Routines, v.Triggers, v.Events} {
		if n < 0 || n > 1000000 {
			return nil, errors.New("MySQL 存储对象数量无效")
		}
		total += n
	}
	if total == 0 && len(v.Definers) != 0 || total > 0 && len(v.Definers) == 0 || int64(len(v.Definers)) > total {
		return nil, errors.New("MySQL 存储对象与定义者清单不符")
	}
	for i, a := range v.Definers {
		if !ValidDatabaseBackupDefiner(a) || i > 0 && !definerLess(v.Definers[i-1], a) {
			return nil, errors.New("MySQL 定义者身份重复、顺序或字符无效")
		}
	}
	canonical, _ := json.Marshal(v)
	if string(canonical) != raw {
		return nil, errors.New("MySQL 存储对象来源清单非规范编码")
	}
	return &v, nil
}
func EncodeDatabaseBackupStoredObjects(v DatabaseBackupStoredObjects) (string, error) {
	if v.Definers == nil {
		v.Definers = []DatabaseBackupDefiner{}
	}
	sort.Slice(v.Definers, func(i, j int) bool { return definerLess(v.Definers[i], v.Definers[j]) })
	raw, e := json.Marshal(v)
	if e != nil {
		return "", e
	}
	if _, e = ParseDatabaseBackupStoredObjects(string(raw)); e != nil {
		return "", e
	}
	return string(raw), nil
}
