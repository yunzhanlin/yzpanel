package core

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
)

func strictLogCleanupObject(data []byte, keys []string, out any) error {
	if len(data) > 128<<10 {
		return errors.New("日志操作 JSON 超过核实容量")
	}
	d := json.NewDecoder(bytes.NewReader(data))
	start, e := d.Token()
	if e != nil || start != json.Delim('{') {
		return errors.New("日志操作必须为完整对象")
	}
	allowed, seen := map[string]bool{}, map[string]bool{}
	for _, key := range keys {
		allowed[key] = true
	}
	for d.More() {
		value, e := d.Token()
		key, ok := value.(string)
		if e != nil || !ok || !allowed[key] || seen[key] {
			return errors.New("日志操作有重复或未识别字段")
		}
		seen[key] = true
		var raw json.RawMessage
		if d.Decode(&raw) != nil || bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
			return errors.New("日志操作字段缺失或为 null")
		}
	}
	end, e := d.Token()
	if e != nil || end != json.Delim('}') || len(seen) != len(keys) || d.Decode(new(any)) != io.EOF {
		return errors.New("日志操作对象字段不完整或存在额外内容")
	}
	return json.Unmarshal(data, out)
}

func validLowerSHA256(value string) bool {
	if len(value) != 64 {
		return false
	}
	for _, c := range value {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}
