//go:build linux

package executor

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"strings"
)

const intrusionNativeJSONBytes int64 = 16 << 20

func decodeIntrusionNativeJSON(data []byte, out any, rootFields map[string]bool, maxNodes int) error {
	if int64(len(data)) > intrusionNativeJSONBytes {
		return errors.New("Apache 私有事务超过容量")
	}
	d := json.NewDecoder(bytes.NewReader(data))
	d.UseNumber()
	nodes := 0
	var value func(int) error
	value = func(depth int) error {
		nodes++
		if depth > 16 || nodes > maxNodes {
			return errors.New("Apache 私有事务结构超过容量")
		}
		token, err := d.Token()
		if err != nil {
			return err
		}
		if delimiter, ok := token.(json.Delim); ok {
			switch delimiter {
			case '{':
				seen := map[string]bool{}
				for d.More() {
					token, err := d.Token()
					key, ok := token.(string)
					if err != nil || !ok || seen[strings.ToLower(key)] {
						return errors.New("Apache 私有事务字段重复")
					}
					seen[strings.ToLower(key)] = true
					if depth == 0 && !rootFields[key] {
						return errors.New("Apache 私有事务字段未知")
					}
					if rootFields["format"] && depth == 2 && key != "path" && key != "old_data" && key != "old_exists" && key != "old_mode" && key != "next_data" && key != "next_exists" && key != "next_mode" && key != "old_owner" && key != "next_owner" {
						return errors.New("Apache 事务文件字段未知或大小写无效")
					}
					if err := value(depth + 1); err != nil {
						return err
					}
				}
				if rootFields["format"] {
					required := []string{}
					if depth == 0 {
						required = []string{"format", "id", "state", "created_at", "changes", "backup_sha256"}
					}
					if depth == 2 {
						required = []string{"path", "old_data", "old_exists", "old_mode", "next_data", "next_exists", "next_mode"}
					}
					for _, key := range required {
						if !seen[key] {
							return errors.New("Apache 事务完整记录字段缺失")
						}
					}
				}
			case '[':
				if depth == 0 {
					return errors.New("Apache 私有事务须为对象")
				}
				for d.More() {
					if err := value(depth + 1); err != nil {
						return err
					}
				}
			default:
				return errors.New("Apache 私有事务结构异常")
			}
			end, err := d.Token()
			if err != nil || delimiter == '{' && end != json.Delim('}') || delimiter == '[' && end != json.Delim(']') {
				return errors.New("Apache 私有事务结构不完整")
			}
		} else if depth == 0 {
			return errors.New("Apache 私有事务须为对象")
		}
		return nil
	}
	if err := value(0); err != nil {
		return err
	}
	if _, err := d.Token(); err != io.EOF {
		return errors.New("Apache 私有事务有额外内容")
	}
	return decodeIntrusionV2TypedJSON(data, out)
}
