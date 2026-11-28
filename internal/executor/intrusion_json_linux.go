//go:build linux

package executor

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"reflect"
	"strings"
	"unicode"
	"unicode/utf8"
)

func intrusionJSONKey(name string) string {
	var out strings.Builder
	for _, character := range name {
		least := character
		for next := unicode.SimpleFold(character); next != character; next = unicode.SimpleFold(next) {
			if next < least {
				least = next
			}
		}
		out.WriteRune(least)
	}
	return out.String()
}

func intrusionJSONType(t reflect.Type) reflect.Type {
	for t != nil && t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	return t
}

func intrusionJSONFields(t reflect.Type, fields map[string]reflect.Type) {
	for i := 0; i < t.NumField(); i++ {
		field := t.Field(i)
		name := strings.Split(field.Tag.Get("json"), ",")[0]
		if name == "-" {
			continue
		}
		child := intrusionJSONType(field.Type)
		if field.Anonymous && name == "" && child.Kind() == reflect.Struct {
			intrusionJSONFields(child, fields)
			continue
		}
		if field.PkgPath != "" {
			continue
		}
		if name == "" {
			name = field.Name
		}
		fields[intrusionJSONKey(name)] = field.Type
	}
}

func decodeIntrusionV2JSON(data []byte, out any) error {
	if !utf8.Valid(data) {
		return errors.New("program queue JSON has invalid UTF-8")
	}
	d := json.NewDecoder(bytes.NewReader(data))
	d.UseNumber()
	fieldCache := map[reflect.Type]map[string]reflect.Type{}
	var value func(int, reflect.Type) error
	value = func(depth int, schema reflect.Type) error {
		schema = intrusionJSONType(schema)
		if depth > 16 {
			return errors.New("program queue JSON exceeds nesting budget")
		}
		token, err := d.Token()
		if err != nil {
			return err
		}
		if delimiter, ok := token.(json.Delim); ok {
			switch delimiter {
			case '{':
				var fields map[string]reflect.Type
				if schema != nil && schema.Kind() == reflect.Struct {
					fields = fieldCache[schema]
					if fields == nil {
						fields = map[string]reflect.Type{}
						intrusionJSONFields(schema, fields)
						fieldCache[schema] = fields
					}
				}
				seen := map[string]bool{}
				for d.More() {
					key, err := d.Token()
					name, ok := key.(string)
					identity := name
					var child reflect.Type
					if fields != nil {
						identity = intrusionJSONKey(name)
						child = fields[identity]
					} else if schema != nil && schema.Kind() == reflect.Map {
						child = schema.Elem()
					}
					if err != nil || !ok || seen[identity] {
						return errors.New("program queue JSON contains duplicate keys")
					}
					seen[identity] = true
					if err := value(depth+1, child); err != nil {
						return err
					}
				}
			case '[':
				if depth == 0 {
					return errors.New("program queue JSON must be an object")
				}
				var child reflect.Type
				if schema != nil && (schema.Kind() == reflect.Array || schema.Kind() == reflect.Slice) {
					child = schema.Elem()
				}
				for d.More() {
					if err := value(depth+1, child); err != nil {
						return err
					}
				}
			default:
				return errors.New("invalid program queue JSON")
			}
			end, err := d.Token()
			if err != nil || delimiter == '{' && end != json.Delim('}') || delimiter == '[' && end != json.Delim(']') {
				return errors.New("incomplete program queue JSON")
			}
		} else if depth == 0 {
			return errors.New("program queue JSON must be an object")
		}
		return nil
	}
	if err := value(0, reflect.TypeOf(out)); err != nil {
		return err
	}
	if _, err := d.Token(); err != io.EOF {
		return errors.New("program queue JSON contains trailing data")
	}
	return decodeIntrusionV2TypedJSON(data, out)
}

func decodeIntrusionV2TypedJSON(data []byte, to any) error {
	d := json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()
	if err := d.Decode(to); err != nil {
		return err
	}
	if d.Decode(&struct{}{}) != io.EOF {
		return errors.New("FTP 私有记录有多余内容")
	}
	return nil
}
