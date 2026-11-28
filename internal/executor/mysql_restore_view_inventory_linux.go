//go:build linux

package executor

import (
	"encoding/json"
	"errors"
	"local/panel/internal/core"
	"strconv"
	"strings"
	"unicode/utf8"
)

// Candidate metadata, not permission by itself. A later rollback consumer must
// also bind the original candidate, both archives, target and maintenance owner.
// Normal capture/retirement never omit dependency checks. Only the separately
// bound rollback scope may use this inventory to recognize stand-in views.
type mysqlRestoreViewColumns struct {
	Name    string   `json:"name"`
	Columns []string `json:"columns"`
}

const mysqlRestoreViewMetadataBytes = 1 << 20
const mysqlRestoreViewMetadataRows = 16384

func validMySQLRestoreObjectIdentifier(v string) bool {
	return v != "" && len(v) <= 256 && utf8.ValidString(v) && utf8.RuneCountInString(v) <= 64 && !strings.ContainsRune(v, 0)
}

// The observed count comes from the already verified source/candidate image.
// Empty, duplicate, unordered, missing and oversized results are not truncated.
func readMySQLRestoreViewColumns(schema string, expected int64, query mysqlAuthorizationQuery) ([]mysqlRestoreViewColumns, error) {
	if !core.ValidDatabaseName(schema) || expected < 0 || expected > mysqlRestoreViewMetadataRows || query == nil {
		return nil, errors.New("原视图列清单缺少目标、图像计数或只读来源")
	}
	sql := "SELECT JSON_ARRAY(V.TABLE_NAME,C.ORDINAL_POSITION,C.COLUMN_NAME) FROM information_schema.VIEWS V JOIN information_schema.COLUMNS C ON BINARY C.TABLE_SCHEMA=BINARY V.TABLE_SCHEMA AND BINARY C.TABLE_NAME=BINARY V.TABLE_NAME WHERE BINARY V.TABLE_SCHEMA=BINARY " + mysqlUTF8Literal(schema) + " ORDER BY BINARY V.TABLE_NAME,C.ORDINAL_POSITION;\n"
	raw, err := query(sql)
	if err != nil || len(raw) > mysqlRestoreViewMetadataBytes {
		return nil, errors.New("原视图列清单读取失败或超过完整上限")
	}
	views := []mysqlRestoreViewColumns{}
	columnNames := map[string]bool{}
	if raw == "" {
		if expected != 0 {
			return nil, errors.New("原图像含视图但列清单缺失")
		}
		return views, nil
	}
	lines := strings.Split(raw, "\n")
	if len(lines) > mysqlRestoreViewMetadataRows {
		return nil, errors.New("原视图列清单条数超限")
	}
	for _, line := range lines {
		var fields []json.RawMessage
		var name, column string
		if json.Unmarshal([]byte(line), &fields) != nil || len(fields) != 3 || json.Unmarshal(fields[0], &name) != nil || json.Unmarshal(fields[2], &column) != nil || !validMySQLRestoreObjectIdentifier(name) || !validMySQLRestoreObjectIdentifier(column) {
			return nil, errors.New("原视图列清单含未知、空或无效字段")
		}
		ordinal := strings.TrimSpace(string(fields[1]))
		n, err := strconv.ParseUint(ordinal, 10, 32)
		if err != nil || n == 0 || strconv.FormatUint(n, 10) != ordinal {
			return nil, errors.New("原视图列序号无效")
		}
		if len(views) == 0 || views[len(views)-1].Name != name {
			if len(views) > 0 && views[len(views)-1].Name >= name || n != 1 {
				return nil, errors.New("原视图名称或列顺序重复、乱序或缺失")
			}
			views = append(views, mysqlRestoreViewColumns{Name: name, Columns: []string{}})
			columnNames = map[string]bool{}
		}
		current := &views[len(views)-1]
		if n != uint64(len(current.Columns)+1) {
			return nil, errors.New("原视图列序号不连续")
		}
		if columnNames[column] {
			return nil, errors.New("原视图列名重复")
		}
		columnNames[column] = true
		current.Columns = append(current.Columns, column)
	}
	if int64(len(views)) != expected {
		return nil, errors.New("原视图名称清单与已验证图像计数不同")
	}
	return views, nil
}

// Accept only the constant SELECT used by a mysqldump stand-in. This parses
// server-returned metadata; it never rewrites or executes archive SQL. No FROM,
// expression, comment, unquoted alias, suffix or second statement is accepted.
func mysqlRestorePlaceholderColumns(definition string) ([]string, error) {
	bad := func() ([]string, error) { return nil, errors.New("不是可核对的常量占位视图定义") }
	if len(definition) > mysqlRestoreViewMetadataBytes || !utf8.ValidString(definition) {
		return bad()
	}
	s := definition
	space := func(c byte) bool { return c == ' ' || c == '\t' || c == '\r' || c == '\n' }
	skip := func() {
		for len(s) > 0 && space(s[0]) {
			s = s[1:]
		}
	}
	word := func(w string) bool {
		if len(s) <= len(w) || !strings.EqualFold(s[:len(w)], w) || !space(s[len(w)]) {
			return false
		}
		s = s[len(w):]
		skip()
		return true
	}
	skip()
	if !word("select") {
		return bad()
	}
	columns := []string{}
	seen := map[string]bool{}
	for {
		if len(columns) >= mysqlRestoreViewMetadataRows || len(s) < 2 || s[0] != '1' || !space(s[1]) {
			return bad()
		}
		s = s[1:]
		skip()
		if !word("as") || len(s) == 0 || s[0] != '`' && s[0] != '"' {
			return bad()
		}
		quote := s[0]
		s = s[1:]
		var alias strings.Builder
		closed := false
		for len(s) > 0 {
			if s[0] == quote {
				if len(s) > 1 && s[1] == quote {
					alias.WriteByte(quote)
					s = s[2:]
					continue
				}
				s = s[1:]
				closed = true
				break
			}
			alias.WriteByte(s[0])
			s = s[1:]
			if alias.Len() > 256 {
				return bad()
			}
		}
		name := alias.String()
		if !closed || !validMySQLRestoreObjectIdentifier(name) {
			return bad()
		}
		if seen[name] {
			return bad()
		}
		seen[name] = true
		columns = append(columns, name)
		skip()
		if s == "" {
			return columns, nil
		}
		if s[0] != ',' {
			return bad()
		}
		s = s[1:]
		skip()
	}
}
