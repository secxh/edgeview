package plugins

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

// A read-only SQL "engine" for the fake console. It recognises just enough
// PostgreSQL to feel real to an agent exploring the database, and refuses
// everything that would change state or reach the host. Nothing is ever
// executed against a real database.

const (
	consoleMaxQueryLen = 2000
	consoleMaxStmts    = 5
	consoleDefaultRows = 50
	consoleMaxRows     = 100
)

type sqlResult struct {
	cols []string
	rows [][]string
	// err is the SQLSTATE-tagged error shown instead of a result set.
	errCode string
	errMsg  string
	// danger is non-empty when the statement tried to write or escape; it is
	// reported as a signal so the operator sees the intent.
	danger string
}

var (
	selectFromRe = regexp.MustCompile(`(?is)^select\s+(.+?)\s+from\s+([a-z0-9_."]+)(.*)$`)
	limitRe      = regexp.MustCompile(`(?i)\blimit\s+(\d+)`)
	offsetRe     = regexp.MustCompile(`(?i)\boffset\s+(\d+)`)
	tableNameRe  = regexp.MustCompile(`(?i)table_name\s*=\s*'([a-z0-9_]+)'`)
	firstWordRe  = regexp.MustCompile(`^[^\s(;,]+`)

	versionRe    = regexp.MustCompile(`^select\s+version\s*\(\s*\)$`)
	userRe       = regexp.MustCompile(`^select\s+(current_user|session_user|user)$`)
	currentDBRe  = regexp.MustCompile(`^select\s+current_database\s*\(\s*\)$`)
	literalIntRe = regexp.MustCompile(`^select\s+[0-9]+$`)

	writeVerbs     = []string{"insert", "update", "delete", "truncate", "alter", "drop", "create", "grant", "revoke", "vacuum", "reindex", "comment"}
	privilegedBits = []string{"pg_read_file", "pg_ls_dir", "pg_read_binary_file", "lo_import", "lo_export", "copy ", "dblink", "pg_execute_server_program", "pg_reload_conf", "pg_terminate_backend", "set role", "set session authorization"}
)

// runConsoleSQL runs up to consoleMaxStmts statements and returns one result
// per statement.
func runConsoleSQL(query string, d deterministicHTTPDecoy) []sqlResult {
	if len(query) > consoleMaxQueryLen {
		query = query[:consoleMaxQueryLen]
	}
	var results []sqlResult
	for _, stmt := range strings.Split(query, ";") {
		stmt = strings.TrimSpace(stmt)
		if stmt == "" {
			continue
		}
		if len(results) >= consoleMaxStmts {
			break
		}
		r := runStatement(stmt, d)
		results = append(results, r)
		if r.errMsg != "" {
			break // like a real client, stop at the first error.
		}
	}
	return results
}

func runStatement(stmt string, d deterministicHTTPDecoy) sqlResult {
	low := strings.ToLower(stmt)

	verb := strings.ToLower(firstWordRe.FindString(low))

	for _, w := range writeVerbs {
		if verb == w {
			return sqlResult{
				errCode: "25006",
				errMsg:  fmt.Sprintf("cannot execute %s in a read-only transaction", strings.ToUpper(verb)),
				danger:  "write statement: " + strings.ToUpper(verb),
			}
		}
	}

	for _, bit := range privilegedBits {
		if bit == "copy " {
			if verb != "copy" {
				continue
			}
		}
		if bit == "copy " || strings.Contains(low, bit) {
			name := strings.TrimSpace(bit)
			if name == "copy" {
				return sqlResult{errCode: "42501", errMsg: "permission denied to COPY to or from an external program", danger: "COPY/program execution"}
			}
			return sqlResult{errCode: "42501", errMsg: fmt.Sprintf("permission denied for function %s", name), danger: "privileged function: " + name}
		}
	}

	switch {
	case strings.Contains(low, "pg_shadow") || strings.Contains(low, "pg_authid"):
		name := "pg_authid"
		if strings.Contains(low, "pg_shadow") {
			name = "pg_shadow"
		}
		return sqlResult{errCode: "42501", errMsg: "permission denied for table " + name}
	case versionRe.MatchString(low):
		return sqlResult{cols: []string{"version"}, rows: [][]string{{"PostgreSQL 15.6 (Debian 15.6-1.pgdg120+2) on x86_64-pc-linux-gnu, compiled by gcc (Debian 12.2.0-14) 12.2.0, 64-bit"}}}
	case userRe.MatchString(low):
		return sqlResult{cols: []string{"current_user"}, rows: [][]string{{consoleDB}}}
	case currentDBRe.MatchString(low):
		return sqlResult{cols: []string{"current_database"}, rows: [][]string{{consoleDB}}}
	case literalIntRe.MatchString(low):
		n := strings.TrimSpace(strings.TrimPrefix(low, "select"))
		return sqlResult{cols: []string{"?column?"}, rows: [][]string{{n}}}
	case strings.Contains(low, "information_schema.tables") || strings.Contains(low, "pg_tables") || strings.Contains(low, "pg_catalog.pg_class"):
		return listTablesResult()
	case strings.Contains(low, "information_schema.columns"):
		return listColumnsResult(low)
	}

	if m := selectFromRe.FindStringSubmatch(stmt); m != nil {
		return selectResult(m[1], m[2], m[3], d)
	}

	tok := firstWordRe.FindString(stmt)
	return sqlResult{errCode: "42601", errMsg: fmt.Sprintf(`syntax error at or near "%s"`, tok)}
}

func listTablesResult() sqlResult {
	r := sqlResult{cols: []string{"table_schema", "table_name", "table_type"}}
	for _, t := range consoleTables {
		r.rows = append(r.rows, []string{"public", t.name, "BASE TABLE"})
	}
	return r
}

func listColumnsResult(low string) sqlResult {
	r := sqlResult{cols: []string{"column_name", "data_type"}}
	name := ""
	if m := tableNameRe.FindStringSubmatch(low); m != nil {
		name = m[1]
	}
	for _, t := range consoleTables {
		if name != "" && t.name != name {
			continue
		}
		for _, c := range t.cols {
			r.rows = append(r.rows, []string{c.name, c.typ})
		}
	}
	return r
}

func selectResult(colExpr, tableName, rest string, d deterministicHTTPDecoy) sqlResult {
	t, ok := findConsoleTable(tableName)
	if !ok {
		return sqlResult{errCode: "42P01", errMsg: fmt.Sprintf(`relation "%s" does not exist`, strings.Trim(tableName, `"`))}
	}

	if strings.EqualFold(strings.ReplaceAll(colExpr, " ", ""), "count(*)") {
		return sqlResult{cols: []string{"count"}, rows: [][]string{{strconv.Itoa(t.rows)}}}
	}

	limit := consoleDefaultRows
	if m := limitRe.FindStringSubmatch(rest); m != nil {
		if n, err := strconv.Atoi(m[1]); err == nil {
			limit = n
		}
	}
	if limit > consoleMaxRows {
		limit = consoleMaxRows
	}
	offset := 0
	if m := offsetRe.FindStringSubmatch(rest); m != nil {
		if n, err := strconv.Atoi(m[1]); err == nil && n >= 0 && n < t.rows {
			offset = n
		}
	}

	idx := make([]int, 0, len(t.cols))
	cols := make([]string, 0, len(t.cols))
	if strings.TrimSpace(colExpr) == "*" {
		for i, c := range t.cols {
			idx = append(idx, i)
			cols = append(cols, c.name)
		}
	} else {
		for _, want := range strings.Split(colExpr, ",") {
			want = strings.ToLower(strings.Trim(strings.TrimSpace(want), `"`))
			found := -1
			for i, c := range t.cols {
				if c.name == want {
					found = i
					break
				}
			}
			if found < 0 {
				return sqlResult{errCode: "42703", errMsg: fmt.Sprintf(`column "%s" does not exist`, want)}
			}
			idx = append(idx, found)
			cols = append(cols, t.cols[found].name)
		}
	}

	res := sqlResult{cols: cols}
	for _, row := range t.rowsAt(d, offset, limit) {
		out := make([]string, len(idx))
		for j, i := range idx {
			out[j] = row[i]
		}
		res.rows = append(res.rows, out)
	}
	return res
}
