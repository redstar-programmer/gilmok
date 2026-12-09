package main

// Text-preserving edits of a YAML mapping file (Authelia's configuration.yml): read, set and remove
// one scalar by its key path, touching only that line — comments, ordering, quoting elsewhere and
// {{ secret }} templates (not valid YAML until Authelia renders them) stay exactly as they were.
//
// It understands block mappings written with spaces, list items ("- key: v"), quoted / plain /
// block scalars and trailing comments — what Authelia configs use. Flow mappings ({a: b}) are
// treated as opaque values.

import (
	"fmt"
	"strings"
)

type yEntry struct {
	Path     string
	Key      string
	Line     int // 0-based
	Ind      int // column of the key
	ValStart int // byte offset of an inline scalar in the line, -1 = none (mapping / null)
	ValEnd   int
	Value    string // unquoted inline scalar
	Block    bool   // | or > scalar
	End      int    // last content line of the entry (its subtree, block scalar lines)
	InList   bool
}

func yLine(lines []string, i int) string { return strings.TrimRight(lines[i], "\r") }

func yIndent(l string) (int, string) {
	t := strings.TrimLeft(l, " ")
	return len(l) - len(t), t
}

// scalarExtent: the scalar at the start of v → its byte length and unquoted value.
func scalarExtent(v string) (int, string) {
	switch {
	case strings.HasPrefix(v, "'"):
		e := 1
		for e < len(v) {
			if v[e] == '\'' {
				if e+1 < len(v) && v[e+1] == '\'' {
					e += 2
					continue
				}
				break
			}
			e++
		}
		return min(e+1, len(v)), strings.ReplaceAll(v[1:min(e, len(v))], "''", "'")
	case strings.HasPrefix(v, `"`):
		e := 1
		for e < len(v) && v[e] != '"' {
			if v[e] == '\\' {
				e++
			}
			e++
		}
		return min(e+1, len(v)), strings.ReplaceAll(v[1:min(e, len(v))], `\"`, `"`)
	}
	e := len(v)
	if k := strings.Index(v, " #"); k >= 0 {
		e = k
	}
	e = len(strings.TrimRight(v[:e], " \t"))
	return e, v[:e]
}

// yamlEntries lists every mapping key with its path (list items as [i]).
func yamlEntries(text string) []yEntry {
	lines := strings.Split(text, "\n")
	type frame struct {
		ind  int
		key  string
		item int
		list bool
	}
	var stack []frame
	var out []yEntry
	blockInd := -1
	for i := range lines {
		l := yLine(lines, i)
		ind, t := yIndent(l)
		if blockInd >= 0 {
			if t == "" || ind > blockInd {
				continue
			}
			blockInd = -1
		}
		if t == "" || strings.HasPrefix(t, "#") || t == "---" {
			continue
		}
		for len(stack) > 0 && stack[len(stack)-1].ind >= ind {
			stack = stack[:len(stack)-1]
		}
		inList := false
		for strings.HasPrefix(t, "- ") || t == "-" {
			idx := 0
			if len(stack) > 0 {
				idx = stack[len(stack)-1].item
				stack[len(stack)-1].item++
			}
			stack = append(stack, frame{ind: ind, key: fmt.Sprintf("[%d]", idx), list: true})
			t = strings.TrimLeft(strings.TrimPrefix(t, "-"), " ")
			ind = len(l) - len(t)
			inList = true
		}
		m := reYAMLKey.FindStringSubmatch(t)
		if m == nil {
			continue
		}
		key := strings.Trim(m[1], `'"`)
		var parts []string
		for _, f := range stack {
			parts = append(parts, f.key)
			if f.list {
				inList = true
			}
		}
		parts = append(parts, key)
		e := yEntry{Path: strings.Join(parts, "."), Key: key, Line: i, Ind: ind, ValStart: -1, End: i, InList: inList}
		stack = append(stack, frame{ind: ind, key: key})
		val := m[2]
		if val != "" && !strings.HasPrefix(val, "#") {
			e.ValStart = len(l) - len(val)
			if strings.HasPrefix(val, "|") || strings.HasPrefix(val, ">") {
				e.Block = true
				e.ValEnd = len(l)
				blockInd = ind
			} else {
				n, v := scalarExtent(val)
				e.ValEnd = e.ValStart + n
				e.Value = v
			}
		}
		out = append(out, e)
	}
	// subtree ends: following lines that are blank, comments, deeper, or "- " items at the same column
	for k := range out {
		e := &out[k]
		for j := e.Line + 1; j < len(lines); j++ {
			ind, t := yIndent(yLine(lines, j))
			if t == "" || strings.HasPrefix(t, "#") {
				continue
			}
			if ind > e.Ind || (ind == e.Ind && e.ValStart < 0 && (strings.HasPrefix(t, "- ") || t == "-")) {
				e.End = j
				continue
			}
			break
		}
	}
	return out
}

func yFind(es []yEntry, path string) *yEntry {
	for i := range es {
		if es[i].Path == path && !es[i].InList {
			return &es[i]
		}
	}
	return nil
}

// yamlGet: the inline scalar at path.
func yamlGet(text, path string) (string, bool) {
	e := yFind(yamlEntries(text), path)
	if e == nil || e.ValStart < 0 || e.Block {
		return "", false
	}
	return e.Value, true
}

func yamlHas(text, path string) bool { return yFind(yamlEntries(text), path) != nil }

// yamlSet writes raw (already quoted / formatted) as the scalar at path, creating missing parents.
func yamlSet(text, path, raw string) (string, error) {
	lines := strings.Split(text, "\n")
	es := yamlEntries(text)
	if e := yFind(es, path); e != nil {
		l := yLine(lines, e.Line)
		cr := strings.TrimPrefix(lines[e.Line], l)
		switch {
		case e.ValStart >= 0 && !e.Block:
			lines[e.Line] = l[:e.ValStart] + raw + l[e.ValEnd:] + cr
		case e.ValStart < 0 && e.End == e.Line:
			colon := strings.Index(l[e.Ind:], ":") + e.Ind
			rest := strings.TrimLeft(l[colon+1:], " \t") // maybe a comment
			nl := l[:colon+1] + " " + raw
			if rest != "" {
				nl += " " + rest
			}
			lines[e.Line] = nl + cr
		default:
			return "", fmt.Errorf("%s 는 단일 값이 아닙니다 (하위 항목이나 여러 줄 값이 있음)", path)
		}
		return strings.Join(lines, "\n"), nil
	}
	segs := strings.Split(path, ".")
	var parent *yEntry
	at := 0
	for i := len(segs) - 1; i >= 1; i-- {
		if p := yFind(es, strings.Join(segs[:i], ".")); p != nil {
			parent, at = p, i
			break
		}
	}
	var insertAt, ind int
	if parent == nil {
		// top level: append at the end
		for len(lines) > 0 && strings.TrimSpace(lines[len(lines)-1]) == "" {
			lines = lines[:len(lines)-1]
		}
		insertAt, ind = len(lines), 0
	} else {
		if parent.ValStart >= 0 {
			if strings.TrimSpace(parent.Value) == "{}" && !parent.Block {
				// an empty inline mapping ("reset_password: {}") becomes a block mapping, then retry
				l := yLine(lines, parent.Line)
				lines[parent.Line] = strings.TrimRight(l[:parent.ValStart], " \t") + l[parent.ValEnd:] + strings.TrimPrefix(lines[parent.Line], l)
				return yamlSet(strings.Join(lines, "\n"), path, raw)
			}
			return "", fmt.Errorf("%s 에 값이 있어 그 아래에 항목을 넣을 수 없습니다", parent.Path)
		}
		ind = parent.Ind + 2
		for j := parent.Line + 1; j <= parent.End; j++ {
			ci, t := yIndent(yLine(lines, j))
			if t != "" && !strings.HasPrefix(t, "#") {
				if ci > parent.Ind {
					ind = ci
				}
				break
			}
		}
		insertAt = parent.End + 1
	}
	var add []string
	for k := at; k < len(segs); k++ {
		pad := strings.Repeat(" ", ind+(k-at)*2)
		if k == len(segs)-1 {
			add = append(add, pad+segs[k]+": "+raw)
		} else {
			add = append(add, pad+segs[k]+":")
		}
	}
	out := append(append(append([]string{}, lines[:insertAt]...), add...), lines[insertAt:]...)
	s := strings.Join(out, "\n")
	if parent == nil {
		s += "\n"
	}
	return s, nil
}

// yamlDel removes the entry at path with everything under it; parents left empty go too.
func yamlDel(text, path string) string {
	for {
		es := yamlEntries(text)
		e := yFind(es, path)
		if e == nil {
			return text
		}
		lines := strings.Split(text, "\n")
		lines = append(lines[:e.Line], lines[e.End+1:]...)
		text = strings.Join(lines, "\n")
		i := strings.LastIndex(path, ".")
		if i < 0 {
			return text
		}
		path = path[:i]
		p := yFind(yamlEntries(text), path)
		if p == nil || p.ValStart >= 0 || p.End != p.Line {
			return text // the parent still has children (or a value)
		}
	}
}
