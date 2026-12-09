package main

// Caddy global options as a form (Caddy 탭 › Caddy 설정) — the same idea as autheliaopts.go, for the
// global options block "{ … }" at the top of the base configuration (Settings.CaddyBase).
//
//   GET /api/caddy/options   current values
//   PUT /api/caddy/options   {set: {path: value}, unset: [path], force}
//                            → candidate base → whole Caddyfile validated by Caddy → saved, 「적용 대기」
//
// Only the lines of the options changed are touched (caddyGlobalEdit): snippets, comments and
// directives the form does not know stay as written. A directive that carries its own block where
// the form expects one value (admin :2019 { origins … }) is shown as "complex" and left to the
// text editor.

import (
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

var caddyOpts = []aOpt{
	// general
	{Path: "email", Type: "str", Def: ""},
	{Path: "admin", Type: "str", Def: "localhost:2019"},
	{Path: "debug", Type: "flag", Def: "false"},
	{Path: "grace_period", Type: "dur", Def: ""},
	{Path: "shutdown_delay", Type: "dur", Def: ""},
	// HTTPS · certificates
	{Path: "auto_https", Type: "enum", Def: "", Enum: []string{"", "off", "disable_redirects", "disable_certs", "ignore_loaded_certs"}},
	{Path: "local_certs", Type: "flag", Def: "false"},
	{Path: "acme_ca", Type: "str", Def: ""},
	{Path: "key_type", Type: "enum", Def: "", Enum: []string{"", "ed25519", "p256", "p384", "rsa2048", "rsa4096"}},
	{Path: "renew_interval", Type: "dur", Def: "10m"},
	{Path: "ocsp_stapling", Type: "enum", Def: "", Enum: []string{"", "off"}},
	{Path: "skip_install_trust", Type: "flag", Def: "false"},
	// servers (every listener)
	{Path: "servers.protocols", Type: "str", Def: "h1 h2 h3"},
	{Path: "servers.timeouts.read_body", Type: "dur", Def: ""},
	{Path: "servers.timeouts.read_header", Type: "dur", Def: ""},
	{Path: "servers.timeouts.write", Type: "dur", Def: ""},
	{Path: "servers.timeouts.idle", Type: "dur", Def: "5m"},
	{Path: "servers.keepalive_interval", Type: "dur", Def: ""},
	{Path: "servers.max_header_size", Type: "str", Def: "1MB"},
	{Path: "servers.trusted_proxies", Type: "str", Def: ""},
	{Path: "servers.client_ip_headers", Type: "str", Def: "X-Forwarded-For"},
	{Path: "servers.trusted_proxies_strict", Type: "flag", Def: "false"},
	// Caddy's own log
	{Path: "log.level", Type: "enum", Def: "INFO", Enum: []string{"DEBUG", "INFO", "WARN", "ERROR"}},
	{Path: "log.format", Type: "enum", Def: "", Enum: []string{"", "console", "json"}},
}

func caddyOptByPath(p string) *aOpt {
	for i := range caddyOpts {
		if caddyOpts[i].Path == p {
			return &caddyOpts[i]
		}
	}
	return nil
}

var reCaddyDur = regexp.MustCompile(`^(\d+(\.\d+)?(ns|us|µs|ms|s|m|h|d))+$`)

// caddyOptArgs checks v and returns the directive's arguments.
func caddyOptArgs(o *aOpt, v string) (string, error) {
	v = strings.TrimSpace(v)
	if strings.ContainsAny(v, "{}#\n\r\"`") || len(v) > 300 {
		return "", fmt.Errorf("%s: 한 줄로, { } # 따옴표 없이 (300자까지)", o.Path)
	}
	switch o.Type {
	case "flag":
		if v != "true" && v != "false" {
			return "", fmt.Errorf("%s: true 또는 false", o.Path)
		}
		return "", nil
	case "int":
		if _, err := strconv.Atoi(v); err != nil {
			return "", fmt.Errorf("%s: 정수", o.Path)
		}
	case "enum":
		ok := false
		for _, e := range o.Enum {
			ok = ok || v == e
		}
		if !ok || v == "" {
			var list []string
			for _, e := range o.Enum {
				if e != "" {
					list = append(list, e)
				}
			}
			return "", fmt.Errorf("%s: %s 중 하나", o.Path, strings.Join(list, ", "))
		}
	case "dur":
		if !reCaddyDur.MatchString(v) {
			return "", fmt.Errorf("%s: 기간 형식이 아닙니다 (예: 10s, 5m, 1h, 1d)", o.Path)
		}
	case "str":
		if v == "" {
			return "", fmt.Errorf("%s: 값이 비어 있습니다 — 지우려면 「기본값으로」", o.Path)
		}
	}
	return v, nil
}

// ---------------------------------------------------------------- global block editor

type cgEntry struct {
	Path   string
	Line   int
	Indent string
	Name   string
	Args   string
	Block  bool // opens a block on this line
	Inline bool // a whole block on one line: "admin :2019 { origins x }"
	End    int  // the closing line of a block (= Line otherwise)
}

func caddyTokens(l string) []string { return strings.Fields(stripComment(l)) }

// caddyGlobal finds the global options block: the first top-level block, when it has no address.
// Returns its opening and closing line (-1 when there is none).
func caddyGlobal(lines []string) (int, int) {
	for i, l := range lines {
		t := caddyTokens(l)
		if len(t) == 0 {
			continue
		}
		if len(t) == 1 && t[0] == "{" {
			depth := 0
			for j := i; j < len(lines); j++ {
				tt := caddyTokens(lines[j])
				if len(tt) == 0 {
					continue
				}
				if tt[len(tt)-1] == "{" {
					depth++
				} else if len(tt) == 1 && tt[0] == "}" {
					depth--
					if depth == 0 {
						return i, j
					}
				}
			}
			return -1, -1
		}
		return -1, -1 // the first thing is a snippet or a site: no global block
	}
	return -1, -1
}

func caddyGlobalEntries(lines []string) []cgEntry {
	gs, ge := caddyGlobal(lines)
	if gs < 0 {
		return nil
	}
	var out []cgEntry
	type fr struct {
		path string
		idx  int
	}
	var stack []fr
	for i := gs + 1; i < ge; i++ {
		t := caddyTokens(lines[i])
		if len(t) == 0 {
			continue
		}
		if len(t) == 1 && t[0] == "}" {
			if len(stack) > 0 {
				out[stack[len(stack)-1].idx].End = i
				stack = stack[:len(stack)-1]
			}
			continue
		}
		e := cgEntry{Line: i, End: i, Indent: lines[i][:len(lines[i])-len(strings.TrimLeft(lines[i], " \t"))], Name: t[0]}
		rest := t[1:]
		if len(rest) > 0 && rest[len(rest)-1] == "{" {
			e.Block = true
			rest = rest[:len(rest)-1]
		} else if len(rest) > 0 && rest[len(rest)-1] == "}" && contains(rest, "{") {
			e.Inline = true
		}
		e.Args = strings.Join(rest, " ")
		key := e.Name
		if e.Block && e.Args != "" {
			key += " " + e.Args // servers :443 { … } is not "servers"
		}
		parent := ""
		if len(stack) > 0 {
			parent = stack[len(stack)-1].path + "."
		}
		e.Path = parent + key
		out = append(out, e)
		if e.Block {
			stack = append(stack, fr{e.Path, len(out) - 1})
		}
	}
	return out
}

func cgFind(es []cgEntry, path string) *cgEntry {
	for i := range es {
		if es[i].Path == path {
			return &es[i]
		}
	}
	return nil
}

// caddyGlobalSet writes "name args" at path (flag: args ""), creating blocks and the global block.
func caddyGlobalSet(base, path, args string) (string, error) {
	lines := strings.Split(base, "\n")
	es := caddyGlobalEntries(lines)
	line := func(indent, name string) string {
		if args == "" {
			return indent + name
		}
		return indent + name + " " + args
	}
	segs := strings.Split(path, ".")
	if e := cgFind(es, path); e != nil {
		if e.Block || e.Inline {
			return "", fmt.Errorf("%s 에 하위 블록이 있어 화면에서 바꿀 수 없습니다 — 기본 골격 편집에서 고치세요", path)
		}
		nl := line(e.Indent, e.Name)
		old := lines[e.Line]
		for _, sep := range []string{" #", "\t#"} { // keep a trailing comment
			if i := strings.Index(old, sep); i >= 0 {
				nl += old[i:]
				break
			}
		}
		lines[e.Line] = nl
		return strings.Join(lines, "\n"), nil
	}
	gs, ge := caddyGlobal(lines)
	if gs < 0 {
		// no global block yet: put one at the top, after leading comments
		at := 0
		for at < len(lines) && (strings.HasPrefix(strings.TrimSpace(lines[at]), "#")) {
			at++
		}
		nl := append(append(append([]string{}, lines[:at]...), "{", "}"), lines[at:]...)
		return caddyGlobalSet(strings.Join(nl, "\n"), path, args)
	}
	// deepest existing parent block
	insertAt, indent, from := ge, "\t", 0
	for i := len(segs) - 1; i >= 1; i-- {
		if p := cgFind(es, strings.Join(segs[:i], ".")); p != nil {
			if !p.Block {
				return "", fmt.Errorf("%s 는 블록이 아니라 그 아래에 넣을 수 없습니다", p.Path)
			}
			insertAt, indent, from = p.End, p.Indent+"\t", i
			break
		}
	}
	var add []string
	for k := from; k < len(segs); k++ {
		pad := indent + strings.Repeat("\t", k-from)
		if k == len(segs)-1 {
			add = append(add, line(pad, segs[k]))
		} else {
			add = append(add, pad+segs[k]+" {")
		}
	}
	for k := len(segs) - 2; k >= from; k-- {
		add = append(add, indent+strings.Repeat("\t", k-from)+"}")
	}
	out := append(append(append([]string{}, lines[:insertAt]...), add...), lines[insertAt:]...)
	return strings.Join(out, "\n"), nil
}

// caddyGlobalDel removes path (with its block); blocks left empty go too, the global block as well.
func caddyGlobalDel(base, path string) string {
	for {
		lines := strings.Split(base, "\n")
		es := caddyGlobalEntries(lines)
		e := cgFind(es, path)
		if e == nil {
			return base
		}
		lines = append(lines[:e.Line], lines[e.End+1:]...)
		base = strings.Join(lines, "\n")
		i := strings.LastIndex(path, ".")
		if i < 0 {
			// the global block itself empty? → remove it
			lines = strings.Split(base, "\n")
			gs, ge := caddyGlobal(lines)
			if gs >= 0 {
				empty := true
				for j := gs + 1; j < ge; j++ {
					if len(caddyTokens(lines[j])) > 0 {
						empty = false
					}
				}
				if empty {
					lines = append(lines[:gs], lines[ge+1:]...)
					base = strings.Join(lines, "\n")
				}
			}
			return base
		}
		path = path[:i]
		p := cgFind(caddyGlobalEntries(strings.Split(base, "\n")), path)
		if p == nil || !p.Block {
			return base
		}
		lines = strings.Split(base, "\n")
		empty := true
		for j := p.Line + 1; j < p.End; j++ {
			if len(caddyTokens(lines[j])) > 0 {
				empty = false
			}
		}
		if !empty {
			return base
		}
	}
}

// ---------------------------------------------------------------- API

type cOptValue struct {
	aOpt
	Value   string `json:"value"`
	Set     bool   `json:"set"`
	Complex bool   `json:"complex"` // written with its own block — edit in the base text
}

func caddyOptionValues(base string) []cOptValue {
	es := caddyGlobalEntries(strings.Split(base, "\n"))
	out := make([]cOptValue, 0, len(caddyOpts))
	for _, o := range caddyOpts {
		v := cOptValue{aOpt: o}
		if e := cgFind(es, o.Path); e != nil {
			v.Set = true
			v.Complex = e.Block || e.Inline
			if o.Type == "flag" {
				v.Value = "true"
			} else if !v.Complex {
				v.Value = e.Args
			}
		}
		out = append(out, v)
	}
	return out
}

func applyCaddyOptions(base string, set map[string]string, unset []string) (string, []string, error) {
	keys := make([]string, 0, len(set))
	for k := range set {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var changed []string
	for _, k := range keys {
		o := caddyOptByPath(k)
		if o == nil {
			return "", nil, fmt.Errorf("모르는 항목: %s", k)
		}
		args, err := caddyOptArgs(o, set[k])
		if err != nil {
			return "", nil, err
		}
		if o.Type == "flag" && set[k] == "false" {
			base = caddyGlobalDel(base, k)
		} else if base, err = caddyGlobalSet(base, k, args); err != nil {
			return "", nil, err
		}
		changed = append(changed, k)
	}
	for _, k := range unset {
		if caddyOptByPath(k) == nil {
			return "", nil, fmt.Errorf("모르는 항목: %s", k)
		}
		if cgFind(caddyGlobalEntries(strings.Split(base, "\n")), k) != nil {
			base = caddyGlobalDel(base, k)
			changed = append(changed, k+" (기본값)")
		}
	}
	if err := checkBraces(base); err != nil {
		return "", nil, err
	}
	return base, changed, nil
}

func (a *App) getCaddyOptions(w http.ResponseWriter, r *http.Request) {
	d := a.store.Snapshot()
	gs, _ := caddyGlobal(strings.Split(d.Settings.CaddyBase, "\n"))
	writeJSON(w, 200, map[string]any{"options": caddyOptionValues(d.Settings.CaddyBase), "hasGlobal": gs >= 0,
		"managed": d.Stacks["caddy"] != nil, "mode": caddyMode(d.Settings)})
}

func (a *App) putCaddyOptions(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Set   map[string]string `json:"set"`
		Unset []string          `json:"unset"`
		Force bool              `json:"force"` // save without Caddy's own validation (Caddy unreachable)
	}
	if err := readJSON(r, &in); err != nil {
		fail(w, 400, err)
		return
	}
	d := a.store.Snapshot()
	base, changed, err := applyCaddyOptions(d.Settings.CaddyBase, in.Set, in.Unset)
	if err != nil {
		fail(w, 400, err)
		return
	}
	if base == d.Settings.CaddyBase {
		writeJSON(w, 200, map[string]any{"ok": true, "unchanged": true})
		return
	}
	L := &logger{}
	if !in.Force {
		cand := d
		cand.Settings.CaddyBase = base
		gen, _ := a.caddyGenData(cand)
		L.f("▶ 바뀐 전역 옵션으로 만든 Caddyfile 전체를 검증")
		if err := validateCaddy(d.Settings, GenerateCaddyfile(gen)); err != nil {
			L.f("  ✗ %v", err)
			writeJSON(w, 200, map[string]any{"ok": false, "error": err.Error(), "log": L.lines, "validation": true})
			return
		}
		L.f("  ✓ 검증 통과")
	}
	if err := a.store.Update(func(x *Data) error {
		if x.Settings.CaddyBase != d.Settings.CaddyBase {
			return errors.New("그 사이에 기본 골격이 바뀌었습니다 — 화면을 새로 고친 뒤 다시 하세요")
		}
		x.Settings.CaddyBase = base
		x.markDirty("Caddy 전역 옵션 변경")
		return nil
	}); err != nil {
		fail(w, 409, err)
		return
	}
	L.f("• 저장했습니다 — 「적용」하면 Caddy에 반영됩니다")
	a.auth.audit(r, "audit", "info", "Caddy 전역 옵션 변경", truncate(strings.Join(changed, ", "), 200), fmt.Sprintf("Caddy 전역 옵션 %d개 변경", len(changed)), map[string]any{"changed": changed, "force": in.Force})
	writeJSON(w, 200, map[string]any{"ok": true, "changed": changed, "log": L.lines, "pending": true})
}
