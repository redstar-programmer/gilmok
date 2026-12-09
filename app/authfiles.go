package main

// Edit Authelia's own files on screen: configuration.yml and users_database.yml.
//
//   GET /api/authelia/files/{file}            file = config | users
//   PUT /api/authelia/files/{file} {content}  step-up; config → 「연결·시스템」, users → 「Authelia 사용자」
//
// Secrets never leave Gilmok (CLAUDE.md §9): every secret-looking value (password hashes, *_secret,
// keys, tokens …) is sent as '***' and put back from the current file when the edited text still
// says '***' at the same place (the YAML key path — users.<name>.password survives reordering).
// A new plain password typed into users_database.yml is hashed (argon2id) before it is written.
//
// Saving is the same as any other Authelia change: validate (config: Authelia's own validator in its
// container) → back up → write in place → restart → wait for "Startup complete" → roll back on
// failure. The access_control block stays Gilmok's: an edit to it is replaced by the live block
// (it is generated from the services — change it in 「접근 정책」).

import (
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

const maskedValue = "'***'"

var (
	reYAMLSecret = regexp.MustCompile(`(?i)^(password|secret|key|token|[a-z0-9_]*_(secret|password|token|key))$`)
	reYAMLKey    = regexp.MustCompile(`^([A-Za-z0-9_.\-]+|'[^']*'|"[^"]*")[ \t]*:(?:[ \t]+(.*))?$`)
	reHashLike   = regexp.MustCompile(`^\$(argon2(id|i|d)|2[aby]|pbkdf2[a-z0-9-]*|scrypt|sha512|6|5)\$`)
)

// yamlSecret: one secret value in the text — its key path and where its text is.
type yamlSecret struct {
	Path    string
	Key     string
	Line    int // 0-based line of the key
	Col     int // byte offset of the value in that line
	EndLine int // last line of the value (block scalars span lines)
	EndCol  int // byte offset after the value in EndLine
	Raw     string
	Value   string // unquoted, single-line values only
	Block   bool
}

// findSecrets: a small indentation-based walk (no full YAML parse: configs with {{ secret }}
// templates are not valid YAML until Authelia renders them).
func findSecrets(text string) []yamlSecret {
	lines := strings.Split(text, "\n")
	type frame struct {
		ind  int
		key  string
		item int // list items seen under this key
	}
	var stack []frame
	var out []yamlSecret
	blockInd := -1 // inside a block scalar whose key sat at this indentation
	for i := 0; i < len(lines); i++ {
		l := strings.TrimRight(lines[i], "\r")
		t := strings.TrimLeft(l, " \t")
		ind := len(l) - len(t)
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
		// list items: "- key: v" opens an element of the enclosing key
		for strings.HasPrefix(t, "- ") || t == "-" {
			idx := 0
			if len(stack) > 0 {
				idx = stack[len(stack)-1].item
				stack[len(stack)-1].item++
			}
			stack = append(stack, frame{ind: ind, key: fmt.Sprintf("[%d]", idx)})
			t = strings.TrimLeft(strings.TrimPrefix(t, "-"), " ")
			ind = len(l) - len(t)
		}
		m := reYAMLKey.FindStringSubmatch(t)
		if m == nil {
			continue
		}
		key := strings.Trim(m[1], `'"`)
		stack = append(stack, frame{ind: ind, key: key})
		val := m[2]
		if !reYAMLSecret.MatchString(key) || val == "" {
			if strings.HasPrefix(strings.TrimSpace(val), "|") || strings.HasPrefix(strings.TrimSpace(val), ">") {
				blockInd = ind
			}
			continue
		}
		var parts []string
		for _, f := range stack {
			parts = append(parts, f.key)
		}
		s := yamlSecret{Path: strings.Join(parts, "."), Key: key, Line: i, EndLine: i}
		s.Col = len(l) - len(val)
		v := val
		switch {
		case strings.HasPrefix(v, "|") || strings.HasPrefix(v, ">"):
			s.Block = true
			end := i
			for j := i + 1; j < len(lines); j++ {
				lj := strings.TrimRight(lines[j], "\r")
				tj := strings.TrimLeft(lj, " \t")
				if tj != "" && len(lj)-len(tj) <= ind {
					break
				}
				if tj != "" {
					end = j
				}
			}
			s.EndLine = end
			s.EndCol = len(strings.TrimRight(lines[end], "\r"))
			if end == i {
				s.EndCol = len(l)
			}
			blockInd = ind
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
			s.EndCol = s.Col + min(e+1, len(v))
			s.Value = strings.ReplaceAll(v[1:min(e, len(v))], "''", "'")
		case strings.HasPrefix(v, `"`):
			e := 1
			for e < len(v) && v[e] != '"' {
				if v[e] == '\\' {
					e++
				}
				e++
			}
			s.EndCol = s.Col + min(e+1, len(v))
			s.Value = v[1:min(e, len(v))]
		default:
			e := len(v)
			if k := strings.Index(v, " #"); k >= 0 {
				e = k
			}
			e = len(strings.TrimRight(v[:e], " \t"))
			s.EndCol = s.Col + e
			s.Value = v[:e]
		}
		if !s.Block && (s.Value == "" || strings.Contains(s.Value, "{{") || strings.HasPrefix(s.Value, "*") && s.Value != "***") {
			continue // empty, a {{ secret }} template or an alias: nothing secret in the text
		}
		var b strings.Builder
		for j := s.Line; j <= s.EndLine; j++ {
			lj := strings.TrimRight(lines[j], "\r")
			from, to := 0, len(lj)
			if j == s.Line {
				from = s.Col
			}
			if j == s.EndLine {
				to = s.EndCol
			}
			if j > s.Line {
				b.WriteByte('\n')
			}
			if from <= to {
				b.WriteString(lj[from:to])
			}
		}
		s.Raw = b.String()
		out = append(out, s)
	}
	return out
}

// replaceSecrets rewrites the given secrets' text (bottom-up so earlier positions stay valid).
func replaceSecrets(text string, secs []yamlSecret, with func(yamlSecret) (string, bool)) string {
	lines := strings.Split(text, "\n")
	sort.Slice(secs, func(i, j int) bool { return secs[i].Line > secs[j].Line })
	for _, s := range secs {
		rep, ok := with(s)
		if !ok {
			continue
		}
		first := lines[s.Line]
		last := strings.TrimRight(lines[s.EndLine], "\r")
		cr := ""
		if strings.HasSuffix(lines[s.EndLine], "\r") {
			cr = "\r"
		}
		merged := first[:s.Col] + rep + last[min(s.EndCol, len(last)):] + cr
		lines = append(lines[:s.Line], append([]string{merged}, lines[s.EndLine+1:]...)...)
	}
	return strings.Join(lines, "\n")
}

func maskSecrets(text string) (string, int) {
	secs := findSecrets(text)
	return replaceSecrets(text, secs, func(yamlSecret) (string, bool) { return maskedValue, true }), len(secs)
}

// unmaskSecrets: '***' → the current file's value at the same key path. users: a typed plain
// password is hashed.
func unmaskSecrets(edited, current string, users bool) (string, error) {
	orig := map[string]string{}
	for _, s := range findSecrets(current) {
		orig[s.Path] = s.Raw
	}
	var errs []string
	out := replaceSecrets(edited, findSecrets(edited), func(s yamlSecret) (string, bool) {
		if !s.Block && s.Value == "***" {
			raw, ok := orig[s.Path]
			if !ok {
				errs = append(errs, s.Path)
				return "", false
			}
			return raw, true
		}
		if users && !s.Block && strings.EqualFold(s.Key, "password") && !reHashLike.MatchString(s.Value) {
			if len(s.Value) < 10 {
				errs = append(errs, s.Path+" (새 비밀번호는 10자 이상)")
				return "", false
			}
			h, err := HashPassword(s.Value)
			if err != nil {
				errs = append(errs, s.Path)
				return "", false
			}
			return q(h), true
		}
		return "", false
	})
	if len(errs) > 0 {
		return "", fmt.Errorf("가려진 값(***)의 원래 값을 찾지 못했습니다: %s — 키 이름이나 위치를 바꿨다면 그 값을 다시 넣으세요", strings.Join(errs, ", "))
	}
	return out, nil
}

func (a *App) autheliaFile(which string) (string, string, error) {
	st := a.store.Snapshot().Settings
	if !st.UseAuthelia {
		return "", "", errors.New("Authelia를 쓰지 않도록 설정되어 있습니다")
	}
	switch which {
	case "config":
		return st.AutheliaConfig, "configuration.yml", nil
	case "users":
		return st.AutheliaUsers, "users_database.yml", nil
	}
	return "", "", errors.New("config 또는 users")
}

func (a *App) getAutheliaFile(w http.ResponseWriter, r *http.Request) {
	which := r.PathValue("file")
	p, label, err := a.autheliaFile(which)
	if err != nil {
		fail(w, 400, err)
		return
	}
	if which == "config" && !a.auth.can(r, "system") || which == "users" && !a.auth.can(r, "authelia_users") {
		fail(w, 403, errors.New("권한이 없습니다"))
		return
	}
	b, err := os.ReadFile(p)
	if err != nil {
		fail(w, 404, fmt.Errorf("%s 을(를) 읽지 못했습니다: %v", label, err))
		return
	}
	masked, n := maskSecrets(string(b))
	st := a.store.Snapshot().Settings
	writeJSON(w, 200, map[string]any{"content": masked, "path": p, "masked": n, "label": label,
		"docker": autheliaInDocker(st), "managed": a.store.Snapshot().Stacks["authelia"] != nil})
}

func (a *App) putAutheliaFile(w http.ResponseWriter, r *http.Request) {
	which := r.PathValue("file")
	p, label, err := a.autheliaFile(which)
	if err != nil {
		fail(w, 400, err)
		return
	}
	if which == "config" && !a.auth.can(r, "system") {
		fail(w, 403, errors.New("「연결·시스템」 권한이 필요합니다"))
		return
	}
	var in struct {
		Content string `json:"content"`
	}
	if err := readJSON(r, &in); err != nil {
		fail(w, 400, err)
		return
	}
	edited := strings.ReplaceAll(in.Content, "\r\n", "\n")
	if strings.TrimSpace(edited) == "" || len(edited) > 1<<20 {
		fail(w, 400, errors.New("내용이 비어 있거나 너무 큽니다 (1MB까지)"))
		return
	}
	if which == "users" {
		a.usersMu.Lock()
		defer a.usersMu.Unlock()
	}
	a.applyMu.Lock()
	defer a.applyMu.Unlock()
	cur, err := os.ReadFile(p)
	if err != nil {
		fail(w, 500, fmt.Errorf("현재 %s 을(를) 읽지 못했습니다 (되돌릴 원본이 없어 중단): %v", label, err))
		return
	}
	content, err := unmaskSecrets(edited, string(cur), which == "users")
	if err != nil {
		fail(w, 400, err)
		return
	}
	var notes []string
	if which == "config" {
		live := ExtractAccessControl(string(cur))
		if live != "" && strings.TrimSpace(ExtractAccessControl(content)) != strings.TrimSpace(live) {
			content = ReplaceAccessControl(content, live)
			notes = append(notes, "access_control 블록은 길목이 서비스 설정에서 만들어 바꾸지 않았습니다 — 「접근 정책」에서 고치세요")
		}
	} else {
		if _, err := parseUsersYAML([]byte(content)); err != nil {
			fail(w, 400, err)
			return
		}
	}
	if content == string(cur) {
		writeJSON(w, 200, map[string]any{"ok": true, "unchanged": true, "notes": notes})
		return
	}
	lines, err := a.applyAutheliaFile(which, p, label, content, cur)
	res := map[string]any{"ok": err == nil, "log": lines, "notes": notes}
	if err != nil {
		res["error"] = err.Error()
	}
	a.auth.audit(r, "audit", map[bool]string{true: "info", false: "warn"}[err == nil], "Authelia 파일 편집", label,
		map[bool]string{true: fmt.Sprintf("%s 저장", label), false: fmt.Sprintf("%s 저장 실패 — 되돌림", label)}[err == nil], nil)
	writeJSON(w, 200, res)
}

// parseUsersYAML: what Authelia refuses at start (groups must be a list …), checked before writing.
func parseUsersYAML(b []byte) (map[string]*AUser, error) {
	dir, err := os.MkdirTemp("", "gm-users-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(dir)
	f := filepath.Join(dir, "users.yml")
	if err := os.WriteFile(f, b, 0o600); err != nil {
		return nil, err
	}
	u, err := LoadUsers(f)
	if err != nil {
		return nil, fmt.Errorf("users_database.yml 형식 오류: %v", err)
	}
	if len(u) == 0 {
		return nil, errors.New("사용자가 한 명도 없습니다 — Authelia가 시작하지 못합니다")
	}
	return u, nil
}

// applyAutheliaFile: validate → back up → write in place → restart → roll back on failure.
// applyAutheliaFile runs with applyMu held from before the original file was read.
func (a *App) applyAutheliaFile(which, p, label, content string, old []byte) ([]string, error) {
	L := &logger{}
	st := a.store.Snapshot().Settings
	if which == "config" {
		L.f("• 검증")
		if err := validateAutheliaConfig(st, content); err != nil {
			L.f("  ✗ %v", err)
			return L.lines, err
		}
		L.f("  ✓ 통과")
	}
	dir, err := backup(a.dataDir, "authelia-"+which, map[string]string{label: p})
	if err != nil {
		return L.lines, err
	}
	L.f("• 백업: %s", dir)
	if err := writeInPlace(p, []byte(content)); err != nil {
		L.f("  ✗ 쓰기 실패: %v", err)
		restoreAuthelia(L, st, p, old)
		return L.lines, fmt.Errorf("%s 쓰기 실패 — 되돌렸습니다", label)
	}
	if !autheliaInDocker(st) {
		L.f("  ✓ %s 을(를) 썼습니다 — Authelia를 다시 시작하면 반영됩니다", label)
		a.markAutheliaRestart(which, p, filepath.Join(dir, label))
		return L.lines, nil
	}
	L.f("▶ Authelia 재시작")
	if err := restartAuthelia(st); err != nil {
		L.f("  ✗ %v", err)
		restoreAuthelia(L, st, p, old)
		return L.lines, fmt.Errorf("Authelia가 새 %s 로 시작하지 못해 되돌렸습니다", label)
	}
	L.f("  ✓ 정상 시작")
	return L.lines, nil
}
