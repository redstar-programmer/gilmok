package main

// Authelia options as a form (Authelia 탭 › Authelia 설정): each option is one key in
// configuration.yml, read and written in place (yamledit.go) so comments, {{ secret }} templates
// and everything the form does not know stay untouched.
//
//   GET /api/authelia/options   current values (secrets: only whether they are set)
//   PUT /api/authelia/options   {set: {path: value}, unset: [path], notifier: "filesystem"|"smtp"}
//                               step-up, 「연결·시스템」 → validate → back up → write → restart → roll back
//
// The catalog here (types, defaults: Authelia v4.38) is the single list the UI draws from; labels and
// help text live in the UI. "unset" removes the key so Authelia's default applies again.

import (
	"errors"
	"fmt"
	"net/http"
	"os"
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

type aOpt struct {
	Path  string   `json:"path"`
	Type  string   `json:"type"` // bool | int | enum | ienum | dur | str | secret
	Def   string   `json:"def"`
	Enum  []string `json:"enum,omitempty"`
	Min   int      `json:"min,omitempty"`
	Max   int      `json:"max,omitempty"`
	Words []string `json:"words,omitempty"` // dur: literal words also allowed (always, disable …)
}

var autheliaOpts = []aOpt{
	// general
	{Path: "theme", Type: "enum", Def: "light", Enum: []string{"light", "dark", "grey", "auto"}},
	{Path: "default_2fa_method", Type: "enum", Def: "", Enum: []string{"", "totp", "webauthn", "mobile_push"}},
	{Path: "log.level", Type: "enum", Def: "info", Enum: []string{"error", "warn", "info", "debug", "trace"}},
	{Path: "log.format", Type: "enum", Def: "text", Enum: []string{"text", "json"}},
	// session
	{Path: "session.expiration", Type: "dur", Def: "1h"},
	{Path: "session.inactivity", Type: "dur", Def: "5m"},
	{Path: "session.remember_me", Type: "dur", Def: "1M", Words: []string{"-1"}},
	{Path: "session.same_site", Type: "enum", Def: "lax", Enum: []string{"lax", "strict", "none"}},
	// regulation (login attempts)
	{Path: "regulation.max_retries", Type: "int", Def: "3", Min: 0, Max: 100},
	{Path: "regulation.find_time", Type: "dur", Def: "2m"},
	{Path: "regulation.ban_time", Type: "dur", Def: "5m"},
	// TOTP
	{Path: "totp.disable", Type: "bool", Def: "false"},
	{Path: "totp.issuer", Type: "str", Def: "Authelia"},
	{Path: "totp.algorithm", Type: "enum", Def: "SHA1", Enum: []string{"SHA1", "SHA256", "SHA512"}},
	{Path: "totp.digits", Type: "ienum", Def: "6", Enum: []string{"6", "8"}},
	{Path: "totp.period", Type: "int", Def: "30", Min: 15, Max: 300},
	{Path: "totp.skew", Type: "int", Def: "1", Min: 0, Max: 10},
	// WebAuthn (security keys, passkeys)
	{Path: "webauthn.disable", Type: "bool", Def: "false"},
	{Path: "webauthn.display_name", Type: "str", Def: "Authelia"},
	{Path: "webauthn.timeout", Type: "dur", Def: "60s"},
	{Path: "webauthn.selection_criteria.user_verification", Type: "enum", Def: "preferred", Enum: []string{"discouraged", "preferred", "required"}},
	// password policy (password reset / change in the portal)
	{Path: "password_policy.standard.enabled", Type: "bool", Def: "false"},
	{Path: "password_policy.standard.min_length", Type: "int", Def: "8", Min: 1, Max: 128},
	{Path: "password_policy.standard.max_length", Type: "int", Def: "0", Min: 0, Max: 10000},
	{Path: "password_policy.standard.require_uppercase", Type: "bool", Def: "false"},
	{Path: "password_policy.standard.require_lowercase", Type: "bool", Def: "false"},
	{Path: "password_policy.standard.require_number", Type: "bool", Def: "false"},
	{Path: "password_policy.standard.require_special", Type: "bool", Def: "false"},
	{Path: "password_policy.zxcvbn.enabled", Type: "bool", Def: "false"},
	{Path: "password_policy.zxcvbn.min_score", Type: "int", Def: "3", Min: 1, Max: 4},
	// users file
	{Path: "authentication_backend.password_reset.disable", Type: "bool", Def: "false"},
	{Path: "authentication_backend.refresh_interval", Type: "dur", Def: "5m", Words: []string{"always", "disable"}},
	{Path: "authentication_backend.file.watch", Type: "bool", Def: "false"},
	{Path: "authentication_backend.file.search.email", Type: "bool", Def: "false"},
	{Path: "authentication_backend.file.search.case_insensitive", Type: "bool", Def: "false"},
	{Path: "authentication_backend.file.password.algorithm", Type: "enum", Def: "argon2", Enum: []string{"argon2", "sha2crypt", "pbkdf2", "bcrypt", "scrypt"}},
	// identity validation
	{Path: "identity_validation.reset_password.jwt_lifespan", Type: "dur", Def: "5m"},
	{Path: "identity_validation.elevated_session.code_lifespan", Type: "dur", Def: "5m"},
	{Path: "identity_validation.elevated_session.elevation_lifespan", Type: "dur", Def: "10m"},
	// notifier
	{Path: "notifier.disable_startup_check", Type: "bool", Def: "false"},
	{Path: "notifier.filesystem.filename", Type: "str", Def: ""},
	{Path: "notifier.smtp.address", Type: "str", Def: ""},
	{Path: "notifier.smtp.username", Type: "str", Def: ""},
	{Path: "notifier.smtp.password", Type: "secret", Def: ""},
	{Path: "notifier.smtp.sender", Type: "str", Def: ""},
	{Path: "notifier.smtp.subject", Type: "str", Def: "[Authelia] {title}"},
	// NTP
	{Path: "ntp.address", Type: "str", Def: "udp://time.cloudflare.com:123"},
	{Path: "ntp.disable_startup_check", Type: "bool", Def: "false"},
	{Path: "ntp.disable_failure", Type: "bool", Def: "false"},
}

func aOptByPath(p string) *aOpt {
	for i := range autheliaOpts {
		if autheliaOpts[i].Path == p {
			return &autheliaOpts[i]
		}
	}
	return nil
}

var reDuration = regexp.MustCompile(`^(\d+(\.\d+)?\s*(ms|s|m|h|d|w|M|y)\s*)+$|^\d+$`)

// aOptRaw checks v for o and returns it as it is written into YAML.
func aOptRaw(o *aOpt, v string) (string, error) {
	v = strings.TrimSpace(v)
	switch o.Type {
	case "bool":
		if v != "true" && v != "false" {
			return "", fmt.Errorf("%s: true 또는 false", o.Path)
		}
		return v, nil
	case "int":
		n, err := strconv.Atoi(v)
		if err != nil || n < o.Min || (o.Max > 0 && n > o.Max) {
			return "", fmt.Errorf("%s: %d~%d 사이의 정수", o.Path, o.Min, o.Max)
		}
		return strconv.Itoa(n), nil
	case "ienum", "enum":
		for _, e := range o.Enum {
			if v == e {
				if o.Type == "ienum" {
					return v, nil
				}
				return q(v), nil
			}
		}
		return "", fmt.Errorf("%s: %s 중 하나", o.Path, strings.Join(o.Enum, ", "))
	case "dur":
		for _, w := range o.Words {
			if v == w {
				return q(v), nil
			}
		}
		if !reDuration.MatchString(v) {
			return "", fmt.Errorf("%s: 기간 형식이 아닙니다 (예: 30s, 5m, 1h, 1d, 1M)", o.Path)
		}
		return q(v), nil
	case "str", "secret":
		if strings.ContainsAny(v, "\n\r") || len(v) > 500 {
			return "", fmt.Errorf("%s: 한 줄, 500자까지", o.Path)
		}
		if strings.Contains(v, "{{") {
			return "", fmt.Errorf("%s: {{ … }} 템플릿은 파일 편집에서 넣으세요", o.Path)
		}
		return q(v), nil
	}
	return "", fmt.Errorf("%s: 알 수 없는 형식", o.Path)
}

type aOptValue struct {
	aOpt
	Value    string `json:"value"`
	Set      bool   `json:"set"`      // written in the file (else Authelia's default applies)
	Template bool   `json:"template"` // a {{ secret }} / {{ env }} template — edit it in the file
}

func (a *App) getAutheliaOptions(w http.ResponseWriter, r *http.Request) {
	if !a.auth.can(r, "system") {
		fail(w, 403, errors.New("「연결·시스템」 권한이 필요합니다"))
		return
	}
	p, _, err := a.autheliaFile("config")
	if err != nil {
		fail(w, 400, err)
		return
	}
	b, err := os.ReadFile(p)
	if err != nil {
		fail(w, 404, fmt.Errorf("configuration.yml 을(를) 읽지 못했습니다: %v", err))
		return
	}
	text := string(b)
	es := yamlEntries(text)
	out := make([]aOptValue, 0, len(autheliaOpts))
	for _, o := range autheliaOpts {
		v := aOptValue{aOpt: o}
		if e := yFind(es, o.Path); e != nil && e.ValStart >= 0 && !e.Block {
			v.Set = true
			v.Template = strings.Contains(e.Value, "{{")
			if o.Type != "secret" && !v.Template {
				v.Value = e.Value
			}
		}
		out = append(out, v)
	}
	notifier := ""
	switch {
	case yamlHas(text, "notifier.smtp"):
		notifier = "smtp"
	case yamlHas(text, "notifier.filesystem"):
		notifier = "filesystem"
	}
	st := a.store.Snapshot().Settings
	writeJSON(w, 200, map[string]any{"options": out, "notifier": notifier, "path": p, "docker": autheliaInDocker(st),
		"ctrDir": st.AutheliaCtrDir, "managed": a.store.Snapshot().Stacks["authelia"] != nil})
}

// applyAutheliaOptions changes text; returns the new text and the paths it changed.
func applyAutheliaOptions(text string, set map[string]string, unset []string, notifier, ctrDir string) (string, []string, error) {
	var changed []string
	keys := make([]string, 0, len(set))
	for k := range set {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var err error
	for _, k := range keys {
		o := aOptByPath(k)
		if o == nil {
			return "", nil, fmt.Errorf("모르는 항목: %s", k)
		}
		if o.Type == "secret" && set[k] == "" {
			continue // a secret left empty keeps its value
		}
		raw, err := aOptRaw(o, set[k])
		if err != nil {
			return "", nil, err
		}
		if text, err = yamlSet(text, k, raw); err != nil {
			return "", nil, err
		}
		changed = append(changed, k)
	}
	for _, k := range unset {
		if aOptByPath(k) == nil {
			return "", nil, fmt.Errorf("모르는 항목: %s", k)
		}
		if yamlHas(text, k) {
			text = yamlDel(text, k)
			changed = append(changed, k+" (기본값)")
		}
	}
	// one notifier only: smtp and filesystem together make Authelia refuse to start
	switch notifier {
	case "":
	case "smtp":
		if yamlHas(text, "notifier.filesystem") {
			text = yamlDel(text, "notifier.filesystem")
			changed = append(changed, "notifier.filesystem (삭제)")
		}
		for _, k := range []string{"notifier.smtp.address", "notifier.smtp.sender"} {
			if v, ok := yamlGet(text, k); !ok || strings.TrimSpace(v) == "" {
				return "", nil, fmt.Errorf("메일(SMTP)로 보내려면 %s 가 필요합니다", k)
			}
		}
	case "filesystem":
		if yamlHas(text, "notifier.smtp") {
			text = yamlDel(text, "notifier.smtp")
			changed = append(changed, "notifier.smtp (삭제)")
		}
		if v, ok := yamlGet(text, "notifier.filesystem.filename"); !ok || strings.TrimSpace(v) == "" {
			dir := ctrDir
			if dir == "" {
				dir = "/config"
			}
			if text, err = yamlSet(text, "notifier.filesystem.filename", q(path.Join(dir, "notification.txt"))); err != nil {
				return "", nil, err
			}
			changed = append(changed, "notifier.filesystem.filename")
		}
	default:
		return "", nil, errors.New("notifier: filesystem 또는 smtp")
	}
	return text, changed, nil
}

func (a *App) putAutheliaOptions(w http.ResponseWriter, r *http.Request) {
	if !a.auth.can(r, "system") {
		fail(w, 403, errors.New("「연결·시스템」 권한이 필요합니다"))
		return
	}
	var in struct {
		Set      map[string]string `json:"set"`
		Unset    []string          `json:"unset"`
		Notifier string            `json:"notifier"`
	}
	if err := readJSON(r, &in); err != nil {
		fail(w, 400, err)
		return
	}
	a.applyMu.Lock()
	defer a.applyMu.Unlock()
	p, label, err := a.autheliaFile("config")
	if err != nil {
		fail(w, 400, err)
		return
	}
	cur, err := os.ReadFile(p)
	if err != nil {
		fail(w, 500, fmt.Errorf("현재 %s 을(를) 읽지 못했습니다 (되돌릴 원본이 없어 중단): %v", label, err))
		return
	}
	st := a.store.Snapshot().Settings
	text, changed, err := applyAutheliaOptions(string(cur), in.Set, in.Unset, in.Notifier, st.AutheliaCtrDir)
	if err != nil {
		fail(w, 400, err)
		return
	}
	if text == string(cur) {
		writeJSON(w, 200, map[string]any{"ok": true, "unchanged": true})
		return
	}
	lines, err := a.applyAutheliaFile("config", p, label, text, cur)
	res := map[string]any{"ok": err == nil, "log": lines, "changed": changed}
	if err != nil {
		res["error"] = err.Error()
	}
	a.auth.audit(r, "audit", map[bool]string{true: "info", false: "warn"}[err == nil], "Authelia 설정 변경", truncate(strings.Join(changed, ", "), 200),
		map[bool]string{true: fmt.Sprintf("Authelia 설정 %d개 변경", len(changed)), false: "Authelia 설정 변경 실패 — 되돌림"}[err == nil], map[string]any{"changed": changed})
	writeJSON(w, 200, res)
}
