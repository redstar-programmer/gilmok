package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const importedCfg = `theme: dark
jwt_secret: {{ secret "/other/jwt" }}
session:
  expiration: 2h
  secret: {{ secret "/other/session" }}
regulation:
  max_retries: 5
storage:
  local:
    path: /other/db.sqlite3
notifier:
  smtp:
    address: submission://smtp.example.com:587
    sender: Auth <auth@example.com>
    password: mail-secret-1
access_control:
  default_policy: deny
  rules:
    - domain: photos.example.com
      policy: one_factor
      subject: group:family
`

func TestAutheliaImport(t *testing.T) {
	f, sf := newStack(t)
	stackDocker(t, sf)
	c := f.admin(t)
	post := func(body map[string]any) map[string]any {
		b, _ := json.Marshal(body)
		return c.must(200, "POST", "/api/authelia/import", string(b))
	}
	before := read(t, sf.autheliaCfg)

	// preview: options mode lists the catalog values, hides secrets, writes nothing
	m := post(map[string]any{"config": map[string]string{"name": "configuration.yml", "content": importedCfg}, "rules": true, "dry": true})
	raw, _ := json.Marshal(m)
	if strings.Contains(string(raw), "mail-secret-1") {
		t.Fatal("secret in the preview")
	}
	cfg := m["config"].(map[string]any)
	paths := map[string]bool{}
	for _, ch := range cfg["changes"].([]any) {
		paths[ch.(map[string]any)["path"].(string)] = true
	}
	for _, p := range []string{"theme", "session.expiration", "regulation.max_retries", "notifier.smtp.address", "notifier.smtp.password", "notifier"} {
		if !paths[p] {
			t.Fatalf("preview misses %s: %v", p, paths)
		}
	}
	if rs := m["rules"].(map[string]any)["services"].([]any); len(rs) != 1 || rs[0] != "photos" {
		t.Fatalf("rules: %v", m["rules"])
	}
	if read(t, sf.autheliaCfg) != before {
		t.Fatal("dry run wrote")
	}

	// apply: only the options come in; storage path, secrets templates and access_control stay ours
	m = post(map[string]any{"config": map[string]string{"name": "configuration.yml", "content": importedCfg}, "rules": true})
	if m["ok"] != true {
		t.Fatalf("apply: %v", m)
	}
	got := read(t, sf.autheliaCfg)
	for _, want := range []string{"theme: 'dark'", "expiration: '2h'", "max_retries: 5", "address: 'submission://smtp.example.com:587'", "old.example.com"} {
		if !strings.Contains(got, want) {
			t.Fatalf("missing %q:\n%s", want, got)
		}
	}
	if strings.Contains(got, "/other/") || strings.Contains(got, "filesystem") {
		t.Fatalf("foreign paths or second notifier:\n%s", got)
	}
	for _, s := range f.app.store.Snapshot().Services {
		if s.Subdomain == "photos" && (s.Authelia.Policy != "one_factor" || strings.Join(s.Authelia.Groups, ",") != "family") {
			t.Fatalf("rule not taken: %+v", s.Authelia)
		}
	}

	// replace mode: the imported file, but Gilmok's access_control; a fatal start → rolled back
	cur := read(t, sf.autheliaCfg)
	m = post(map[string]any{"config": map[string]string{"name": "c.yml", "content": importedCfg + "# gilmok_fault_injection\n"}, "mode": "replace"})
	if m["ok"] != false || read(t, sf.autheliaCfg) != cur {
		t.Fatalf("no rollback: %v", m)
	}
	m = post(map[string]any{"config": map[string]string{"name": "c.yml", "content": importedCfg}, "mode": "replace"})
	got = read(t, sf.autheliaCfg)
	if m["ok"] != true || !strings.Contains(got, "/other/db.sqlite3") || strings.Contains(got, "photos.example.com") || ExtractAccessControl(got) != ExtractAccessControl(cur) {
		t.Fatalf("replace: %v\n%s", m, got)
	}

	// users: merge adds, keeps same-name users unless overwrite; new groups get registered
	users := "users:\n  kim:\n    displayname: Kim New\n    password: $argon2id$z\n    email: kim@example.com\n    groups: [admins]\n  park:\n    displayname: Park\n    password: $argon2id$p\n    email: park@example.com\n    groups: [guests]\n"
	m = post(map[string]any{"users": map[string]string{"name": "u.yml", "content": users}, "dry": true})
	u := m["users"].(map[string]any)
	if len(u["add"].([]any)) != 1 || len(u["update"].([]any)) != 0 || u["newGroups"].([]any)[0] != "guests" {
		t.Fatalf("users preview: %v", u)
	}
	m = post(map[string]any{"users": map[string]string{"name": "u.yml", "content": users}})
	lu, _ := LoadUsers(sf.users)
	if m["ok"] != true || lu["park"] == nil || lu["kim"].DisplayName != "Kim" || lu["lee"] == nil || !hasGroup(f, "guests") {
		t.Fatalf("merge: %v %+v", m, lu)
	}
	m = post(map[string]any{"users": map[string]string{"name": "u.yml", "content": users}, "overwrite": true})
	lu, _ = LoadUsers(sf.users)
	if lu["kim"].DisplayName != "Kim New" || lu["lee"] == nil {
		t.Fatalf("overwrite: %+v", lu["kim"])
	}
	m = post(map[string]any{"users": map[string]string{"name": "u.yml", "content": users}, "usersMode": "replace", "dry": true})
	if rm := m["users"].(map[string]any)["remove"].([]any); len(rm) != 1 || rm[0] != "lee" {
		t.Fatalf("replace preview: %v", m["users"])
	}

	// server path: allowed folders only
	p := filepath.Join(f.dir, "authelia", "import.yml")
	os.WriteFile(p, []byte(importedCfg), 0o600)
	b, _ := json.Marshal(map[string]any{"config": map[string]string{"path": p}, "dry": true})
	if code, _ := c.do("POST", "/api/authelia/import", string(b)); code != 400 {
		// the data folder itself is off limits (it holds Gilmok's secrets)
		t.Fatalf("data folder path: %d", code)
	}
	b, _ = json.Marshal(map[string]any{"config": map[string]string{"path": "/proc/self/environ"}, "dry": true})
	if code, _ := c.do("POST", "/api/authelia/import", string(b)); code != 400 {
		t.Fatalf("/proc: %d", code)
	}
	// a viewer cannot import
	v := f.user(t, c, "viewer4", "viewer")
	if code, _ := v.do("POST", "/api/authelia/import", string(b)); code != 403 {
		t.Fatalf("viewer: %d", code)
	}
}

func hasGroup(f *fullApp, name string) bool {
	d := f.app.store.Snapshot()
	return d.groupSet()[name]
}

// AIMP-T: a whole-file import whose {{ secret }} templates cannot resolve here is stopped at the
// preview — with the reasons (filter off, missing secret file) — and nothing is written.
func TestAutheliaImportTemplateProblems(t *testing.T) {
	f, sf := newStack(t)
	installFakeDocker(t, func(args []string, stdin []byte) (string, error) {
		j := strings.Join(args, " ")
		switch {
		case strings.Contains(j, "config validate"):
			return "Configuration parsed and loaded with errors:\n\t- yaml: invalid map key", fmt.Errorf("exit status 1")
		case strings.Contains(j, ".Config.Env"):
			return "PATH=/usr/bin\nTZ=UTC\n", nil
		case strings.Contains(j, "test -r /other/jwt"):
			return "", fmt.Errorf("exit status 1")
		case strings.Contains(j, "test -r"):
			return "", nil
		}
		return "", fmt.Errorf("unexpected docker call: %s", j)
	})
	c := f.admin(t)
	before := read(t, sf.autheliaCfg)
	b, _ := json.Marshal(map[string]any{"config": map[string]string{"name": "c.yml", "content": importedCfg}, "mode": "replace", "dry": true})
	m := c.must(200, "POST", "/api/authelia/import", string(b))
	if m["validateError"] == nil {
		t.Fatalf("no validation in the preview: %v", m)
	}
	probs, _ := json.Marshal(m["problems"])
	for _, want := range []string{"X_AUTHELIA_CONFIG_FILTERS=template", "/other/jwt"} {
		if !strings.Contains(string(probs), want) {
			t.Fatalf("problems miss %q: %s", want, probs)
		}
	}
	if strings.Contains(string(probs), "/other/session") {
		t.Fatalf("an existing secret file reported missing: %s", probs)
	}
	if read(t, sf.autheliaCfg) != before {
		t.Fatal("preview wrote")
	}
}

// AIMP-04: "Settings only" brings an smtp notifier whose password lived in the old container's
// environment — the preview asks for it, the import refuses without it, and with the password
// (or "keep the current notifier") it goes through.
func TestAutheliaImportSMTPPassword(t *testing.T) {
	f, sf := newStack(t)
	installFakeDocker(t, func(args []string, stdin []byte) (string, error) {
		j := strings.Join(args, " ")
		switch {
		case strings.Contains(j, ".Config.Env"):
			return "PATH=/usr/bin\nAUTHELIA_SESSION_SECRET_FILE=/secrets/s\n", nil
		case strings.Contains(j, "config validate"):
			return "Configuration parsed and loaded successfully without errors.", nil
		case strings.HasPrefix(j, "restart"):
			return "", nil
		case strings.Contains(j, "{{.State.StartedAt}}"):
			return time.Now().UTC().Format(time.RFC3339Nano), nil
		case strings.HasPrefix(j, "logs"):
			return "time=x level=info msg=\"Startup complete\"", nil
		}
		return "", fmt.Errorf("unexpected docker call: %s", j)
	})
	c := f.admin(t)
	imp := "notifier:\n  disable_startup_check: false\n  smtp:\n    address: 'submission://smtp.example.com:587'\n    username: 'me@example.com'\n    sender: 'Auth <me@example.com>'\n"
	body := func(extra map[string]any) string {
		m := map[string]any{"config": map[string]string{"name": "c.yml", "content": imp}}
		for k, v := range extra {
			m[k] = v
		}
		b, _ := json.Marshal(m)
		return string(b)
	}
	before := read(t, sf.autheliaCfg)
	m := c.must(200, "POST", "/api/authelia/import", body(map[string]any{"dry": true}))
	if m["config"].(map[string]any)["smtpPassword"] != true {
		t.Fatalf("missing password not reported: %v", m["config"])
	}
	if code, _ := c.do("POST", "/api/authelia/import", body(nil)); code != 400 || read(t, sf.autheliaCfg) != before {
		t.Fatalf("import without the password: %d", code)
	}
	m = c.must(200, "POST", "/api/authelia/import", body(map[string]any{"smtpPassword": "app-pass-123"}))
	got := read(t, sf.autheliaCfg)
	if m["ok"] != true || !strings.Contains(got, "app-pass-123") || !strings.Contains(got, "smtp.example.com") || strings.Contains(got, "filesystem") {
		t.Fatalf("with the password: %v\n%s", m, got)
	}
	if raw, _ := json.Marshal(m); strings.Contains(string(raw), "app-pass-123") {
		t.Fatal("password in the response")
	}
	// keep the current notifier: nothing about mail comes in
	os.WriteFile(sf.autheliaCfg, []byte(before), 0o644)
	m = c.must(200, "POST", "/api/authelia/import", body(map[string]any{"keepNotifier": true, "dry": true}))
	if m["config"].(map[string]any)["smtpPassword"] == true || m["config"].(map[string]any)["unchanged"] != true {
		t.Fatalf("keep notifier: %v", m["config"])
	}
}
