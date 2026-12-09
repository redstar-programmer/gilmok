package main

import (
	"encoding/json"
	"strings"
	"testing"
)

const optsCfg = `# 내 Authelia 설정
theme: 'dark' # 어두운 테마
jwt_secret: {{ secret "/secrets/jwt" }}
log:
    level: info
session:
  secret: {{ secret "/secrets/session" }}
  cookies:
    - domain: example.com
      authelia_url: 'https://auth.example.com'
totp:
  issuer: example.com

notifier:
  filesystem:
    filename: /config/notification.txt
access_control:
  default_policy: deny
  rules:
    - domain: 'a.example.com'
      policy: one_factor
`

func TestYAMLEditPreservesText(t *testing.T) {
	// read
	if v, ok := yamlGet(optsCfg, "theme"); !ok || v != "dark" {
		t.Fatalf("theme %q %v", v, ok)
	}
	if v, _ := yamlGet(optsCfg, "log.level"); v != "info" {
		t.Fatalf("log.level %q", v)
	}
	if _, ok := yamlGet(optsCfg, "session.cookies.domain"); ok {
		t.Fatal("list item read as a plain key")
	}
	// replace in place: the comment after the value stays
	s, err := yamlSet(optsCfg, "theme", "'grey'")
	if err != nil || !strings.Contains(s, "theme: 'grey' # 어두운 테마") {
		t.Fatalf("replace: %v\n%s", err, s)
	}
	// new key under an existing parent: the parent's indentation (4) is used, after its children
	s, err = yamlSet(s, "log.format", "'json'")
	if err != nil || !strings.Contains(s, "log:\n    level: info\n    format: 'json'\nsession:") {
		t.Fatalf("child: %v\n%s", err, s)
	}
	// a new key under the session mapping goes after the cookies list, not inside it
	s, err = yamlSet(s, "session.expiration", "'2h'")
	if err != nil || !strings.Contains(s, "      authelia_url: 'https://auth.example.com'\n  expiration: '2h'\n") {
		t.Fatalf("after list: %v\n%s", err, s)
	}
	// missing parents are created
	s, err = yamlSet(s, "regulation.max_retries", "5")
	if err != nil || !strings.HasSuffix(s, "regulation:\n  max_retries: 5\n") {
		t.Fatalf("new parent: %v\n%s", err, s)
	}
	s, err = yamlSet(s, "password_policy.standard.enabled", "true")
	if err != nil || !strings.Contains(s, "password_policy:\n  standard:\n    enabled: true\n") {
		t.Fatalf("two parents: %v\n%s", err, s)
	}
	// templates, comments and access_control are untouched
	for _, keep := range []string{`jwt_secret: {{ secret "/secrets/jwt" }}`, `  secret: {{ secret "/secrets/session" }}`, "# 내 Authelia 설정", "    - domain: 'a.example.com'\n      policy: one_factor"} {
		if !strings.Contains(s, keep) {
			t.Fatalf("lost %q:\n%s", keep, s)
		}
	}
	if ExtractAccessControl(s) != ExtractAccessControl(optsCfg) {
		t.Fatal("access_control changed")
	}
	// an empty inline mapping becomes a block mapping
	e, err := yamlSet("identity_validation:\n  reset_password: {} # 비어 있음\nstorage:\n  local: {}\n", "identity_validation.reset_password.jwt_lifespan", "'5m'")
	if err != nil || e != "identity_validation:\n  reset_password: # 비어 있음\n    jwt_lifespan: '5m'\nstorage:\n  local: {}\n" {
		t.Fatalf("empty flow map: %v\n%s", err, e)
	}
	// a mapping is not overwritten by a scalar
	if _, err := yamlSet(s, "session", "'x'"); err == nil {
		t.Fatal("mapping replaced")
	}
	// delete: the key, then the parent once empty; a parent with other children stays
	s = yamlDel(s, "regulation.max_retries")
	if strings.Contains(s, "regulation") {
		t.Fatalf("empty parent left:\n%s", s)
	}
	s = yamlDel(s, "log.format")
	if !strings.Contains(s, "log:\n    level: info\nsession:") {
		t.Fatalf("delete child:\n%s", s)
	}
	s = yamlDel(s, "notifier.filesystem")
	if strings.Contains(s, "notifier") || !strings.Contains(s, "access_control:") {
		t.Fatalf("delete tree:\n%s", s)
	}
}

func TestAutheliaOptionsApply(t *testing.T) {
	// validation of values
	for _, c := range []struct{ path, v string }{
		{"theme", "pink"}, {"regulation.max_retries", "-1"}, {"session.expiration", "soon"},
		{"totp.digits", "7"}, {"totp.issuer", "a\nb"}, {"log.level", "{{ env \"X\" }}"}, {"unknown.key", "1"},
	} {
		if _, _, err := applyAutheliaOptions(optsCfg, map[string]string{c.path: c.v}, nil, "", "/config"); err == nil {
			t.Fatalf("%s=%q accepted", c.path, c.v)
		}
	}
	out, changed, err := applyAutheliaOptions(optsCfg, map[string]string{
		"theme": "auto", "session.expiration": "1h30m", "totp.digits": "8", "authentication_backend.refresh_interval": "always",
		"notifier.smtp.address": "submission://smtp.example.com:587", "notifier.smtp.sender": "Auth <auth@example.com>", "notifier.smtp.password": "pw-123",
	}, []string{"totp.issuer"}, "smtp", "/config")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"theme: 'auto'", "expiration: '1h30m'", "digits: 8", "refresh_interval: 'always'", "address: 'submission://smtp.example.com:587'", "password: 'pw-123'"} {
		if !strings.Contains(out, want) {
			t.Fatalf("missing %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "filesystem") || strings.Contains(out, "issuer") {
		t.Fatalf("filesystem notifier / unset issuer left:\n%s", out)
	}
	if len(changed) < 8 {
		t.Fatalf("changed: %v", changed)
	}
	// smtp without the required fields → refused; back to the file notifier adds a filename
	if _, _, err := applyAutheliaOptions(optsCfg, nil, nil, "smtp", "/config"); err == nil {
		t.Fatal("smtp without address accepted")
	}
	back, _, err := applyAutheliaOptions(out, nil, nil, "filesystem", "/config")
	if err != nil || strings.Contains(back, "smtp") || !strings.Contains(back, "filename: '/config/notification.txt'") {
		t.Fatalf("to filesystem: %v\n%s", err, back)
	}
	// an empty secret keeps the stored one
	again, _, _ := applyAutheliaOptions(out, map[string]string{"notifier.smtp.password": ""}, nil, "", "/config")
	if again != out {
		t.Fatal("empty secret changed the file")
	}
}

func TestAutheliaOptionsAPI(t *testing.T) {
	f, sf := newStack(t)
	stackDocker(t, sf)
	c := f.admin(t)
	m := c.must(200, "GET", "/api/authelia/options", "")
	opts := map[string]map[string]any{}
	for _, o := range m["options"].([]any) {
		x := o.(map[string]any)
		opts[x["path"].(string)] = x
	}
	if len(opts) != len(autheliaOpts) || m["notifier"] != "filesystem" {
		t.Fatalf("options %d notifier %v", len(opts), m["notifier"])
	}
	if opts["theme"]["set"] != false || opts["theme"]["def"] != "light" {
		t.Fatalf("theme: %v", opts["theme"])
	}
	body, _ := json.Marshal(map[string]any{"set": map[string]string{"theme": "dark", "regulation.max_retries": "5"}})
	m = c.must(200, "PUT", "/api/authelia/options", string(body))
	if m["ok"] != true {
		t.Fatalf("save: %v", m)
	}
	got := read(t, sf.autheliaCfg)
	if !strings.Contains(got, "theme: 'dark'") || !strings.Contains(got, "max_retries: 5") || !strings.Contains(got, "old.example.com") {
		t.Fatalf("file:\n%s", got)
	}
	// Authelia refuses to start → the previous file is back
	before := got
	body, _ = json.Marshal(map[string]any{"set": map[string]string{"totp.issuer": "gilmok_fault_injection"}})
	m = c.must(200, "PUT", "/api/authelia/options", string(body))
	if m["ok"] != false || read(t, sf.autheliaCfg) != before {
		t.Fatalf("no rollback: %v", m)
	}
	// secrets: only whether one is set
	body, _ = json.Marshal(map[string]any{"set": map[string]string{"notifier.smtp.address": "smtp://mail:25", "notifier.smtp.sender": "a@example.com", "notifier.smtp.password": "very-secret-pw"}, "notifier": "smtp"})
	c.must(200, "PUT", "/api/authelia/options", string(body))
	raw := c.raw("GET", "/api/authelia/options", "").Body.String()
	if strings.Contains(raw, "very-secret-pw") || !strings.Contains(read(t, sf.autheliaCfg), "very-secret-pw") {
		t.Fatal("secret sent back or not written")
	}
	// view-only accounts: no
	v := f.user(t, c, "viewer2", "viewer")
	if code, _ := v.do("GET", "/api/authelia/options", ""); code != 403 {
		t.Fatalf("viewer: %d", code)
	}
}
