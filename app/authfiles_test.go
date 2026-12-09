package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const secretCfg = `# comment
theme: dark
identity_validation:
  reset_password:
    jwt_secret: 'super-secret-jwt' # inline comment
session:
  secret: plainsecretvalue
  cookies:
    - domain: example.com
storage:
  encryption_key: {{ secret "/secrets/storage" }}
  postgres:
    password: "dq-pass"
identity_providers:
  oidc:
    hmac_secret: hmac-x
    jwks:
      - key: |
          -----BEGIN PRIVATE KEY-----
          MIIEabc
          -----END PRIVATE KEY-----
        algorithm: RS256
    clients:
      - client_id: immich
        client_secret: '$pbkdf2-sha512$310000$abc'
      - client_id: other
        client_secret: second
authentication_backend:
  file:
    path: /config/users_database.yml
    password:
      algorithm: argon2
`

func TestYAMLSecretMaskRoundTrip(t *testing.T) {
	masked, n := maskSecrets(secretCfg)
	for _, s := range []string{"super-secret-jwt", "plainsecretvalue", "dq-pass", "hmac-x", "MIIEabc", "$pbkdf2", "second"} {
		if strings.Contains(masked, s) {
			t.Fatalf("secret %q not masked:\n%s", s, masked)
		}
	}
	if n != 7 {
		t.Fatalf("masked %d values, want 7:\n%s", n, masked)
	}
	// templates, comments, non-secret mappings stay
	for _, s := range []string{`{{ secret "/secrets/storage" }}`, "# inline comment", "algorithm: argon2", "algorithm: RS256", "client_id: immich"} {
		if !strings.Contains(masked, s) {
			t.Fatalf("lost %q:\n%s", s, masked)
		}
	}
	back, err := unmaskSecrets(masked, secretCfg, false)
	if err != nil {
		t.Fatal(err)
	}
	if back != secretCfg {
		t.Fatalf("round trip differs:\n%s", back)
	}
	// an edit elsewhere keeps the secrets; a typed new value is taken as is
	edited := strings.Replace(masked, "theme: dark", "theme: light", 1)
	edited = strings.Replace(edited, "hmac_secret: '***'", "hmac_secret: new-hmac", 1)
	back, err = unmaskSecrets(edited, secretCfg, false)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(back, "theme: light") || !strings.Contains(back, "hmac_secret: new-hmac") || !strings.Contains(back, "MIIEabc") || !strings.Contains(back, "super-secret-jwt") {
		t.Fatalf("edit lost:\n%s", back)
	}
	// '***' under a key that has no value in the current file → refused
	bad := strings.Replace(masked, "theme: light", "theme: light", 1) + "smtp:\n  password: '***'\n"
	if _, err := unmaskSecrets(bad, secretCfg, false); err == nil || !strings.Contains(err.Error(), "smtp.password") {
		t.Fatalf("unknown *** accepted: %v", err)
	}
}

func TestAutheliaUsersPathFromTemplateConfig(t *testing.T) {
	if p := autheliaUsersPath([]byte(secretCfg)); p != "/config/users_database.yml" {
		t.Fatalf("got %q", p)
	}
	tpl := "jwt_secret: {{ secret \"/x\" }}\nauthentication_backend:\n  # note\n  file:\n    watch: true\n    path: '/data/users.yml'\n"
	if p := autheliaUsersPath([]byte(tpl)); p != "/data/users.yml" {
		t.Fatalf("template config: got %q", p)
	}
	if p := autheliaUsersPath([]byte("authentication_backend:\n  ldap:\n    url: ldap://x\n")); p != "" {
		t.Fatalf("ldap: got %q", p)
	}
}

func TestAutheliaFilesAPI(t *testing.T) {
	f, sf := newStack(t)
	stackDocker(t, sf)
	c := f.admin(t)

	// users: hashes never leave Gilmok
	m := c.must(200, "GET", "/api/authelia/files/users", "")
	content := m["content"].(string)
	if strings.Contains(content, "$argon2") {
		t.Fatalf("hash sent:\n%s", content)
	}
	// reorder (lee first), rename kim's display name, add park with a plain password
	kimAt := strings.Index(content, "  kim:")
	leeAt := strings.Index(content, "  lee:")
	edited := "users:\n" + content[leeAt:] + content[kimAt:leeAt]
	edited = strings.Replace(edited, "displayname: Kim", "displayname: Kim Two", 1)
	edited += "  park:\n    disabled: false\n    displayname: Park\n    password: 'a-new-password-123'\n    email: park@example.com\n    groups: []\n"
	body, _ := json.Marshal(map[string]string{"content": edited})
	m = c.must(200, "PUT", "/api/authelia/files/users", string(body))
	if m["ok"] != true {
		t.Fatalf("save failed: %v", m)
	}
	users, err := LoadUsers(sf.users)
	if err != nil {
		t.Fatal(err)
	}
	if users["kim"].Password != "$argon2id$x" || users["lee"].Password != "$argon2id$y" || users["kim"].DisplayName != "Kim Two" {
		t.Fatalf("hashes not restored by user: %+v %+v", users["kim"], users["lee"])
	}
	if !strings.HasPrefix(users["park"].Password, "$argon2id$") || !VerifyPassword(users["park"].Password, "a-new-password-123") {
		t.Fatalf("new password not hashed: %q", users["park"].Password)
	}
	if strings.Contains(read(t, sf.users), "a-new-password-123") {
		t.Fatal("plain password written")
	}
	// '***' for a user that does not exist yet → refused, file unchanged
	before := read(t, sf.users)
	body, _ = json.Marshal(map[string]string{"content": before + "  ghost:\n    displayname: G\n    password: '***'\n    email: g@example.com\n    groups: []\n"})
	if code, _ := c.do("PUT", "/api/authelia/files/users", string(body)); code != 400 {
		t.Fatalf("*** for a new user: %d", code)
	}
	// groups as a string → refused before writing (Authelia would not start)
	body, _ = json.Marshal(map[string]string{"content": strings.Replace(c.must(200, "GET", "/api/authelia/files/users", "")["content"].(string), "groups: []", "groups: ''", 1)})
	if code, _ := c.do("PUT", "/api/authelia/files/users", string(body)); code != 400 {
		t.Fatalf("groups string accepted: %d", code)
	}
	if read(t, sf.users) != before {
		t.Fatal("file changed by a refused save")
	}

	// config: an access_control edit is replaced by the live block, the rest is written
	cfg := c.must(200, "GET", "/api/authelia/files/config", "")["content"].(string)
	edited = strings.Replace(cfg, "old.example.com", "hacked.example.com", 1) + "log:\n  level: debug\n"
	body, _ = json.Marshal(map[string]string{"content": edited})
	m = c.must(200, "PUT", "/api/authelia/files/config", string(body))
	got := read(t, sf.autheliaCfg)
	if m["ok"] != true || !strings.Contains(got, "level: debug") || strings.Contains(got, "hacked") || !strings.Contains(got, "old.example.com") {
		t.Fatalf("config save: %v\n%s", m, got)
	}
	if notes, _ := m["notes"].([]any); len(notes) == 0 {
		t.Fatal("no note about access_control")
	}
	// Authelia does not start with the new file → rolled back
	before = read(t, sf.autheliaCfg)
	body, _ = json.Marshal(map[string]string{"content": before + "# gilmok_fault_injection\n"})
	m = c.must(200, "PUT", "/api/authelia/files/config", string(body))
	if m["ok"] != false || read(t, sf.autheliaCfg) != before {
		t.Fatalf("no rollback: %v", m)
	}

	// a view-only account cannot read or write either file
	v := f.user(t, c, "viewer1", "viewer")
	if code, _ := v.do("GET", "/api/authelia/files/config", ""); code != 403 {
		t.Fatalf("viewer read config: %d", code)
	}
	if code, _ := v.do("GET", "/api/authelia/files/users", ""); code != 403 {
		t.Fatalf("viewer read users: %d", code)
	}
}

func TestLocateFilesFromMounts(t *testing.T) {
	f := newFullApp(t)
	host := t.TempDir()
	os.WriteFile(filepath.Join(host, "configuration.yml"), []byte("jwt_secret: {{ secret \"/s\" }}\nauthentication_backend:\n  file:\n    path: /config/db/users.yml\n"), 0o644)
	os.MkdirAll(filepath.Join(host, "db"), 0o755)
	os.WriteFile(filepath.Join(host, "db", "users.yml"), []byte("users: {}\n"), 0o600)
	mounts, _ := json.Marshal([]map[string]string{{"Type": "bind", "Source": host, "Destination": "/config"}, {"Type": "bind", "Source": "/x/secrets", "Destination": "/secrets"}})
	installFakeDocker(t, func(args []string, stdin []byte) (string, error) {
		j := strings.Join(args, " ")
		if strings.HasPrefix(j, "inspect") && strings.Contains(j, "old-auth") {
			return fmt.Sprintf(`%s|"authelia"|["--config","/config/configuration.yml"]|["TZ=UTC"]|running`, mounts), nil
		}
		return "", fmt.Errorf("unexpected: %s", j)
	})
	loc, err := f.app.locateFiles(context.Background(), "authelia", "old-auth")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasSuffix(loc.Settings["autheliaConfig"], "configuration.yml") || !strings.HasSuffix(loc.Settings["autheliaUsers"], "db/users.yml") || loc.Settings["autheliaCtrDir"] != "/config" {
		t.Fatalf("settings: %+v", loc.Settings)
	}
	for _, x := range loc.Files {
		if !x.Exists {
			t.Fatalf("not found: %+v", x)
		}
	}
	// a file baked into the image (no mount) is reported, not guessed
	installFakeDocker(t, func(args []string, stdin []byte) (string, error) {
		return `[]|"caddy"|["run","--config","/etc/caddy/Caddyfile"]|[]|running`, nil
	})
	loc, _ = f.app.locateFiles(context.Background(), "caddy", "cad")
	if loc.Settings["caddyfilePath"] != "" || loc.Settings["caddyfileInCtr"] != "/etc/caddy/Caddyfile" || len(loc.Notes) == 0 {
		t.Fatalf("image file: %+v", loc)
	}
}

func TestPreflightSameKindAuthelia(t *testing.T) {
	f := newFullApp(t)
	state := "running"
	installFakeDocker(t, func(args []string, stdin []byte) (string, error) {
		j := strings.Join(args, " ")
		switch {
		case strings.HasPrefix(j, "ps -a"):
			return `{"Names":"old-authelia","Image":"authelia/authelia:4.38","State":"` + state + `"}` + "\n" +
				`{"Names":"cad","Image":"caddy:2","State":"running"}`, nil
		case strings.HasPrefix(j, "inspect") && strings.Contains(j, "old-authelia"):
			return `{"edge":{"Aliases":["authelia","abc123"],"DNSNames":["old-authelia","authelia"]}}|`, nil
		}
		return "", fmt.Errorf("unexpected: %s", j)
	})
	run := func(network string) map[string]string {
		r := &CheckResult{}
		f.app.checkSameKind(context.Background(), r, "authelia", map[string]string{"container": "gilmok-authelia", "network": network})
		out := map[string]string{}
		for _, c := range r.Checks {
			out[c.ID] = c.Status
		}
		return out
	}
	if got := run("edge"); got["same-kind-dns"] != "fail" || got["same-kind"] != "warn" {
		t.Fatalf("running clash: %v", got)
	}
	if got := run("other"); got["same-kind-dns"] != "" || got["same-kind"] != "warn" {
		t.Fatalf("other network: %v", got)
	}
	state = "exited"
	if got := run("edge"); got["same-kind-dns"] != "warn" {
		t.Fatalf("stopped clash: %v", got)
	}
	// the container being (re)installed itself is not "another one"
	r := &CheckResult{}
	f.app.checkSameKind(context.Background(), r, "authelia", map[string]string{"container": "old-authelia", "network": "edge"})
	if len(r.Checks) != 1 || r.Checks[0].Status != "ok" {
		t.Fatalf("self counted: %+v", r.Checks)
	}
}
