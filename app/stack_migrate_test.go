package main

import (
	"archive/tar"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func tarOf(name string, b []byte) string {
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	tw.WriteHeader(&tar.Header{Name: name, Mode: 0o600, Size: int64(len(b)), Typeflag: tar.TypeReg})
	tw.Write(b)
	tw.Close()
	return buf.String()
}

const migOldCfg = `server:
  address: 'tcp://0.0.0.0:9091'
jwt_secret: 'literal-jwt-in-config'
authentication_backend:
  file:
    path: '/config/users_database.yml'
access_control:
  default_policy: 'one_factor'
  rules:
    - domain: ['photos.example.com']
      subject: 'group:family'
      policy: 'two_factor'
session:
  cookies:
    - domain: 'example.com'
      authelia_url: 'https://auth.example.com'
storage:
  local:
    path: '/config/db.sqlite3'
notifier:
  smtp:
    address: 'submission://smtp.example.com:587'
    username: 'me@example.com'
    sender: 'Auth <me@example.com>'
identity_providers:
  oidc:
    jwks:
      - key: {{ secret "/secrets/oidc.pem" | mindent 10 "|" | msquote }}
`

// MIG-01..03: plan (every secret source, paths rewritten, no values in the response), run, and a
// start failure that puts the managed stack back exactly as it was.
func TestAutheliaMigrate(t *testing.T) {
	f := newFullApp(t)
	dir := t.TempDir()
	for _, sub := range []string{"config", "secrets", "data"} {
		os.MkdirAll(filepath.Join(dir, sub), 0o755)
	}
	files := map[string]string{
		"compose.yml": "name: x\n", "config/configuration.yml": "old-managed-config\n", "config/users_database.yml": "users: {}\n",
		"secrets/jwt": "managed-jwt", "secrets/session": "managed-session", "secrets/storage": "managed-storage", "data/db.sqlite3": "managed-db", "data/db.sqlite3-wal": "managed-wal",
	}
	for rel, c := range files {
		os.WriteFile(filepath.Join(dir, rel), []byte(c), 0o600)
	}
	rec := &ManagedStack{Name: "authelia", Container: "gilmok-authelia", Network: "net", Dir: dir, HostDir: dir, Options: map[string]string{"portal": "auth", "customCompose": "1"}}
	f.set(func(d *Data) {
		d.Settings.Domain = "example.com"
		d.Stacks = map[string]*ManagedStack{"authelia": rec}
		d.Settings.CaddyBase = "(authelia) {\n\tforward_auth old-authelia:9091 {\n\t\turi /api/authz/forward-auth\n\t}\n}\n"
		d.Services = []*Service{
			{ID: "s1", Subdomain: "auth", Upstream: "old-authelia:9091", Exposure: ExposurePublic, Enabled: true},
			{ID: "s2", Subdomain: "photos", Upstream: "photos:80", Exposure: ExposurePublic, Enabled: true, Authelia: AutheliaOpts{Enabled: true, Policy: "one_factor"}},
		}
	})
	oldFiles := map[string]string{
		"/config/configuration.yml":  migOldCfg,
		"/config/users_database.yml": "users:\n  kim:\n    displayname: Kim\n    password: $argon2id$x\n    email: kim@example.com\n    groups: [admins, family]\n",
		"/config/db.sqlite3":         "old-db",
		"/run/secrets/session":       "old-session",
		"/run/secrets/smtp":          "old-smtp-pass",
		"/secrets/oidc.pem":          "-----BEGIN PRIVATE KEY-----",
	}
	failStart := false
	var calls []string
	installFakeDocker(t, func(args []string, stdin []byte) (string, error) {
		j := strings.Join(args, " ")
		calls = append(calls, j)
		switch {
		case strings.HasPrefix(j, "inspect -f {{json .Config.Env}}"):
			env, _ := json.Marshal([]string{"TZ=Asia/Seoul", "AUTHELIA_SESSION_SECRET_FILE=/run/secrets/session", "AUTHELIA_STORAGE_ENCRYPTION_KEY=old-storage-literal",
				"AUTHELIA_NOTIFIER_SMTP_PASSWORD_FILE=/run/secrets/smtp", "AUTHELIA_LOG_LEVEL=debug", "X_AUTHELIA_CONFIG_FILTERS=template", "PATH=/usr/bin"})
			return string(env) + `|"/app/entrypoint.sh"|[]|running|authelia/authelia:latest`, nil
		case args[0] == "cp":
			p := strings.SplitN(args[1], ":", 2)[1]
			if c, ok := oldFiles[p]; ok {
				return tarOf(filepath.Base(p), []byte(c)), nil
			}
			return "Error: no such file", fmt.Errorf("exit status 1")
		case strings.Contains(j, "compose") && (strings.Contains(j, " stop") || strings.Contains(j, " up ")):
			return "", nil
		case strings.Contains(j, "{{.State.StartedAt}}"):
			return time.Now().UTC().Format(time.RFC3339Nano), nil
		case strings.HasPrefix(j, "logs"):
			if failStart {
				return `time=x level=fatal msg="bad"`, nil
			}
			return `time=x level=info msg="Startup complete"`, nil
		}
		return "", fmt.Errorf("unexpected docker call: %s", j)
	})
	c := f.admin(t)
	body := `{"container":"old-authelia","rules":true,"dry":true}`
	m := c.must(200, "POST", "/api/stacks/authelia/migrate", body)
	raw, _ := json.Marshal(m)
	for _, secret := range []string{"old-session", "old-smtp-pass", "old-storage-literal", "literal-jwt-in-config", "BEGIN PRIVATE"} {
		if strings.Contains(string(raw), secret) {
			t.Fatalf("secret %q in the preview", secret)
		}
	}
	if m["users"].(float64) != 1 || len(m["rules"].([]any)) != 1 || len(m["services"].([]any)) != 2 {
		t.Fatalf("preview: %s", raw)
	}

	// the job, run directly
	ctx := context.Background()
	p, err := f.app.planAutheliaMigrate(ctx, "old-authelia", true)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.app.runAutheliaMigrate(p, true, func(string, ...any) {}); err != nil {
		t.Fatal(err)
	}
	rd := func(rel string) string { b, _ := os.ReadFile(filepath.Join(dir, rel)); return string(b) }
	cfg := rd("config/configuration.yml")
	for _, want := range []string{"path: '/data/db.sqlite3'", `secret "/secrets/oidc.pem"`, "photos.example.com"} {
		if !strings.Contains(cfg, want) {
			t.Fatalf("config misses %q:\n%s", want, cfg)
		}
	}
	if strings.Contains(cfg, "jwt_secret") || strings.Contains(cfg, "group:family") && !strings.Contains(cfg, "photos") {
		t.Fatalf("literal jwt left in the config:\n%s", cfg)
	}
	if rd("secrets/jwt") != "literal-jwt-in-config" || rd("secrets/session") != "old-session" || rd("secrets/storage") != "old-storage-literal" || rd("data/db.sqlite3") != "old-db" {
		t.Fatal("standard secrets / DB not moved")
	}
	if _, err := os.Stat(filepath.Join(dir, "data/db.sqlite3-wal")); err == nil {
		t.Fatal("stale WAL next to the moved DB")
	}
	env := rd("migrated.env")
	for _, want := range []string{"AUTHELIA_NOTIFIER_SMTP_PASSWORD_FILE=/secrets/smtp", "AUTHELIA_LOG_LEVEL=debug", "TZ=Asia/Seoul", "X_AUTHELIA_CONFIG_FILTERS=template"} {
		if !strings.Contains(env, want) {
			t.Fatalf("migrated.env misses %q:\n%s", want, env)
		}
	}
	if strings.Contains(env, "old-smtp-pass") || strings.Contains(env, "old-storage-literal") || rd("secrets/smtp") != "old-smtp-pass" {
		t.Fatalf("secret value in migrated.env or smtp file missing:\n%s", env)
	}
	d := f.app.store.Snapshot()
	if d.Services[0].Upstream != "gilmok-authelia:9091" || !strings.Contains(d.Settings.CaddyBase, "forward_auth gilmok-authelia:9091") || d.Services[1].Authelia.Policy != "two_factor" || !d.groupSet()["family"] || len(d.Pending) == 0 {
		t.Fatalf("Gilmok side not moved: %+v %q", d.Services[0], d.Settings.CaddyBase)
	}

	// a start failure restores every file of the managed stack
	before := map[string]string{}
	for _, rel := range []string{"config/configuration.yml", "secrets/session", "data/db.sqlite3", "migrated.env"} {
		before[rel] = rd(rel)
	}
	oldFiles["/run/secrets/session"] = "other-session"
	p, _ = f.app.planAutheliaMigrate(ctx, "old-authelia", false)
	failStart = true
	if err := f.app.runAutheliaMigrate(p, false, func(string, ...any) {}); err == nil || !strings.Contains(err.Error(), "되돌렸습니다") {
		t.Fatalf("failure not reported: %v", err)
	}
	for rel, want := range before {
		if rd(rel) != want {
			t.Fatalf("%s not restored", rel)
		}
	}
	// the managed container itself cannot be the source
	if code, _ := c.do("POST", "/api/stacks/authelia/migrate", `{"container":"gilmok-authelia","dry":true}`); code != 400 {
		t.Fatalf("self as source: %d", code)
	}
}
