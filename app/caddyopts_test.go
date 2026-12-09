package main

import (
	"encoding/json"
	"strings"
	"testing"
)

const caddyBaseSample = `# 내 Caddy
{
	email admin@example.com # 인증서 알림
	acme_dns cloudflare {env.CLOUDFLARE_API_TOKEN}
	admin :2019 { origins localhost:2019 }
	servers {
		trusted_proxies static 173.245.48.0/20
		client_ip_headers CF-Connecting-IP
	}
}

(cf_only) {
	tls {
		client_auth {
			mode require_and_verify
		}
	}
}
`

func TestCaddyGlobalEdit(t *testing.T) {
	vals := map[string]cOptValue{}
	for _, v := range caddyOptionValues(caddyBaseSample) {
		vals[v.Path] = v
	}
	if v := vals["email"]; !v.Set || v.Value != "admin@example.com" {
		t.Fatalf("email: %+v", v)
	}
	if v := vals["admin"]; !v.Set || !v.Complex {
		t.Fatalf("admin (inline block) should be complex: %+v", v)
	}
	if v := vals["servers.trusted_proxies"]; v.Value != "static 173.245.48.0/20" {
		t.Fatalf("nested: %+v", v)
	}
	if v := vals["debug"]; v.Set {
		t.Fatal("debug set")
	}
	out, changed, err := applyCaddyOptions(caddyBaseSample, map[string]string{
		"email": "ops@example.com", "debug": "true", "servers.timeouts.idle": "2m", "log.level": "WARN", "auto_https": "disable_redirects",
	}, []string{"servers.client_ip_headers"})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"\temail ops@example.com # 인증서 알림",                                                                   // the trailing comment stays
		"\tacme_dns cloudflare {env.CLOUDFLARE_API_TOKEN}",                                                   // unknown to the form: untouched
		"\tadmin :2019 { origins localhost:2019 }",                                                           // complex: untouched
		"\tservers {\n\t\ttrusted_proxies static 173.245.48.0/20\n\t\ttimeouts {\n\t\t\tidle 2m\n\t\t}\n\t}", // new block inside servers
		"\tdebug\n", "\tlog {\n\t\tlevel WARN\n\t}", "\tauto_https disable_redirects",
		"(cf_only) {\n\ttls {", // snippets untouched
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("missing %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "client_ip_headers") || len(changed) != 6 {
		t.Fatalf("unset / changed %v:\n%s", changed, out)
	}
	if err := checkBraces(out); err != nil {
		t.Fatal(err)
	}
	// a flag off removes the line; removing the last option drops the global block
	out, _, _ = applyCaddyOptions(out, map[string]string{"debug": "false"}, nil)
	if strings.Contains(out, "\tdebug\n") {
		t.Fatal("debug not removed")
	}
	small, _, err := applyCaddyOptions("(s) {\n\theader X 1\n}\n", map[string]string{"email": "a@example.com"}, nil)
	if err != nil || !strings.HasPrefix(small, "{\n\temail a@example.com\n}\n(s) {") {
		t.Fatalf("new global block: %v\n%s", err, small)
	}
	back, _, _ := applyCaddyOptions(small, nil, []string{"email"})
	if strings.Contains(back, "{\n}") || !strings.HasPrefix(back, "(s) {") {
		t.Fatalf("empty global block left:\n%s", back)
	}
	// complex directive, bad values, injection
	for _, c := range []map[string]string{{"admin": "off"}, {"email": "a@b.c }\n:80 {"}, {"servers.timeouts.idle": "soon"}, {"log.level": "LOUD"}, {"nope": "1"}, {"email": "x # y"}} {
		if _, _, err := applyCaddyOptions(caddyBaseSample, c, nil); err == nil {
			t.Fatalf("%v accepted", c)
		}
	}
}

func TestCaddyOptionsAPI(t *testing.T) {
	f, sf := newStack(t)
	stackDocker(t, sf)
	c := f.admin(t)
	m := c.must(200, "GET", "/api/caddy/options", "")
	if len(m["options"].([]any)) != len(caddyOpts) {
		t.Fatalf("options: %v", m)
	}
	f.set(func(d *Data) { d.Dirty, d.Pending = false, nil })
	body, _ := json.Marshal(map[string]any{"set": map[string]string{"email": "ops@example.com"}})
	m = c.must(200, "PUT", "/api/caddy/options", string(body))
	if m["ok"] != true || !strings.Contains(f.app.store.Snapshot().Settings.CaddyBase, "email ops@example.com") || !f.app.store.Snapshot().Dirty {
		t.Fatalf("save: %v", m)
	}
	// Caddy refuses the candidate → nothing saved
	before := f.app.store.Snapshot().Settings.CaddyBase
	body, _ = json.Marshal(map[string]any{"set": map[string]string{"acme_ca": "BROKEN"}})
	m = c.must(200, "PUT", "/api/caddy/options", string(body))
	if m["ok"] != false || f.app.store.Snapshot().Settings.CaddyBase != before {
		t.Fatalf("invalid saved: %v", m)
	}
	v := f.user(t, c, "viewer3", "viewer")
	if code, _ := v.do("PUT", "/api/caddy/options", string(body)); code != 403 {
		t.Fatalf("viewer: %d", code)
	}
}
