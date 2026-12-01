package main

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

// DIAG-01: a failed validation names the site from the line Caddy reports, with a hint, and
// "apply without it" applies the rest and keeps that site pending; DIAG-02: a missing module
// without a line points at the sites using that feature.
func TestApplyDiagnosis(t *testing.T) {
	f, sf := newStack(t)
	boss := f.admin(t)
	f.set(func(d *Data) {
		for _, s := range d.Services {
			if s.ID == "s2" {
				s.Extra = "BROKEN_DIRECTIVE here"
			}
		}
	})
	installFakeDocker(t, func(args []string, stdin []byte) (string, error) {
		j := strings.Join(args, " ")
		switch {
		case strings.Contains(j, "caddy validate"):
			for i, l := range strings.Split(string(stdin), "\n") {
				if strings.Contains(l, "BROKEN_DIRECTIVE") {
					return fmt.Sprintf("Error: adapting config using caddyfile: /dev/stdin:%d: unrecognized directive: BROKEN_DIRECTIVE", i+1), fmt.Errorf("exit status 1")
				}
			}
			return "Valid configuration", nil
		case strings.Contains(j, "caddy reload"), strings.HasPrefix(j, "restart"):
			return "", nil
		case strings.Contains(j, "config validate"):
			return "Configuration parsed and loaded successfully without errors.", nil
		case strings.Contains(j, "{{.State.StartedAt}}"):
			return time.Now().UTC().Format(time.RFC3339Nano), nil
		case strings.HasPrefix(j, "logs"):
			return "time=x level=info msg=\"Startup complete\"", nil
		}
		return "", nil
	})
	m := boss.must(200, "POST", "/api/apply", `{}`)
	if m["ok"] != false {
		t.Fatalf("DIAG-01 apply passed: %v", m)
	}
	cs, _ := m["culprits"].([]any)
	if len(cs) != 1 || cs[0].(map[string]any)["subdomain"] != "admin" || cs[0].(map[string]any)["line"].(float64) == 0 {
		t.Fatalf("DIAG-01 culprits: %v", m["culprits"])
	}
	if h, _ := m["hint"].(string); !strings.Contains(h, "모르는 지시어") {
		t.Errorf("DIAG-01 hint: %q", m["hint"])
	}
	if read(t, sf.caddyfile) != "# old\n" {
		t.Error("DIAG-01 the Caddyfile was written after a failed validation")
	}
	// apply without it
	m = boss.must(200, "POST", "/api/apply", `{"skip":["s2"]}`)
	if m["ok"] != true {
		t.Fatalf("DIAG-01 apply without the site: %v", m)
	}
	cf := read(t, sf.caddyfile)
	if !strings.Contains(cf, "photos.example.com") || strings.Contains(cf, "admin.example.com") {
		t.Errorf("DIAG-01 applied Caddyfile:\n%s", cf)
	}
	if d := f.app.store.Snapshot(); !d.Dirty || !strings.Contains(strings.Join(d.Pending, " "), "admin") {
		t.Errorf("DIAG-01 the skipped site is not pending: %v", d.Pending)
	}

}

func TestDiagnoseCaddyNoLine(t *testing.T) {
	gen := Data{Settings: Settings{Domain: "example.com"}, Services: []*Service{
		{ID: "a", Subdomain: "a", Upstream: "x:1", Enabled: true, WAF: "block"},
		{ID: "b", Subdomain: "b", Upstream: "y:1", Enabled: true},
	}}
	cs, hint := diagnoseCaddy("Error: loading new config: loading http app module: module not registered: http.handlers.waf", "", gen)
	if len(cs) != 1 || cs[0].ID != "a" || !strings.Contains(hint, "WAF") {
		t.Errorf("DIAG-02 waf: %v %q", cs, hint)
	}
	cs, _ = diagnoseCaddy("Error: ambiguous site definition: b.example.com", "", gen)
	if len(cs) != 1 || cs[0].ID != "b" {
		t.Errorf("DIAG-02 site named in the message: %v", cs)
	}
	blocks := siteBlocks("{\n\temail x\n}\n(s) {\n\theader a b\n}\na.example.com {\n\treverse_proxy x:1\n}\nb.example.com, c.example.com {\n\trespond 1\n}\n")
	if len(blocks) != 2 || blocks[0].start != 7 || blocks[0].end != 9 || blocks[1].head != "b.example.com, c.example.com" {
		t.Errorf("siteBlocks: %+v", blocks)
	}
}
