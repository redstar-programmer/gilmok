package main

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

// SITE-01: every option is written and recognized again (round trip)
func TestSiteOptsRoundTrip(t *testing.T) {
	st := Settings{Domain: "example.com", TailscalePort: 8443, UseCaddy: true}
	svc := &Service{ID: "a", Subdomain: "app", Upstream: "app1:80", Exposure: ExposurePublic, Enabled: true, NoEncode: true,
		MoreUpstreams: []string{"app2:80", "app3:80"}, LBPolicy: "least_conn", HealthURI: "/healthz",
		SecHeaders: true, AllowIPs: []string{"192.168.1.0/24", "10.0.0.5"},
		BasicAuth: []BasicUser{{User: "family", Password: "a long passphrase"}}}
	if err := checkSiteOpts(svc, nil); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(svc.BasicAuth[0].Hash, "$2") || svc.BasicAuth[0].Password != "" {
		t.Fatalf("SITE-01 password not hashed / kept: %+v", svc.BasicAuth)
	}
	maint := &Service{ID: "m", Subdomain: "old", Upstream: "old:80", Exposure: ExposurePublic, Enabled: true, NoEncode: true, Maintenance: true, MaintMsg: "내일 9시에 다시 열립니다"}
	redir := &Service{ID: "r", Subdomain: "go", Exposure: ExposurePublic, Enabled: true, NoEncode: true, RedirectTo: "https://new.example.com", RedirectCode: 301, RedirectPath: true}
	_ = checkSiteOpts(maint, nil)
	_ = checkSiteOpts(redir, nil)
	d := Data{Settings: st, Services: []*Service{svc, maint, redir}}
	gen := GenerateCaddyfile(d)
	for _, want := range []string{"reverse_proxy app1:80 app2:80 app3:80 { # gilmok", "lb_policy least_conn", "health_uri /healthz",
		"@gm_allow not client_ip 192.168.1.0/24 10.0.0.5", "basic_auth @gm_allowed { # gilmok", "Strict-Transport-Security", "redir https://new.example.com{uri} 301",
		"respond `", "내일 9시에 다시 열립니다", "503 # gilmok maintenance"} {
		if !strings.Contains(gen, want) {
			t.Errorf("SITE-01 missing %q in\n%s", want, gen)
		}
	}
	if err := checkBraces(gen); err != nil {
		t.Errorf("SITE-01 braces: %v", err)
	}
	_, got, warns, err := ImportCaddyfile(gen, st)
	if err != nil {
		t.Fatal(err, warns)
	}
	by := map[string]*Service{}
	for _, s := range got {
		by[s.Subdomain] = s
	}
	a := by["app"]
	if a == nil || a.Upstream != "app1:80" || !reflect.DeepEqual(a.MoreUpstreams, []string{"app2:80", "app3:80"}) || a.LBPolicy != "least_conn" || a.HealthURI != "/healthz" ||
		!a.SecHeaders || !reflect.DeepEqual(a.AllowIPs, []string{"192.168.1.0/24", "10.0.0.5"}) || len(a.BasicAuth) != 1 || a.BasicAuth[0].Hash != svc.BasicAuth[0].Hash || strings.TrimSpace(a.Extra) != "" {
		t.Errorf("SITE-01 app after import: %+v", a)
	}
	if m := by["old"]; m == nil || !m.Maintenance || m.MaintMsg != "내일 9시에 다시 열립니다" || m.Upstream != "old:80" {
		t.Errorf("SITE-01 maintenance after import: %+v", m)
	}
	if r := by["go"]; r == nil || r.RedirectTo != "https://new.example.com" || r.RedirectCode != 301 || !r.RedirectPath {
		t.Errorf("SITE-01 redirect after import: %+v", r)
	}
	// a second generation from the imported services is the same file
	for _, s := range got {
		s.Enabled, s.Exposure, s.NoEncode = true, ExposurePublic, true
	}
	if gen2 := GenerateCaddyfile(Data{Settings: st, Services: got}); gen2 != gen {
		t.Errorf("SITE-01 not stable:\n%s\n---\n%s", gen, gen2)
	}
}

// SITE-02: what cannot reach the Caddyfile
func TestSiteOptsValidate(t *testing.T) {
	bad := []Service{
		{MoreUpstreams: []string{"a b:80"}},
		{MoreUpstreams: []string{"x:1 }"}},
		{LBPolicy: "chaos"},
		{HealthURI: "health"},
		{HealthURI: "/h ealth"},
		{RedirectTo: "javascript:alert(1)"},
		{RedirectTo: "https://a.example.com/ }"},
		{AllowIPs: []string{"10.0.0.0/33"}},
		{AllowIPs: []string{"not-an-ip"}},
		{BasicAuth: []BasicUser{{User: "bad user", Password: "a long passphrase"}}},
		{BasicAuth: []BasicUser{{User: "nopass"}}},
		{BasicAuth: []BasicUser{{User: "short", Password: "123"}}},
	}
	for i, s := range bad {
		s := s
		if err := checkSiteOpts(&s, nil); err == nil {
			t.Errorf("SITE-02 #%d accepted: %+v", i, s)
		}
	}
	m := Service{Maintenance: true, MaintMsg: "a`b{c}#d<e>\"f\nline"}
	_ = checkSiteOpts(&m, nil)
	if m.MaintMsg != "abcdefline" {
		t.Errorf("SITE-02 message not cleaned: %q", m.MaintMsg)
	}
}

// SITE-03: the API keeps the hash away from the UI and keeps it when the password is left blank
func TestSiteOptsAPI(t *testing.T) {
	f := newFullApp(t)
	boss := f.admin(t)
	f.set(func(d *Data) { d.Settings.Domain, d.Settings.UseCaddy = "example.com", true })
	r := boss.must(200, "POST", "/api/services", `{"subdomain":"fam","upstream":"photos:80","exposure":"public","enabled":true,"basicAuth":[{"user":"mom","password":"a long passphrase"}]}`)
	id := r["id"].(string)
	if strings.Contains(boss.last.Body.String(), "$2") {
		t.Error("SITE-03 the save response holds the hash")
	}
	st := boss.raw("GET", "/api/state", "")
	if strings.Contains(st.Body.String(), "$2a$") || strings.Contains(st.Body.String(), "$2b$") || !strings.Contains(st.Body.String(), `"hasPassword":true`) {
		t.Errorf("SITE-03 state: hash exposed or flag missing")
	}
	h1 := f.app.store.Snapshot().Services[0].BasicAuth[0].Hash
	b, _ := json.Marshal(map[string]any{"id": id, "subdomain": "fam", "upstream": "photos:80", "exposure": "public", "enabled": true, "basicAuth": []map[string]any{{"user": "mom"}}})
	boss.must(200, "PUT", "/api/services/"+id, string(b))
	if h2 := f.app.store.Snapshot().Services[0].BasicAuth[0].Hash; h2 != h1 || h2 == "" {
		t.Error("SITE-03 a blank password did not keep the hash")
	}
	if p := boss.raw("GET", "/api/plan?dns=0", ""); strings.Contains(p.Body.String(), h1) {
		t.Error("SITE-03 the plan shows the hash")
	}
	// redirect-only and maintenance sites need no upstream
	boss.must(200, "POST", "/api/services", `{"subdomain":"old","exposure":"public","enabled":true,"redirectTo":"https://new.example.com","redirectCode":308}`)
	boss.must(200, "POST", "/api/services", `{"subdomain":"wip","exposure":"public","enabled":true,"maintenance":true}`)
	if code, _ := boss.do("POST", "/api/services", `{"subdomain":"nothing","exposure":"public","enabled":true}`); code != 400 {
		t.Errorf("SITE-03 an empty site was accepted: %d", code)
	}
}
