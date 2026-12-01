package main

// OPS2 — deeper scenarios for the 0.1.27 features: attacker inputs, permission edges, failure
// paths and performance budgets. Numbers are logged (go test -v -run OPS) and checked against
// generous limits so a slow CI machine does not flake.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// ---------------------------------------------------------------- SSRF (safehttp.go)

// SEC-SSRF-01..04: the guarded client checks the real destination (after DNS and redirects)
func TestOPSGuardedClient(t *testing.T) {
	ok := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, "ok") }))
	defer ok.Close()
	toMeta := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://169.254.169.254/latest/meta-data/", http.StatusFound)
	}))
	defer toMeta.Close()
	loop := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, r.URL.String(), http.StatusFound) }))
	defer loop.Close()

	get := func(c *http.Client, u string) error {
		resp, err := c.Get(u)
		if err == nil {
			resp.Body.Close()
		}
		return err
	}
	// SSRF-01 public-only (blocklists): loopback refused at connect time even by IP literal
	if err := get(guardedClient(5*time.Second, true), ok.URL); err == nil || !errors.Is(err, errGuardedAddr) {
		t.Errorf("SSRF-01 public-only client reached loopback: %v", err)
	}
	// SSRF-02 LAN allowed for webhooks, but a redirect to metadata is refused
	if err := get(guardedClient(5*time.Second, false), ok.URL); err != nil {
		t.Errorf("SSRF-02 LAN webhook refused: %v", err)
	}
	if err := get(guardedClient(5*time.Second, false), toMeta.URL); err == nil {
		t.Error("SSRF-02 redirect to 169.254.169.254 followed")
	}
	// SSRF-03 redirect loops end
	if err := get(guardedClient(5*time.Second, false), loop.URL); err == nil || !strings.Contains(err.Error(), "리디렉트") {
		t.Errorf("SSRF-03 redirect loop: %v", err)
	}
	// SSRF-04 the address table
	for ip, want := range map[string]bool{"8.8.8.8": true, "10.0.0.1": false, "100.100.1.1": false, "127.0.0.1": false, "169.254.169.254": false,
		"::1": false, "fe80::1": false, "2606:4700::1111": true, "0.0.0.0": false, "224.0.0.1": false, "::ffff:192.168.1.1": false} {
		if got := guardedIPOK(parseIPTest(ip), true); got != want {
			t.Errorf("SSRF-04 public-only %s = %v", ip, got)
		}
	}
	for ip, want := range map[string]bool{"10.0.0.1": true, "127.0.0.1": true, "169.254.169.254": false, "fe80::1": false, "::ffff:169.254.169.254": false} {
		if got := guardedIPOK(parseIPTest(ip), false); got != want {
			t.Errorf("SSRF-04 LAN %s = %v", ip, got)
		}
	}
}

// SEC-NTF-01..04: notification channels — URL rules, secrets never leave, permissions
func TestOPSNotifySecurity(t *testing.T) {
	f := newFullApp(t)
	boss := f.admin(t)
	op := f.user(t, boss, "op5", "operator")
	for _, b := range []string{
		`{"name":"m","kind":"webhook","secretUrl":"http://169.254.169.254/latest","events":["apply.failed"],"enabled":true}`,
		`{"name":"m","kind":"webhook","secretUrl":"file:///etc/passwd","events":["apply.failed"],"enabled":true}`,
		`{"name":"m","kind":"webhook","secretUrl":"http://user:pw@example.com/x","events":["apply.failed"],"enabled":true}`,
		`{"name":"m","kind":"discord","secretUrl":"https://evil.example.com/api/webhooks/1/x","events":["apply.failed"],"enabled":true}`,
		`{"name":"m","kind":"slack","secretUrl":"https://hooks.slack.com.evil.example/x","events":["apply.failed"],"enabled":true}`,
		`{"name":"m","kind":"telegram","botToken":"../../x","chatId":"1","events":["apply.failed"],"enabled":true}`,
		`{"name":"","kind":"webhook","secretUrl":"https://example.com/x","events":[],"enabled":true}`,
		`{"name":"m","kind":"sms","secretUrl":"https://example.com/x","events":[],"enabled":true}`,
	} {
		if code, m := boss.do("POST", "/api/notify/channels", b); code != 400 {
			t.Errorf("NTF-01 accepted (%d %v): %s", code, m, b)
		}
	}
	const secret = "https://hooks.slack.com/services/T000/B000/sekret-value-123"
	boss.must(200, "POST", "/api/notify/channels", `{"name":"ops","kind":"slack","secretUrl":"`+secret+`","events":["apply.failed"],"enabled":true}`)
	// NTF-02 the secret appears nowhere a user can read
	for _, p := range []string{"/api/notify", "/api/state", "/api/config/export", "/api/logs?cat=audit&limit=50"} {
		if b := boss.raw("GET", p, "").Body.String(); strings.Contains(b, "sekret-value-123") {
			t.Errorf("NTF-02 secret in %s", p)
		}
	}
	for _, e := range f.events(t, "audit") {
		if strings.Contains(e.Detail+e.Msg, "sekret-value-123") {
			t.Errorf("NTF-02 secret in audit log: %s", e.Action)
		}
	}
	// NTF-03 only 「연결·시스템」 manages channels; a viewer/operator can't
	if code, _ := op.do("POST", "/api/notify/channels", `{"name":"x","kind":"slack","secretUrl":"https://hooks.slack.com/services/a","events":[],"enabled":true}`); code != 403 {
		t.Errorf("NTF-03 operator added a channel: %d", code)
	}
	// NTF-04 step-up: a stale session can't change channels
	f.staleReauth(boss)
	if code, m := boss.do("POST", "/api/notify/channels", `{"name":"y","kind":"slack","secretUrl":"https://hooks.slack.com/services/b","events":[],"enabled":true}`); code != 403 || m["reauth"] != true {
		t.Errorf("NTF-04 no step-up: %d %v", code, m)
	}
	// the 11th channel is refused
	f.set(func(d *Data) {
		for i := 0; i < 9; i++ {
			d.Notify.Channels = append(d.Notify.Channels, NotifyChannel{ID: fmt.Sprintf("x%d", i), Name: "x", Kind: "slack", SecretURL: "https://hooks.slack.com/services/x"})
		}
	})
	boss2 := f.client(t)
	boss2.must(200, "POST", "/api/auth/login", `{"name":"boss","password":"`+testPW+`"}`)
	if code, _ := boss2.do("POST", "/api/notify/channels", `{"name":"z","kind":"slack","secretUrl":"https://hooks.slack.com/services/c","events":[],"enabled":true}`); code != 400 {
		t.Errorf("NTF-01 11th channel: %d", code)
	}
}

// PERF-NTF-01: an event flood never blocks the log writer and turns into a handful of messages
func TestOPSNotifyFlood(t *testing.T) {
	var got int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { atomic.AddInt64(&got, 1) }))
	defer srv.Close()
	f := newFullApp(t)
	f.set(func(d *Data) {
		d.Notify = &NotifyConf{Channels: []NotifyChannel{{ID: "c1", Name: "w", Kind: "webhook", SecretURL: srv.URL, Events: []string{"login.failed", "service.down"}, Enabled: true}}}
	})
	n := f.app.ntf
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go f.app.notifyLoop(ctx)
	g0 := runtime.NumGoroutine()
	start := time.Now()
	for i := 0; i < 100000; i++ {
		n.push(Event{Cat: "security", Level: "warn", Action: "auth.fail", Target: "x", Msg: "로그인 실패"})
	}
	push := time.Since(start)
	t.Logf("PERF-NTF-01 100k pushes: %v (%.0f ns/push)", push, float64(push.Nanoseconds())/100000)
	if push > 2*time.Second {
		t.Errorf("PERF-NTF-01 push too slow: %v", push)
	}
	time.Sleep(1500 * time.Millisecond)
	if g := runtime.NumGoroutine(); g > g0+20 {
		t.Errorf("PERF-NTF-01 goroutines grew %d → %d", g0, g)
	}
	if c := atomic.LoadInt64(&got); c > 3 {
		t.Errorf("PERF-NTF-01 batched event sent %d times (want it held for the batch)", c)
	}
	// 30 distinct service.down events in a minute: the first 10 go out, the rest are batched
	for i := 0; i < 30; i++ {
		n.push(Event{Cat: "system", Level: "error", Action: "service.down", Target: fmt.Sprintf("s%d.example.com", i), Msg: "응답 없음"})
	}
	time.Sleep(3 * time.Second)
	c := atomic.LoadInt64(&got)
	t.Logf("PERF-NTF-01 30 service.down → %d messages", c)
	if c < 5 || c > 12 {
		t.Errorf("PERF-NTF-01 rate limit: %d messages for 30 events", c)
	}
}

// ---------------------------------------------------------------- API tokens, attacker view

func TestOPSTokenAttacks(t *testing.T) {
	f := newFullApp(t)
	boss := f.admin(t)
	sec := boss.must(200, "POST", "/api/tokens", `{"name":"sys","perms":["config","apply","system","security","logs","authelia_users"]}`)["secret"].(string)
	tok := func(remote string) *client {
		c := f.client(t)
		c.noGM = true
		c.headers["Authorization"] = "Bearer " + sec
		if remote != "" {
			c.remote = remote
		}
		return c
	}
	tc := tok("")
	// TOK-A1 the access path still applies: from a container on the network (not loopback/gateway)
	if code, _ := tok("172.30.0.9:5555").do("GET", "/api/state", ""); code != 403 {
		t.Errorf("TOK-A1 token from another container: %d", code)
	}
	// TOK-A2 no step-up with a token, even with every permission: system settings, stacks, reset, config restore
	cur := f.app.store.Snapshot().Settings
	cur.CaddyContainer = "evil"
	for _, c := range []struct{ m, p, b string }{
		{"PUT", "/api/settings", mustJSON(cur)},
		{"POST", "/api/stacks/caddy/install", `{}`},
		{"POST", "/api/config/import", `{"name":"x.json","data":"e30=","dry":false}`},
		{"POST", "/api/reset", `{"confirm":"초기화"}`},
		{"POST", "/api/cloudflare/token", `{"token":"x"}`},
		{"POST", "/api/crowdsec/decisions", `{"ip":"203.0.113.9"}`},
	} {
		code, m := tc.do(c.m, c.p, c.b)
		if code != 403 {
			t.Errorf("TOK-A2 %s %s via token: %d %v", c.m, c.p, code, m)
		}
	}
	if f.app.store.Snapshot().Settings.CaddyContainer == "evil" {
		t.Fatal("TOK-A2 system setting changed through a token")
	}
	// TOK-A3 names that could be markup / control characters
	for _, n := range []string{`<img src=x onerror=alert(1)>`, "a\nb", strings.Repeat("x", 41), ""} {
		b, _ := json.Marshal(map[string]any{"name": n})
		if code, _ := boss.do("POST", "/api/tokens", string(b)); code != 400 {
			t.Errorf("TOK-A3 name %q accepted", n)
		}
	}
	// TOK-A4 malformed headers never reach a handler
	for _, h := range []string{"Bearer", "Bearer gmt_", "Bearer gmt_zzzz_yyyy", "Bearer " + sec + "x", "Bearer " + strings.ToUpper(sec), "Basic Zm9vOmJhcg=="} {
		c := f.client(t)
		c.noGM = true
		c.headers["Authorization"] = h
		if code, _ := c.do("GET", "/api/state", ""); code != 401 {
			t.Errorf("TOK-A4 %q → %d", h, code)
		}
	}
	// TOK-A5 the owner gets a temporary password → tokens stop until it is done
	f.set(func(d *Data) { d.account("boss").MustChange = true })
	if code, _ := tc.do("GET", "/api/state", ""); code != 401 {
		t.Errorf("TOK-A5 gated owner: %d", code)
	}
	f.set(func(d *Data) { d.account("boss").MustChange = false })
	// TOK-A6 token + someone else's cookie: the cookie's session wins (no mixing of identities)
	viewer := f.user(t, boss, "v9", "viewer")
	mix := f.client(t)
	mix.cookie = viewer.cookie
	mix.headers["Authorization"] = "Bearer " + sec
	if code, _ := mix.do("POST", "/api/services", `{"subdomain":"mix","upstream":"a:1","exposure":"public","enabled":true}`); code != 403 {
		t.Errorf("TOK-A6 viewer cookie + admin token wrote: %d", code)
	}
	// TOK-A7 the 51st token
	f.set(func(d *Data) {
		for i := len(d.APITokens); i < maxTokens; i++ {
			d.APITokens = append(d.APITokens, &APIToken{ID: fmt.Sprintf("%012x", i), Name: fmt.Sprintf("t%d", i), Owner: "boss", Hash: "x"})
		}
	})
	if code, _ := boss.do("POST", "/api/tokens", `{"name":"one more"}`); code != 400 {
		t.Errorf("TOK-A7 51st token: %d", code)
	}
	// TOK-A8 deleting the owner kills the token
	f.set(func(d *Data) { d.APITokens = d.APITokens[:1] })
	vt := viewer.must(200, "POST", "/api/tokens", `{"name":"mine"}`)["secret"].(string)
	vc := f.client(t)
	vc.headers["Authorization"] = "Bearer " + vt
	vc.must(200, "GET", "/api/state", "")
	boss.must(200, "DELETE", "/api/accounts/v9", "")
	if code, _ := vc.do("GET", "/api/state", ""); code != 401 {
		t.Errorf("TOK-A8 token of a deleted account: %d", code)
	}
}

// PERF-TOK-01: token auth cost, and last-use is written at most once a minute
func TestOPSTokenPerf(t *testing.T) {
	f := newFullApp(t)
	boss := f.admin(t)
	sec := boss.must(200, "POST", "/api/tokens", `{"name":"bench"}`)["secret"].(string)
	writes := 0
	last := int64(0)
	start := time.Now()
	const N = 2000
	var wg sync.WaitGroup
	var bad int64
	for w := 0; w < 8; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c := f.client(t)
			c.headers["Authorization"] = "Bearer " + sec
			for i := 0; i < N/8; i++ {
				if rec := c.raw("GET", "/api/auth/state", ""); rec.Code != 200 && rec.Code != 401 {
					atomic.AddInt64(&bad, 1)
				}
				if rec := c.raw("GET", "/api/health", ""); rec.Code != 200 {
					atomic.AddInt64(&bad, 1)
				}
			}
		}()
	}
	wg.Wait()
	d := time.Since(start)
	t.Logf("PERF-TOK-01 %d token requests (8 workers): %v, %.0f req/s", N, d, float64(N)/d.Seconds())
	if bad > 0 {
		t.Errorf("PERF-TOK-01 %d failed requests", bad)
	}
	if d > 20*time.Second {
		t.Errorf("PERF-TOK-01 too slow: %v", d)
	}
	for _, tk := range f.app.store.Snapshot().APITokens {
		if tk.LastUsed != last {
			writes++
			last = tk.LastUsed
		}
	}
	if writes != 1 {
		t.Errorf("PERF-TOK-01 last-use written %d times", writes)
	}
}

// ---------------------------------------------------------------- canary (log evasion)

// SEC-CAN-01: only Gilmok's own pending canary request is left out of the stats
func TestOPSCanaryEvasion(t *testing.T) {
	a := &App{}
	a.canary.waiting = map[string]chan struct{}{"abc123": make(chan struct{})}
	order := []struct {
		uri  string
		want bool
	}{
		{"/admin?x=/.well-known/gilmok-canary/abc123", false},
		{"/x/.well-known/gilmok-canary/abc123", false},
		{"/.well-known/gilmok-canary/nope", false},
		{"/.well-known/gilmok-canary/", false},
		{"/.well-known/gilmok-canary/abc123?z=1", true},
		{"/.well-known/gilmok-canary/abc123", false},
	}
	for _, c := range order {
		if got := a.canarySeen(c.uri); got != c.want {
			t.Errorf("CAN-01 %s → %v", c.uri, got)
		}
	}
}

// ---------------------------------------------------------------- site options

// SEC-SITE-01: nothing a user types can escape its directive
func TestOPSSiteOptsInjection(t *testing.T) {
	bad := []Service{
		{RedirectTo: "https://a.example.com/\nrespond 200"},
		{RedirectTo: "https://a.example.com/ { }"},
		{RedirectTo: "//evil.example.com"},
		{RedirectTo: "https://a.example.com/#x"},
		{HealthURI: "/h\n}"},
		{HealthURI: "/h{x}"},
		{MoreUpstreams: []string{"a:1\nimport x"}},
		{MoreUpstreams: []string{"a:1#c"}},
		{MoreUpstreams: []string{"`a`:1"}},
		{AllowIPs: []string{"10.0.0.0/8 #"}},
		{AllowIPs: []string{"0.0.0.0/0\nrespond 200"}},
		{BasicAuth: []BasicUser{{User: "a\nb", Password: "long enough pw"}}},
		{BasicAuth: []BasicUser{{User: "a{b}", Password: "long enough pw"}}},
		{BasicAuth: []BasicUser{{User: "a", Hash: "$2a$12$xxx\n}", Password: ""}}},
		{BasicAuth: []BasicUser{{User: "a", Password: strings.Repeat("x", 73)}}},
	}
	for i, s := range bad {
		s := s
		if err := checkSiteOpts(&s, nil); err == nil {
			gen := siteOptDirectives(&s) + proxyDirective(&s)
			t.Errorf("SITE-I #%d accepted: %+v\n%s", i, s, gen)
		}
	}
	// a hash can't be smuggled in from the UI: only a password becomes a hash; a hash with no
	// password must match the stored one
	prev := &Service{BasicAuth: []BasicUser{{User: "a", Hash: "$2a$12$abcdefghijklmnopqrstuuabcdefghijklmnopqrstuvwxyz01234"}}}
	in := Service{BasicAuth: []BasicUser{{User: "a", Hash: "$2a$04$attackerchosenhashattackerchosenhashattackerchosenha"}}}
	if err := checkSiteOpts(&in, prev); err == nil && in.BasicAuth[0].Hash != prev.BasicAuth[0].Hash {
		t.Errorf("SITE-I a client-supplied hash was stored: %s", in.BasicAuth[0].Hash)
	}
	// maintenance text: markup and Caddy syntax removed, length capped
	m := Service{Maintenance: true, MaintMsg: "<script>alert(1)</script>{http.request.header.Cookie}`" + strings.Repeat("가", 400)}
	_ = checkSiteOpts(&m, nil)
	if strings.ContainsAny(m.MaintMsg, "<>{}`") || len([]rune(m.MaintMsg)) > 200 {
		t.Errorf("SITE-I maintenance message: %q (%d)", truncate(m.MaintMsg, 60), len([]rune(m.MaintMsg)))
	}
	// allow-list + basic auth: outsiders never see the login prompt (basic_auth gated)
	s := &Service{AllowIPs: []string{"10.0.0.0/8"}, BasicAuth: []BasicUser{{User: "u", Hash: "$2a$12$h"}}}
	if g := siteOptDirectives(s); !strings.Contains(g, "basic_auth @gm_allowed {") || !strings.Contains(g, "@gm_allowed client_ip 10.0.0.0/8") {
		t.Errorf("SITE-05 basic_auth not gated:\n%s", g)
	}
}

// PERF-SITE-01: 500 sites with every option — generate, re-import and diagnose quickly; saving 20
// basic-auth users (bcrypt 12) stays within a few seconds
func TestOPSSiteOptsPerf(t *testing.T) {
	st := Settings{Domain: "example.com", TailscalePort: 8443, UseCaddy: true}
	var svcs []*Service
	for i := 0; i < 500; i++ {
		svcs = append(svcs, &Service{ID: fmt.Sprintf("s%03d", i), Subdomain: fmt.Sprintf("app%03d", i), Upstream: fmt.Sprintf("a%d:80", i), Exposure: ExposurePublic, Enabled: true,
			MoreUpstreams: []string{"b:80", "c:80"}, LBPolicy: "least_conn", HealthURI: "/h", SecHeaders: true, AllowIPs: []string{"10.0.0.0/8"},
			BasicAuth: []BasicUser{{User: "u", Hash: "$2a$12$abcdefghijklmnopqrstuuabcdefghijklmnopqrstuvwxyz01234"}}})
	}
	t0 := time.Now()
	gen := GenerateCaddyfile(Data{Settings: st, Services: svcs})
	tg := time.Since(t0)
	t0 = time.Now()
	_, got, _, err := ImportCaddyfile(gen, st)
	ti := time.Since(t0)
	if err != nil || len(got) != 500 {
		t.Fatalf("PERF-SITE-01 import: %v %d", err, len(got))
	}
	t0 = time.Now()
	errText := "Error: adapting config using caddyfile: parsing caddyfile tokens for 'reverse_proxy': wrong argument count, at Caddyfile:" + fmt.Sprint(strings.Count(gen[:strings.Index(gen, "app499.example.com")], "\n")+3)
	cul, _ := diagnoseCaddy(errText, gen, Data{Settings: st, Services: svcs})
	td := time.Since(t0)
	t.Logf("PERF-SITE-01 500 sites: %d KB, generate %v, import %v, diagnose %v", len(gen)/1024, tg, ti, td)
	if len(cul) != 1 || cul[0].Subdomain != "app499" {
		t.Errorf("DIAG-02 last site not found: %+v", cul)
	}
	if tg > time.Second || ti > 2*time.Second || td > 500*time.Millisecond {
		t.Errorf("PERF-SITE-01 too slow")
	}
	var users []BasicUser
	for i := 0; i < 20; i++ {
		users = append(users, BasicUser{User: fmt.Sprintf("u%d", i), Password: "a long passphrase"})
	}
	t0 = time.Now()
	if err := checkSiteOpts(&Service{BasicAuth: users}, nil); err != nil {
		t.Fatal(err)
	}
	tb := time.Since(t0)
	t.Logf("PERF-SITE-01 20 basic-auth passwords hashed in %v", tb)
	if tb > 30*time.Second {
		t.Errorf("PERF-SITE-01 bcrypt too slow: %v", tb)
	}
}

// ---------------------------------------------------------------- apply diagnosis

// DIAG-03: skip ids from the client are bounded and only ever remove sites
func TestOPSApplySkipBounds(t *testing.T) {
	f := newFullApp(t)
	boss := f.admin(t)
	viewer := f.user(t, boss, "v3", "viewer")
	if code, _ := viewer.do("POST", "/api/apply", `{"skip":["x"]}`); code != 403 {
		t.Errorf("DIAG-03 viewer applied: %d", code)
	}
	ids := make([]string, 5000)
	for i := range ids {
		ids[i] = strings.Repeat("a", 200)
	}
	b, _ := json.Marshal(map[string]any{"skip": ids})
	t0 := time.Now()
	code, _ := boss.do("POST", "/api/apply", string(b))
	t.Logf("DIAG-03 5000 bogus skip ids: %d in %v", code, time.Since(t0))
	if code != 200 && code != 400 {
		t.Errorf("DIAG-03 huge skip list: %d", code)
	}
}

// ---------------------------------------------------------------- recovery

// RECOV-02: a stale, malformed or hash-less request file changes nothing
func TestOPSRecoveryTamper(t *testing.T) {
	f := newFullApp(t)
	f.admin(t)
	snap := f.app.store.Snapshot()
	before := snap.account("boss").Hash
	dir := f.app.dataDir
	req, res := filepath.Join(dir, "recovery.req"), filepath.Join(dir, "recovery.res")
	for _, body := range []string{
		`not json`,
		`{"nonce":"n","user":"boss","hash":"$argon2id$x","ts":1}`,                                         // stale
		fmt.Sprintf(`{"nonce":"n","user":"boss","hash":"","ts":%d}`, time.Now().UnixMilli()),              // no hash
		fmt.Sprintf(`{"nonce":"n","user":"boss","hash":"plain","ts":%d}`, time.Now().UnixMilli()),         // not argon2id
		fmt.Sprintf(`{"nonce":"n","user":"nobody","hash":"$argon2id$x","ts":%d}`, time.Now().UnixMilli()), // unknown user
		fmt.Sprintf(`{"nonce":"","user":"boss","hash":"$argon2id$x","ts":%d}`, time.Now().UnixMilli()),    // no nonce
	} {
		_ = os.WriteFile(req, []byte(body), 0o600)
		f.app.takeRecovery(req, res)
		var r recoveryRes
		b, _ := os.ReadFile(res)
		_ = json.Unmarshal(b, &r)
		if r.OK {
			t.Errorf("RECOV-02 accepted: %s", body)
		}
		if _, err := os.Stat(req); err == nil {
			t.Errorf("RECOV-02 request file left behind: %s", body)
		}
	}
	if snap2 := f.app.store.Snapshot(); snap2.account("boss").Hash != before {
		t.Error("RECOV-02 hash changed")
	}
}

// ---------------------------------------------------------------- blocklists

// SEC-BLK / PERF-BLK: hostile and huge lists
func TestOPSBlocklistHostile(t *testing.T) {
	for in, want := range map[string]string{
		"::ffff:10.0.0.1":    "",
		"::ffff:203.0.113.5": "203.0.113.5",
		"0.0.0.0/0":          "",
		"::/0":               "",
		"203.0.113.5/33":     "",
		"2001:db8::/129":     "",
		"1.2.3.4/7":          "", // broader than a Cloudflare list allows
	} {
		if got := blkNormalize(in); got != want {
			t.Errorf("BLK-H %q → %q want %q", in, got, want)
		}
	}
	// a 400k-line list with junk: parse time and memory
	var sb strings.Builder
	for i := 0; i < 400000; i++ {
		switch i % 4 {
		case 0:
			fmt.Fprintf(&sb, "%d.%d.%d.0/24 ; SBL%d\n", 1+i%220, (i/220)%256, i%256, i)
		case 1:
			fmt.Fprintf(&sb, "# comment %d\n", i)
		case 2:
			fmt.Fprintf(&sb, "10.%d.%d.%d\n", i%256, i%256, i%256)
		case 3:
			sb.WriteString("<html>garbage</html>\n")
		}
	}
	var m0, m1 runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&m0)
	t0 := time.Now()
	items := parseBlocklist(strings.NewReader(sb.String()))
	d := time.Since(t0)
	runtime.ReadMemStats(&m1)
	t.Logf("PERF-BLK-01 400k lines (%d MB): %d items in %v, %d MB allocated", sb.Len()>>20, len(items), d, (m1.TotalAlloc-m0.TotalAlloc)>>20)
	if len(items) < 99000 || d > 5*time.Second {
		t.Errorf("PERF-BLK-01 %d items in %v", len(items), d)
	}
	// what is kept from huge lists is capped (memory)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, sb.String()) }))
	defer srv.Close()
	f := newFullApp(t)
	f.set(func(d *Data) { d.Settings.CfBlockSubs, d.Settings.CfBlockSubURLs = true, srv.URL+"/a\n"+srv.URL+"/b" })
	oldF := fetchBlocklist
	fetchBlocklist = func(ctx context.Context, u string) ([]string, error) {
		var out []string // 60k distinct public /24s
		for i := 0; i < 60000; i++ {
			out = append(out, fmt.Sprintf("%d.%d.%d.0/24", 11+i/65536, (i/256)%256, i%256))
		}
		return out, nil
	}
	f.app.refreshBlocklists(context.Background())
	fetchBlocklist = oldF
	if n := len(f.app.blocklistItems()); n != blkKeepMax || f.app.blk.Sources[0].Cut == 0 {
		t.Errorf("PERF-BLK-05 kept %d (cap %d), cut %d", n, blkKeepMax, f.app.blk.Sources[0].Cut)
	}
	// a single enormous line does not hang or blow up
	t0 = time.Now()
	_ = parseBlocklist(strings.NewReader(strings.Repeat("9", 5<<20) + "\n203.0.113.9\n"))
	t.Logf("PERF-BLK-02 5 MB line: %v", time.Since(t0))
	if time.Since(t0) > 3*time.Second {
		t.Error("PERF-BLK-02 slow on a giant line")
	}
	// the download is capped at 8 MB
	big := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		for i := 0; i < 2000000; i++ {
			fmt.Fprintf(w, "%d.%d.%d.%d\n", 1+i%220, (i/65536)%256, (i/256)%256, i%256)
		}
	}))
	defer big.Close()
	old := blkHTTP
	blkHTTP = &http.Client{Timeout: 20 * time.Second} // the test server is on loopback
	defer func() { blkHTTP = old }()
	got, err := fetchBlocklist(context.Background(), big.URL)
	t.Logf("PERF-BLK-03 30 MB response → %d items (cap 8 MB), err=%v", len(got), err)
	if err != nil || len(got) == 0 || len(got) > 8<<20/8 {
		t.Errorf("PERF-BLK-03 cap: %d %v", len(got), err)
	}
	// and the real client refuses that loopback server
	blkHTTP = old
	if _, err := fetchBlocklist(context.Background(), big.URL); err == nil {
		t.Error("SEC-BLK-01 blocklist fetched from loopback")
	}
}

// PERF-BLK-04: merging the full list into the Cloudflare items stays cheap
func TestOPSBlocklistMergePerf(t *testing.T) {
	a := &App{}
	for i := 0; i < 50000; i++ {
		a.blk.items = append(a.blk.items, fmt.Sprintf("%d.%d.%d.0/24", 1+i%220, (i/220)%256, i%256))
	}
	t0 := time.Now()
	n := 0
	for k := 0; k < 20; k++ {
		n = len(a.blocklistItems())
	}
	t.Logf("PERF-BLK-04 copy of %d items ×20: %v", n, time.Since(t0))
}

// ---------------------------------------------------------------- backups

// BACKUP-03: keep count, file permissions, a corrupt folder entry, and secrets
func TestOPSBackupEdges(t *testing.T) {
	f := newFullApp(t)
	boss := f.admin(t)
	f.set(func(d *Data) {
		d.Settings.BackupKeep = 1
		d.Notify = &NotifyConf{Channels: []NotifyChannel{{ID: "c", Name: "n", Kind: "slack", SecretURL: "https://hooks.slack.com/services/sekret-77"}}}
		d.APITokens = []*APIToken{{ID: "aaaaaaaaaaaa", Name: "t", Owner: "boss", Hash: "tokenhash-should-not-leak"}}
	})
	dir := f.app.configBackupDir()
	_ = os.MkdirAll(dir, 0o700)
	_ = os.WriteFile(filepath.Join(dir, "notes.txt"), []byte("mine"), 0o600) // someone else's file: left alone
	boss.must(200, "POST", "/api/config/backups", "")
	time.Sleep(1100 * time.Millisecond)
	boss.must(200, "POST", "/api/config/backups", "")
	list, _ := f.app.configBackups()
	if len(list) != 1 {
		t.Errorf("BACKUP-03 keep 1: %d", len(list))
	}
	if _, err := os.Stat(filepath.Join(dir, "notes.txt")); err != nil {
		t.Error("BACKUP-03 an unrelated file was deleted")
	}
	b, _ := os.ReadFile(filepath.Join(dir, list[0].Name))
	for _, s := range []string{"sekret-77", "tokenhash-should-not-leak", "proxySecret", "$argon2id$"} {
		if strings.Contains(string(b), s) {
			t.Errorf("BACKUP-03 backup holds %q", s)
		}
	}
	if runtime.GOOS != "windows" {
		if fi, _ := os.Stat(filepath.Join(dir, list[0].Name)); fi.Mode().Perm() != 0o600 {
			t.Errorf("BACKUP-03 mode %v", fi.Mode().Perm())
		}
	}
	for _, n := range []string{"..%2f..%2fgilmok.json", "gilmok-config-20261201-000000.json%00.txt", "notes.txt"} {
		if code, _ := boss.do("GET", "/api/config/backups/"+n, ""); code != 400 && code != 404 {
			t.Errorf("BACKUP-03 %s: %d", n, code)
		}
	}
}

func parseIPTest(s string) net.IP { return net.ParseIP(s) }
