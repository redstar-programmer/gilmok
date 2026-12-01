package main

import (
	"strings"
	"testing"
	"time"
)

// TOK-01..06: API tokens
func TestAPITokens(t *testing.T) {
	f := newFullApp(t)
	boss := f.admin(t)
	op := f.user(t, boss, "ops", "operator")
	f.set(func(d *Data) { d.Settings.Domain = "example.com" })

	// TOK-01 created once, secret shown once, hash never listed
	m := boss.must(200, "POST", "/api/tokens", `{"name":"backup script","perms":["config","apply"],"days":30}`)
	secret := m["secret"].(string)
	if !reTokBearer.MatchString(secret) {
		t.Fatalf("TOK-01 secret format: %q", secret)
	}
	list := boss.raw("GET", "/api/tokens", "").Body.String()
	if strings.Contains(list, secret[16:]) || strings.Contains(list, f.app.store.Snapshot().APITokens[0].Hash) {
		t.Error("TOK-01 list shows the secret or its hash")
	}
	if strings.Contains(f.app.store.Snapshot().APITokens[0].Hash, secret[16:]) {
		t.Error("TOK-01 secret stored in clear")
	}

	// TOK-02 a token works without cookie / X-GM; actor names it
	tc := f.client(t)
	tc.noGM = true
	tc.headers["Authorization"] = "Bearer " + secret
	tc.must(200, "GET", "/api/state", "")
	tc.must(200, "POST", "/api/services", `{"subdomain":"tok","upstream":"tok:80","exposure":"public","enabled":true}`)
	if tc.cookie != "" {
		t.Error("TOK-02 a token request got a session cookie")
	}
	var seen bool
	for _, e := range f.events(t, "audit") {
		if strings.Contains(e.Actor, "토큰 backup script") {
			seen = true
		}
	}
	if !seen {
		t.Error("TOK-02 audit log does not name the token")
	}
	if toks := f.app.store.Snapshot().APITokens; toks[0].LastUsed == 0 || toks[0].LastIP == "" {
		t.Error("TOK-02 last use not recorded")
	}

	// TOK-03 closed areas and step-up never pass
	for _, c := range []struct{ m, p, b string }{
		{"GET", "/api/tokens", ""},
		{"POST", "/api/tokens", `{"name":"x"}`},
		{"GET", "/api/accounts", ""},
		{"POST", "/api/auth/logout", ""},
	} {
		if code, _ := tc.do(c.m, c.p, c.b); code != 401 && code != 403 {
			t.Errorf("TOK-03 %s %s via token: %d", c.m, c.p, code)
		}
	}
	if code, b := tc.do("POST", "/api/reset", `{"confirm":"초기화"}`); code != 403 || b["reauth"] != true {
		t.Errorf("TOK-03 step-up passed with a token: %d %v", code, b)
	}
	// a permission the token lacks
	if code, _ := tc.do("POST", "/api/crowdsec/decisions", `{"ip":"203.0.113.9"}`); code != 403 {
		t.Errorf("TOK-03 security perm via a config/apply token: %d", code)
	}

	// TOK-04 can't give what you don't have; accounts never
	if code, _ := op.do("POST", "/api/tokens", `{"name":"x","perms":["system"]}`); code != 403 {
		t.Errorf("TOK-04 operator gave system: %d", code)
	}
	if code, _ := boss.do("POST", "/api/tokens", `{"name":"y","perms":["accounts"]}`); code != 400 {
		t.Errorf("TOK-04 accounts perm accepted: %d", code)
	}
	if code, _ := boss.do("POST", "/api/tokens", `{"name":"z","perms":["nope"]}`); code != 400 {
		t.Errorf("TOK-04 unknown perm: %d", code)
	}
	opTok := op.must(200, "POST", "/api/tokens", `{"name":"ops","perms":["config"],"ips":["10.9.9.9"]}`)
	// owner loses the permission → the token loses it too; the operator cannot delete boss's token
	oc := f.client(t)
	oc.noGM = true
	oc.headers["Authorization"] = "Bearer " + opTok["secret"].(string)
	if code, _ := oc.do("GET", "/api/state", ""); code != 401 {
		t.Errorf("TOK-04 IP allow list ignored: %d", code)
	}
	f.set(func(d *Data) { d.APITokens[1].IPs = nil })
	oc.must(200, "GET", "/api/state", "")
	f.set(func(d *Data) { d.account("ops").Role = "viewer" })
	if code, _ := oc.do("POST", "/api/services", `{"subdomain":"tok2","upstream":"tok:80","exposure":"public","enabled":true}`); code != 403 {
		t.Errorf("TOK-04 token kept a permission the owner lost: %d", code)
	}
	bossTok := f.app.store.Snapshot().APITokens[0].ID
	if code, _ := op.do("DELETE", "/api/tokens/"+bossTok, ""); code != 403 {
		t.Errorf("TOK-04 deleted someone else's token: %d", code)
	}
	if b := op.raw("GET", "/api/tokens", "").Body.String(); strings.Contains(b, "backup script") {
		t.Error("TOK-04 operator sees boss's token")
	}

	// TOK-05 owner disabled / expired → refused
	f.set(func(d *Data) { d.account("ops").Disabled = true })
	if code, _ := oc.do("GET", "/api/state", ""); code != 401 {
		t.Errorf("TOK-05 disabled owner: %d", code)
	}
	f.set(func(d *Data) { d.APITokens[0].Expires = time.Now().Add(-time.Minute).UnixMilli() })
	if code, _ := tc.do("GET", "/api/state", ""); code != 401 {
		t.Errorf("TOK-05 expired: %d", code)
	}

	// TOK-06 wrong secrets lock that address out
	bad := f.client(t)
	bad.remote = "127.0.0.1:40001"
	for i := 0; i < 6; i++ {
		bad.headers["Authorization"] = "Bearer gmt_" + bossTok + "_" + strings.Repeat("0", 48)
		bad.do("GET", "/api/state", "")
	}
	if code, _ := bad.do("GET", "/api/state", ""); code != 429 {
		t.Errorf("TOK-06 no lockout: %d", code)
	}
	// delete
	boss.must(200, "DELETE", "/api/tokens/"+bossTok, "")
	if len(f.app.store.Snapshot().APITokens) != 1 {
		t.Error("TOK-06 delete")
	}
}
