package main

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

// NOTI-01: events map to catalogue keys
func TestNotifyKeys(t *testing.T) {
	cases := []struct {
		e    Event
		want string
	}{
		{Event{Cat: "audit", Action: "적용 (Caddy·Authelia·DNS)", Level: "error"}, "apply.failed"},
		{Event{Cat: "audit", Action: "적용 (Caddy·Authelia·DNS)", Level: "warn"}, ""},
		{Event{Action: "service.down", Level: "warn"}, "service.down"},
		{Event{Action: "disk.level", Level: "info"}, "disk.recovered"},
		{Event{Action: "disk.level", Level: "warn"}, "disk.low"},
		{Event{Action: "disk.level", Level: "critical"}, "disk.critical"},
		{Event{Action: "auth.login.fail", Level: "warn"}, "login.failed"},
		{Event{Action: "auth.login.fail", Level: "error"}, "login.locked"},
		{Event{Action: "update.auto", Level: "error"}, "update.failed"},
		{Event{Action: "stack.crowdsec", Level: "error"}, "stack.failed"},
		{Event{Action: "stack.crowdsec", Level: "info"}, ""},
		{Event{Action: "notify.fail", Level: "warn"}, ""}, // never notifies about itself
		{Event{Action: "logs.canary", Level: "error"}, "logs.broken"},
	}
	for _, c := range cases {
		if got := notifyKey(c.e); got != c.want {
			t.Errorf("NOTI-01 %s/%s: %q, want %q", c.e.Action, c.e.Level, got, c.want)
		}
	}
	for _, k := range defaultNotifyEvents() {
		if notifyKindOf(k).Batched {
			t.Errorf("NOTI-01 default subscribes to a batched kind %s", k)
		}
	}
}

// NOTI-02: what a channel may point at
func TestNotifyValidate(t *testing.T) {
	ok := []NotifyChannel{
		{Name: "d", Kind: "discord", SecretURL: "https://discord.com/api/webhooks/1/abc"},
		{Name: "s", Kind: "slack", SecretURL: "https://hooks.slack.com/services/A/B/C"},
		{Name: "t", Kind: "telegram", BotToken: "123456789:AAH0abcdefghijklmnopqrstuvwxyz012345", ChatID: "-1001234567"},
		{Name: "w", Kind: "webhook", SecretURL: "http://192.168.1.10:8080/hook"},
	}
	for _, c := range ok {
		c := c
		if err := checkNotifyChannel(&c); err != nil {
			t.Errorf("NOTI-02 %s rejected: %v", c.Kind, err)
		}
	}
	bad := []NotifyChannel{
		{Name: "d", Kind: "discord", SecretURL: "https://evil.example.com/api/webhooks/1/abc"},
		{Name: "d", Kind: "discord", SecretURL: "http://discord.com/api/webhooks/1/abc"},
		{Name: "t", Kind: "telegram", BotToken: "nope", ChatID: "1"},
		{Name: "w", Kind: "webhook", SecretURL: "http://169.254.169.254/latest/meta-data"},
		{Name: "w", Kind: "webhook", SecretURL: "file:///etc/passwd"},
		{Name: "", Kind: "webhook", SecretURL: "https://example.com/h"},
		{Name: "x", Kind: "email", SecretURL: "https://example.com/h"},
	}
	for _, c := range bad {
		c := c
		if err := checkNotifyChannel(&c); err == nil {
			t.Errorf("NOTI-02 accepted %+v", c)
		}
	}
}

// NOTI-03..06: the API keeps the secret in; delivery is immediate or batched; a burst is folded
// into the batch; a delivery error never carries the secret.
func TestNotifyFlow(t *testing.T) {
	var mu sync.Mutex
	var got []map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var m map[string]any
		b, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(b, &m)
		mu.Lock()
		got = append(got, m)
		mu.Unlock()
	}))
	defer srv.Close()
	f := newFullApp(t)
	boss := f.admin(t)
	viewer := f.user(t, boss, "viewer9", "viewer")
	hook := srv.URL + "/hook-secret-part"
	body := `{"name":"ops","kind":"webhook","secretUrl":"` + hook + `","events":["service.down","waf.blocked","apply.failed"],"enabled":true}`
	if code, _ := viewer.do("POST", "/api/notify/channels", body); code != 403 {
		t.Errorf("NOTI-03 a viewer added a channel: %d", code)
	}
	id := boss.must(200, "POST", "/api/notify/channels", body)["id"].(string)
	g := boss.raw("GET", "/api/notify", "")
	if strings.Contains(g.Body.String(), "hook-secret-part") || !strings.Contains(g.Body.String(), `"hint"`) {
		t.Errorf("NOTI-03 the API returned the secret: %s", g.Body.String())
	}
	for _, e := range f.events(t, "audit") {
		if strings.Contains(e.Detail, "hook-secret-part") {
			t.Error("NOTI-03 the audit log holds the secret")
		}
	}
	// keep the secret when editing without it
	boss.must(200, "PUT", "/api/notify/channels/"+id, `{"name":"ops2","kind":"webhook","events":["service.down","waf.blocked","apply.failed"],"enabled":true}`)
	if c := f.app.store.Snapshot().Notify.Channels[0]; c.SecretURL != hook || c.Name != "ops2" {
		t.Errorf("NOTI-03 edit lost the secret: %+v", c)
	}
	// test message
	boss.must(200, "POST", "/api/notify/test", `{"id":"`+id+`"}`)
	// NOTI-04: immediate vs batched
	n := f.app.ntf
	n.handle(Event{Action: "service.down", Level: "warn", Target: "a.example.com", Msg: "응답 없음"})
	for i := 0; i < 5; i++ {
		n.handle(Event{Action: "waf.block", Level: "warn", Msg: "WAF 차단: 942100"})
	}
	n.handle(Event{Action: "ddns.fail", Level: "error", Msg: "not subscribed"})
	mu.Lock()
	sent := len(got)
	mu.Unlock()
	if sent != 2 { // test + service.down
		t.Fatalf("NOTI-04 immediate: %d messages", sent)
	}
	n.flush(true)
	mu.Lock()
	last := got[len(got)-1]
	mu.Unlock()
	if last["event"] != "waf.blocked" || !strings.Contains(last["message"].(string), "5건") {
		t.Errorf("NOTI-04 batch: %v", last)
	}
	// NOTI-05: a burst past 10 a minute goes to the batch
	mu.Lock()
	got = nil
	mu.Unlock()
	n.mu.Lock()
	n.recent = map[string][]time.Time{}
	n.mu.Unlock()
	for i := 0; i < 14; i++ {
		n.handle(Event{Action: "service.down", Level: "warn", Msg: "x"})
	}
	mu.Lock()
	burst := len(got)
	mu.Unlock()
	if burst != 10 {
		t.Errorf("NOTI-05 burst: %d sent at once (want 10)", burst)
	}
	// NOTI-06: a failing endpoint — the error is recorded without the secret
	srv.Close()
	n.handle(Event{Action: "apply", Cat: "audit"}) // not a key: ignored
	n.mu.Lock()
	n.recent = map[string][]time.Time{}
	n.mu.Unlock()
	n.handle(Event{Cat: "audit", Action: "적용 (Caddy·Authelia·DNS)", Level: "error", Msg: "실패"})
	st := boss.must(200, "GET", "/api/notify", "")["channels"].([]any)[0].(map[string]any)["stat"].(map[string]any)
	if e, _ := st["lastErr"].(string); e == "" || strings.Contains(e, "hook-secret-part") {
		t.Errorf("NOTI-06 delivery error: %q", e)
	}
	// export leaves the channels out
	if strings.Contains(boss.raw("GET", "/api/config/export", "").Body.String(), "hook-secret-part") {
		t.Error("NOTI-03 the settings export holds the secret")
	}
}
