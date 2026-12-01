package main

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"
)

// CANARY-01: a marked request that comes back through the log stream passes and is not counted;
// CANARY-02: one that never comes back fails, and two misses in a row raise logs.canary (once);
// CANARY-03: the next success clears it.
func TestLogCanary(t *testing.T) {
	f := newFullApp(t)
	f.set(func(d *Data) {
		d.Settings.Domain, d.Settings.UseCaddy, d.Settings.CaddyMode, d.Settings.DashLogs = "example.com", true, "docker", true
		d.Services = []*Service{
			{ID: "m", Subdomain: "mtls", Upstream: "a:1", Exposure: ExposurePublic, Enabled: true, Proxied: true, MTLS: true},
			{ID: "p", Subdomain: "pub", Upstream: "b:1", Exposure: ExposurePublic, Enabled: true},
		}
		d.Settings.UseCloudflare = true
	})
	prev := canaryFn
	t.Cleanup(func() { canaryFn = prev })
	echo := true
	var asked string
	canaryFn = func(ctx context.Context, st Settings, svc *Service, path string) error {
		asked = st.FQDN(svc.Subdomain)
		if !echo {
			return nil // sent, but the line never comes back
		}
		line := fmt.Sprintf(`{"level":"info","ts":%.3f,"logger":"http.log.access.log0","msg":"handled request","request":{"remote_ip":"172.17.0.1","client_ip":"172.17.0.1","method":"GET","host":"%s","uri":"%s"},"status":404,"duration":0.001,"size":0}`,
			float64(time.Now().UnixMilli())/1000, asked, path)
		go func() { time.Sleep(20 * time.Millisecond); f.app.feedLogLine(line, 0) }()
		return nil
	}
	host, err := f.app.runCanary(context.Background())
	if err != nil || host != "pub.example.com" {
		t.Fatalf("CANARY-01: %q %v (must skip the mTLS site)", host, err)
	}
	if n := len(f.app.mon.recent(0)); n != 0 {
		t.Errorf("CANARY-01 the canary was counted as a request (%d)", n)
	}
	// misses (a short context stands in for the 20 s wait)
	echo = false
	for i := 0; i < 3; i++ {
		ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
		f.app.canaryRound(ctx)
		cancel()
	}
	alarms := 0
	for _, e := range f.events(t, "system") {
		if e.Action == "logs.canary" && e.Level == "error" {
			alarms++
		}
	}
	if alarms != 1 {
		t.Errorf("CANARY-02 alarms: %d (want 1 after two misses, not repeated)", alarms)
	}
	if v := f.app.canaryView(); v == nil || v["ok"] != false {
		t.Errorf("CANARY-02 state: %v", v)
	}
	echo = true
	f.app.canaryRound(context.Background())
	var cleared bool
	for _, e := range f.events(t, "system") {
		if e.Action == "logs.canary" && e.Level == "info" {
			cleared = true
		}
	}
	if !cleared || f.app.canaryView()["ok"] != true {
		t.Error("CANARY-03 not cleared")
	}
	// a send error is reported as such
	canaryFn = func(context.Context, Settings, *Service, string) error { return errors.New("dial tcp: refused") }
	if _, err := f.app.runCanary(context.Background()); err == nil {
		t.Error("CANARY send error not reported")
	}
}
