package main

// Log pipeline canary: is the request log really being collected? A stream that is "connected" can
// still miss everything (the site lost its log directive, Caddy writes elsewhere, the parser no
// longer matches). Gilmok sends one request with a unique marker through Caddy (container name,
// the site's own name for SNI — as the WAF self-test does) and waits for that line to come back
// through the log stream. The marked line is not counted in statistics nor stored.
//
// Every 15 minutes while Caddy is a Docker container and access logs are on; two misses in a row
// raise "logs.canary" (error → notification "요청 로그 수집 끊김"), the next success clears it.

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

const canaryPath = "/.well-known/gilmok-canary/"

type canaryState struct {
	mu      sync.Mutex
	waiting map[string]chan struct{}
	OK      bool   `json:"ok"`
	At      int64  `json:"at,omitempty"`
	Err     string `json:"err,omitempty"`
	misses  int
	alarmed bool
}

// canarySeen: called by the log reader for a marked line (true = it was a canary: skip it).
func (a *App) canarySeen(uri string) bool {
	// only Gilmok's own pending request is left out — anyone can send this path, and a match
	// anywhere in the URI would let them hide their requests from the logs
	if !strings.HasPrefix(uri, canaryPath) {
		return false
	}
	nonce := uri[len(canaryPath):]
	if j := strings.IndexAny(nonce, "/?#"); j >= 0 {
		nonce = nonce[:j]
	}
	a.canary.mu.Lock()
	defer a.canary.mu.Unlock()
	ch := a.canary.waiting[nonce]
	if ch == nil || nonce == "" {
		return false
	}
	close(ch)
	delete(a.canary.waiting, nonce)
	return true
}

// canaryService: a site the canary can reach — on, a Caddy site, not reachable only through
// Cloudflare (mTLS).
func canaryService(d Data) *Service {
	var pick *Service
	for _, s := range d.Services {
		if !s.Enabled || s.DNSOnly || (d.Settings.UseCloudflare && s.MTLS && s.Proxied) {
			continue
		}
		if pick == nil || (s.Exposure == ExposurePublic && pick.Exposure != ExposurePublic) {
			pick = s
		}
	}
	return pick
}

// caddySiteClient talks to our own Caddy container as if it were the site (SNI = the site's name).
func caddySiteClient(st Settings, svc *Service) (*http.Client, string) {
	port := caddyHTTPSPort(st.CaddyBase)
	if svc.Exposure == ExposureTailscale {
		port = st.TailscalePort
	}
	host := st.FQDN(svc.Subdomain)
	addr := net.JoinHostPort(st.CaddyContainer, strconv.Itoa(port))
	return &http.Client{
		Timeout: 10 * time.Second,
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
				return (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, network, addr)
			},
			TLSClientConfig:   &tls.Config{ServerName: host, InsecureSkipVerify: true}, // our own Caddy, by container name
			DisableKeepAlives: true,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}, host
}

// canaryFn: swappable in tests (the request through Caddy)
var canaryFn = func(ctx context.Context, st Settings, svc *Service, path string) error {
	cl, host := caddySiteClient(st, svc)
	req, _ := http.NewRequestWithContext(ctx, "GET", "https://"+host+path, nil)
	req.Header.Set("User-Agent", "Gilmok-Canary/"+version)
	resp, err := cl.Do(req)
	if err != nil {
		return err
	}
	io.Copy(io.Discard, io.LimitReader(resp.Body, 16<<10))
	resp.Body.Close()
	return nil
}

// runCanary: one round trip (Caddy → log → Gilmok). "" + nil = not applicable here.
func (a *App) runCanary(ctx context.Context) (string, error) {
	d := a.store.Snapshot()
	st := d.Settings
	if !st.UseCaddy || caddyMode(st) != "docker" || !st.DashLogs {
		return "", nil
	}
	svc := canaryService(d)
	if svc == nil {
		return "", nil
	}
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	nonce := hex.EncodeToString(b)
	ch := make(chan struct{})
	a.canary.mu.Lock()
	if a.canary.waiting == nil {
		a.canary.waiting = map[string]chan struct{}{}
	}
	a.canary.waiting[nonce] = ch
	a.canary.mu.Unlock()
	defer func() { a.canary.mu.Lock(); delete(a.canary.waiting, nonce); a.canary.mu.Unlock() }()
	host := st.FQDN(svc.Subdomain)
	if err := canaryFn(ctx, st, svc, canaryPath+nonce); err != nil {
		return host, fmt.Errorf("%s 로 시험 요청을 보내지 못했습니다: %s", host, oneLine(err.Error()))
	}
	select {
	case <-ch:
		return host, nil
	case <-time.After(20 * time.Second):
		return host, fmt.Errorf("%s 로 보낸 시험 요청이 20초 안에 요청 로그에 나타나지 않았습니다 — 그 사이트에 접근 로그(log)가 있는지, 적용을 했는지 확인하세요", host)
	case <-ctx.Done():
		return host, ctx.Err()
	}
}

// canaryRound: run, record, raise / clear the alarm
func (a *App) canaryRound(ctx context.Context) {
	host, err := a.runCanary(ctx)
	if host == "" && err == nil {
		return
	}
	a.canary.mu.Lock()
	a.canary.At = time.Now().UnixMilli()
	raise, clear := false, false
	if err != nil {
		a.canary.OK, a.canary.Err = false, err.Error()
		a.canary.misses++
		raise = a.canary.misses >= 2 && !a.canary.alarmed
		if raise {
			a.canary.alarmed = true
		}
	} else {
		a.canary.OK, a.canary.Err, a.canary.misses = true, "", 0
		clear = a.canary.alarmed
		a.canary.alarmed = false
	}
	a.canary.mu.Unlock()
	if raise {
		a.logEvent("system", "error", "logs.canary", host, "요청 로그가 실제로 쌓이지 않습니다: "+err.Error(), nil)
	}
	if clear {
		a.logEvent("system", "info", "logs.canary", host, "요청 로그 수집이 다시 확인됐습니다", nil)
	}
}

func (a *App) canaryLoop(ctx context.Context) {
	time.Sleep(2 * time.Minute) // let the log stream connect first
	t := time.NewTicker(15 * time.Minute)
	defer t.Stop()
	for {
		a.canaryRound(ctx)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

func (a *App) canaryView() map[string]any {
	a.canary.mu.Lock()
	defer a.canary.mu.Unlock()
	if a.canary.At == 0 {
		return nil
	}
	return map[string]any{"ok": a.canary.OK, "at": a.canary.At, "err": a.canary.Err}
}
