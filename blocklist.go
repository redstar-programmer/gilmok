package main

// External blocklist subscriptions: public lists of attacking addresses (e.g. Spamhaus DROP,
// FireHOL level 1) fetched every 12 hours and blocked at Cloudflare's edge — so they work even
// where this host never sees the real client address (Docker Desktop).
//
// Cloudflare's Free plan allows one custom IP list, which CrowdSec already uses, so the
// subscriptions share that list ($gilmok_crowdsec) and its block rule: CrowdSec bans first, then
// the subscriptions, up to the list limit (crowdsec.go merges them). Addresses that must never be
// blocked — private, loopback, link-local, multicast, Tailscale's 100.64/10 — and ranges too broad
// for a Cloudflare list are dropped.

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
)

type blkPreset struct {
	Name string `json:"name"`
	URL  string `json:"url"`
	Note string `json:"note"`
}

var blocklistPresets = []blkPreset{
	{"Spamhaus DROP (IPv4)", "https://www.spamhaus.org/drop/drop_v4.json", "범죄 조직이 쓰는 주소 대역 — 작고(수백 개) 오탐이 거의 없음"},
	{"Spamhaus DROP (IPv6)", "https://www.spamhaus.org/drop/drop_v6.json", "위 목록의 IPv6판"},
	{"FireHOL Level 1", "https://iplists.firehol.org/files/firehol_level1.netset", "여러 목록을 모은 기본 차단 대역 (수천 개) — 사설 대역은 길목이 빼고 넣음"},
	{"CINS Army", "https://cinsscore.com/list/ci-badguys.txt", "최근 공격한 IP (1만 개 이상 — 한도를 넘는 만큼은 들어가지 않음)"},
}

type blkSource struct {
	URL   string `json:"url"`
	Count int    `json:"count"`
	Err   string `json:"err,omitempty"`
	Cut   int    `json:"cut,omitempty"` // entries left out (over blkKeepMax)
}

// blkKeepMax: subscription entries kept in memory (twice the Cloudflare list size)
const blkKeepMax = 2 * csListMax

type blkState struct {
	mu      sync.Mutex
	items   []string
	hash    string
	At      int64       `json:"at,omitempty"`
	Sources []blkSource `json:"sources"`
	running bool
}

var reBlkAddr = regexp.MustCompile(`(?:\d{1,3}\.){3}\d{1,3}(?:/\d{1,2})?|[0-9A-Fa-f]{0,4}(?::[0-9A-Fa-f]{0,4}){2,7}(?:/\d{1,3})?`)

var cgnat = &net.IPNet{IP: net.IPv4(100, 64, 0, 0).To4(), Mask: net.CIDRMask(10, 32)}

// blkNormalize: one entry as a Cloudflare list accepts it ("" = drop it).
func blkNormalize(s string) string {
	var ip net.IP
	var n *net.IPNet
	if strings.Contains(s, "/") {
		var err error
		if ip, n, err = net.ParseCIDR(s); err != nil {
			return ""
		}
	} else if ip = net.ParseIP(s); ip == nil {
		return ""
	}
	if ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast() || ip.IsUnspecified() || cgnat.Contains(ip) {
		return ""
	}
	if v4 := ip.To4(); v4 != nil {
		if n == nil {
			return v4.String()
		}
		ones, _ := n.Mask.Size()
		if ones < 8 { // Cloudflare lists take /8 … /32
			return ""
		}
		if ones == 32 {
			return v4.String()
		}
		return n.String()
	}
	// IPv6: /12 … /64 (anything longer widens to its /64)
	ones := 128
	if n != nil {
		ones, _ = n.Mask.Size()
	}
	if ones < 12 {
		return ""
	}
	if ones > 64 {
		ones = 64
	}
	return (&net.IPNet{IP: ip.Mask(net.CIDRMask(ones, 128)), Mask: net.CIDRMask(ones, 128)}).String()
}

// parseBlocklist: plain lists (one per line, # / ; comments) and JSON lines (Spamhaus) alike.
func parseBlocklist(r io.Reader) []string {
	var out []string
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for sc.Scan() {
		line := sc.Text()
		if i := strings.IndexAny(line, "#;"); i >= 0 && !strings.HasPrefix(strings.TrimSpace(line), "{") {
			line = line[:i]
		}
		if m := reBlkAddr.FindString(line); m != "" {
			if x := blkNormalize(m); x != "" {
				out = append(out, x)
			}
		}
	}
	return out
}

// checkBlocklistURLs: the subscription list from the settings form.
func checkBlocklistURLs(raw string) (string, error) {
	var keep []string
	for _, l := range strings.Split(raw, "\n") {
		l = strings.TrimSpace(l)
		if l == "" {
			continue
		}
		u, err := url.Parse(l)
		if err != nil || u.Scheme != "https" || u.Host == "" || blockedHost(u.Hostname()) || privateHost(u.Hostname()) {
			return "", fmt.Errorf("차단 목록 주소 %q 는 https:// 로 시작하는 공개 주소여야 합니다", l)
		}
		if !contains(keep, l) {
			keep = append(keep, l)
		}
	}
	if len(keep) > 10 {
		return "", errors.New("차단 목록은 10개까지 구독할 수 있습니다")
	}
	return strings.Join(keep, "\n"), nil
}

var blkHTTP = guardedClient(30*time.Second, true) // public addresses only (safehttp.go)

// refreshBlocklists downloads every subscribed list; a list that fails keeps its last items.
func (a *App) refreshBlocklists(ctx context.Context) {
	st := a.store.Snapshot().Settings
	a.blk.mu.Lock()
	if a.blk.running {
		a.blk.mu.Unlock()
		return
	}
	a.blk.running = true
	prev := map[string][]string{}
	for _, s := range a.blk.Sources {
		prev[s.URL] = nil
	}
	a.blk.mu.Unlock()
	defer func() { a.blk.mu.Lock(); a.blk.running = false; a.blk.mu.Unlock() }()
	if !st.CfBlockSubs {
		a.blk.mu.Lock()
		a.blk.items, a.blk.hash, a.blk.Sources = nil, "", nil
		a.blk.mu.Unlock()
		return
	}
	seen := map[string]bool{}
	var all []string
	var sources []blkSource
	for _, u := range strings.Split(st.CfBlockSubURLs, "\n") {
		u = strings.TrimSpace(u)
		if u == "" {
			continue
		}
		src := blkSource{URL: u}
		items, err := fetchBlocklist(ctx, u)
		if err != nil {
			src.Err = oneLine(err.Error())
			a.logEvent("security", "warn", "blocklist.fail", u, "차단 목록을 받지 못했습니다: "+src.Err, nil)
		}
		// the Cloudflare list holds csListMax entries; keep a margin for CrowdSec duplicates and
		// no more — a huge (or hostile) list must not grow memory without bound
		for _, x := range items {
			if len(all) >= blkKeepMax {
				src.Cut++
				continue
			}
			if !seen[x] {
				seen[x] = true
				all = append(all, x)
			}
		}
		src.Count = len(items)
		sources = append(sources, src)
	}
	sort.Strings(all)
	sum := sha256.Sum256([]byte(strings.Join(all, "\n")))
	h := hex.EncodeToString(sum[:])
	a.blk.mu.Lock()
	changed := h != a.blk.hash
	a.blk.items, a.blk.hash, a.blk.Sources, a.blk.At = all, h, sources, time.Now().UnixMilli()
	a.blk.mu.Unlock()
	if changed {
		a.crowdsecSyncNow() // the shared Cloudflare list
	}
}

var fetchBlocklist = func(ctx context.Context, u string) ([]string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "Gilmok/"+version)
	resp, err := blkHTTP.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	return parseBlocklist(io.LimitReader(resp.Body, 8<<20)), nil
}

// blocklistItems: the current subscription entries (for the shared list).
func (a *App) blocklistItems() []string {
	a.blk.mu.Lock()
	defer a.blk.mu.Unlock()
	return append([]string(nil), a.blk.items...)
}

func (a *App) blocklistLoop() {
	time.Sleep(3 * time.Minute)
	for {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
		a.refreshBlocklists(ctx)
		cancel()
		time.Sleep(12 * time.Hour)
	}
}

// ---------------------------------------------------------------- API

func (a *App) getBlocklist(w http.ResponseWriter, r *http.Request) {
	a.blk.mu.Lock()
	out := map[string]any{"at": a.blk.At, "sources": a.blk.Sources, "total": len(a.blk.items), "presets": blocklistPresets, "limit": csListMax}
	a.blk.mu.Unlock()
	writeJSON(w, 200, out)
}

func (a *App) postBlocklistRefresh(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Minute)
	defer cancel()
	a.refreshBlocklists(ctx)
	a.getBlocklist(w, r)
}
