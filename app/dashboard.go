package main

import (
	"context"
	"errors"
	"fmt"
	"math"
	"net/http"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Dashboard: user-defined widgets (add / edit / delete / reorder), stored in Data.Dashboard.

type Widget struct {
	ID         string   `json:"id"`
	Type       string   `json:"type"`  // stat | series | scatter | top | health | containers | certs | events
	Title      string   `json:"title"` //
	W          int      `json:"w"`     // grid columns 1..4
	H          int      `json:"h"`     // grid rows 1..3
	Metric     string   `json:"metric,omitempty"`
	Range      string   `json:"range,omitempty"` // 5m 15m 1h 6h 24h
	Host       string   `json:"host,omitempty"`  // "" = all sites
	Dim        string   `json:"dim,omitempty"`   // top: host | path | status | client | slow
	Limit      int      `json:"limit,omitempty"`
	Containers []string `json:"containers,omitempty"`
	Warn       float64  `json:"warn,omitempty"` // stat: threshold for the warning state (0 = none)
	View       string   `json:"view,omitempty"` // how a panel draws its data: health "" (tiles) | donut | bar; containers "" (list) | gauge | bar
	// display options: "size" s|m|l ("" = fit), "group" each (health ring: one per service), "c.<part>"
	// #rrggbb colors (health: up slow down; containers: cpu mem). Anything else is dropped.
	Opts map[string]string `json:"opts,omitempty"`
	// placement on the 24-column grid (G = 24). G = 0: an older layout of 4 columns (W 1..4, H 1..3,
	// placed in order) — the UI converts it.
	X int `json:"x"`
	Y int `json:"y"`
	G int `json:"g,omitempty"`

	span time.Duration // the dashboard's range (live "last N" or the past From~To window) over the widget's own; not stored
	flt  *dashFilter   // the dashboard variables (filters); not stored
}

// dur: the time window a widget covers — the dashboard-wide range when one is chosen, else its own.
func (w Widget) dur() time.Duration {
	if w.span > 0 {
		return w.span
	}
	return ranges[w.Range]
}

// dashSpans: the whole-dashboard ranges of the live view; the past view takes From~To up to dashMaxWindow.
var dashSpans = map[string]time.Duration{"1m": time.Minute, "5m": 5 * time.Minute, "10m": 10 * time.Minute, "15m": 15 * time.Minute, "30m": 30 * time.Minute, "1h": time.Hour, "2h": 2 * time.Hour, "3h": 3 * time.Hour,
	"6h": 6 * time.Hour, "12h": 12 * time.Hour, "24h": 24 * time.Hour, "2d": 48 * time.Hour, "7d": 7 * 24 * time.Hour, "30d": 30 * 24 * time.Hour}

const dashMaxWindow = 31 * 24 * time.Hour

var (
	widgetTypes   = map[string]bool{"stat": true, "series": true, "scatter": true, "top": true, "health": true, "containers": true, "certs": true, "events": true, "map": true}
	statMetrics   = map[string]bool{"rpm": true, "requests": true, "err5xx": true, "err4xx": true, "avgMs": true, "p95Ms": true, "bytes": true, "waf": true, "csBans": true, "healthUp": true, "certDays": true}
	seriesMetrics = map[string]bool{"requests": true, "status": true, "latency": true, "bytes": true, "waf": true}
	topDims       = map[string]bool{"host": true, "path": true, "status": true, "client": true, "country": true, "slow": true}
	ranges        = map[string]time.Duration{"5m": 5 * time.Minute, "15m": 15 * time.Minute, "1h": time.Hour, "6h": 6 * time.Hour, "24h": 24 * time.Hour, "7d": 7 * 24 * time.Hour, "30d": 30 * 24 * time.Hour}
)

// defaultDashboard: the 24-column layout (one row ≈ 40 px).
func defaultDashboard() []Widget {
	g := func(w Widget, x, y, wi, he int) Widget { w.X, w.Y, w.W, w.H, w.G = x, y, wi, he, 24; return w }
	return []Widget{
		g(Widget{Type: "stat", Title: "분당 요청", Metric: "rpm", Range: "15m"}, 0, 0, 6, 4),
		g(Widget{Type: "stat", Title: "5xx 오류율", Metric: "err5xx", Range: "1h", Warn: 1}, 6, 0, 6, 4),
		g(Widget{Type: "stat", Title: "응답시간 p95", Metric: "p95Ms", Range: "15m", Warn: 1000}, 12, 0, 6, 4),
		g(Widget{Type: "stat", Title: "WAF 차단", Metric: "waf", Range: "24h"}, 18, 0, 6, 4),
		g(Widget{Type: "scatter", Title: "응답시간 분포", Range: "15m"}, 0, 4, 14, 10),
		g(Widget{Type: "series", Title: "요청 추이 (상태코드별)", Metric: "status", Range: "1h"}, 14, 4, 10, 10),
		g(Widget{Type: "health", Title: "서비스 상태"}, 0, 14, 12, 8),
		g(Widget{Type: "map", Title: "접속 지역", Range: "1h"}, 12, 14, 12, 12),
		g(Widget{Type: "series", Title: "응답시간 추이", Metric: "latency", Range: "1h"}, 0, 22, 12, 8),
		g(Widget{Type: "top", Title: "많이 쓰는 사이트", Dim: "host", Range: "1h", Limit: 8}, 12, 26, 6, 8),
		g(Widget{Type: "containers", Title: "컨테이너 리소스"}, 18, 26, 6, 8),
		g(Widget{Type: "certs", Title: "인증서 만료"}, 0, 30, 6, 6),
		g(Widget{Type: "events", Title: "최근 이벤트"}, 6, 30, 6, 6),
	}
}

// widgetViews: the display styles a panel type offers ("" = the default one)
var widgetViews = map[string]map[string]bool{
	"health":     {"": true, "donut": true, "bar": true},
	"containers": {"": true, "gauge": true, "bar": true},
}

// widgetColorParts: the parts of a panel whose color can be chosen
var widgetColorParts = map[string]map[string]bool{
	"health":     {"up": true, "slow": true, "down": true},
	"containers": {"cpu": true, "mem": true},
}

var reHexColor = regexp.MustCompile(`^#[0-9a-fA-F]{6}$`)

func normalizeOpts(w *Widget) {
	var out map[string]string
	set := func(k, v string) {
		if out == nil {
			out = map[string]string{}
		}
		out[k] = v
	}
	for k, v := range w.Opts {
		switch {
		case k == "size" && widgetViews[w.Type] != nil && (v == "s" || v == "m" || v == "l"):
			set(k, v)
		case k == "group" && w.Type == "health" && v == "each":
			set(k, v)
		case strings.HasPrefix(k, "c.") && widgetColorParts[w.Type][k[2:]] && reHexColor.MatchString(v):
			set(k, strings.ToLower(v))
		}
	}
	w.Opts = out
}

func normalizeWidget(w *Widget) error {
	if !widgetTypes[w.Type] {
		return fmt.Errorf("알 수 없는 위젯 종류: %s", w.Type)
	}
	if w.ID == "" {
		w.ID = newID()
	}
	w.Title = strings.TrimSpace(w.Title)
	if len([]rune(w.Title)) > 40 {
		w.Title = string([]rune(w.Title)[:40])
	}
	if w.G == 24 {
		w.W = min(max(w.W, 2), 24)
		w.H = min(max(w.H, 2), 40)
		w.X = min(max(w.X, 0), 24-w.W)
		w.Y = min(max(w.Y, 0), 2000)
	} else { // an older 4-column layout (placed in order); the UI converts it
		w.G, w.X, w.Y = 0, 0, 0
		w.W = min(max(w.W, 1), 4)
		w.H = min(max(w.H, 1), 3)
	}
	if _, ok := ranges[w.Range]; !ok {
		w.Range = "1h"
	}
	if w.Type == "scatter" && ranges[w.Range] > time.Hour {
		w.Range = "1h"
	}
	switch w.Type {
	case "stat":
		if !statMetrics[w.Metric] {
			return errors.New("숫자 카드의 지표를 고르세요")
		}
	case "series":
		if !seriesMetrics[w.Metric] {
			return errors.New("추이 차트의 지표를 고르세요")
		}
	case "top":
		if !topDims[w.Dim] {
			w.Dim = "host"
		}
	}
	if !widgetViews[w.Type][w.View] {
		w.View = ""
	}
	normalizeOpts(w)
	if w.Limit <= 0 || w.Limit > 50 {
		w.Limit = 8
	}
	if len(w.Containers) > 30 {
		w.Containers = w.Containers[:30]
	}
	if w.Warn < 0 || math.IsNaN(w.Warn) {
		w.Warn = 0
	}
	w.Host = strings.ToLower(strings.TrimSpace(w.Host))
	return nil
}

func (a *App) getDashboard(w http.ResponseWriter, r *http.Request) {
	d := a.store.Snapshot()
	ws := d.Dashboard
	if ws == nil {
		ws = defaultDashboard()
		for i := range ws {
			_ = normalizeWidget(&ws[i])
		}
		_ = a.store.Update(func(x *Data) error {
			if x.Dashboard == nil {
				x.Dashboard = ws
			}
			ws = x.Dashboard
			return nil
		})
	}
	writeJSON(w, 200, map[string]any{"widgets": ws})
}

func (a *App) putDashboard(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Widgets []Widget `json:"widgets"`
		Reset   bool     `json:"reset"`
	}
	if err := readJSON(r, &in); err != nil {
		fail(w, 400, err)
		return
	}
	if in.Reset {
		// back to "no custom layout" (nil), so later changes to the default layout reach this install too
		_ = a.store.Update(func(x *Data) error { x.Dashboard = nil; return nil })
		writeJSON(w, 200, map[string]any{"widgets": defaultDashboard()})
		return
	}
	if len(in.Widgets) > 40 {
		fail(w, 400, errors.New("위젯은 40개까지 둘 수 있습니다"))
		return
	}
	seen := map[string]bool{}
	for i := range in.Widgets {
		if err := normalizeWidget(&in.Widgets[i]); err != nil {
			fail(w, 400, err)
			return
		}
		if seen[in.Widgets[i].ID] {
			in.Widgets[i].ID = newID()
		}
		seen[in.Widgets[i].ID] = true
	}
	if in.Widgets == nil {
		in.Widgets = []Widget{}
	}
	_ = a.store.Update(func(x *Data) error { x.Dashboard = in.Widgets; return nil })
	writeJSON(w, 200, map[string]any{"widgets": in.Widgets})
}

// ---------------------------------------------------------------- data

type seriesOut struct {
	Step   int64        `json:"step"` // seconds
	T      []int64      `json:"t"`
	Series []seriesLine `json:"series"`
	Unit   string       `json:"unit"`
}
type seriesLine struct {
	Key    string    `json:"key"`
	Name   string    `json:"name"`
	Values []float64 `json:"values"`
}

func (a *App) statData(wd Widget) map[string]any {
	rng := wd.dur()
	out := map[string]any{}
	_, ts, bs := a.mon.series(rng, wd.Host, 30)
	spark := make([]float64, len(bs))
	tot := a.mon.total(rng, wd.Host)
	val, unit := 0.0, ""
	switch wd.Metric {
	case "rpm":
		last := a.mon.total(time.Minute, wd.Host)
		val, unit = float64(last.N), "회/분"
		for i := range bs {
			spark[i] = float64(bs[i].N)
		}
	case "requests":
		val, unit = float64(tot.N), "회"
		for i := range bs {
			spark[i] = float64(bs[i].N)
		}
	case "err5xx", "err4xx":
		pick := func(b *Bucket) int {
			if wd.Metric == "err5xx" {
				return b.S5
			}
			return b.S4
		}
		if tot.N > 0 {
			val = math.Round(float64(pick(&tot))/float64(tot.N)*1000) / 10
		}
		unit = "%"
		for i := range bs {
			if bs[i].N > 0 {
				spark[i] = float64(pick(&bs[i])) / float64(bs[i].N) * 100
			}
		}
		out["count"] = pick(&tot)
	case "avgMs":
		val, unit = math.Round(tot.avg()), "ms"
		for i := range bs {
			spark[i] = bs[i].avg()
		}
	case "p95Ms":
		val, unit = tot.pct(0.95), "ms"
		for i := range bs {
			spark[i] = bs[i].pct(0.95)
		}
	case "bytes":
		val, unit = float64(tot.Bytes), "bytes"
		for i := range bs {
			spark[i] = float64(bs[i].Bytes)
		}
	case "waf":
		val, unit = float64(tot.Waf), "건"
		for i := range bs {
			spark[i] = float64(bs[i].Waf)
		}
	case "csBans":
		a.mon.mu.Lock()
		val, unit = float64(a.mon.csBans), "IP"
		if a.mon.csErr != "" {
			out["error"] = a.mon.csErr
		} else if csKey() == "" {
			out["error"] = "CrowdSec이 연결되지 않았습니다"
		}
		a.mon.mu.Unlock()
		spark = nil
	case "healthUp":
		cr := a.caddyRunState(context.Background()) // before the monitor lock: it may ask Docker
		a.mon.mu.Lock()
		up, n := 0, 0
		for _, h := range a.mon.health {
			n++
			if h.OK {
				up++
			}
		}
		a.mon.mu.Unlock()
		if cr.Down {
			up = 0 // Caddy stopped: no site is reachable, whatever the upstreams say
			out["caddyDown"] = true
		}
		val, unit = float64(up), fmt.Sprintf("/ %d", n)
		out["down"] = n - up
		spark = nil
	case "certDays":
		a.mon.mu.Lock()
		val, unit = -1, "일"
		for _, c := range a.mon.certs {
			if c.Err == "" && !c.Internal && (val < 0 || float64(c.Days) < val) {
				val = float64(c.Days)
				out["fqdn"] = c.FQDN
			}
		}
		a.mon.mu.Unlock()
		spark = nil
	}
	out["value"], out["unit"] = val, unit
	if spark != nil {
		out["spark"], out["t"] = spark, ts
	}
	return out
}

func (a *App) seriesData(wd Widget) seriesOut {
	step, ts, bs := a.mon.series(wd.dur(), wd.Host, 60)
	return buildSeries(wd.Metric, step, ts, bs)
}

func (a *App) scatterData(wd Widget) map[string]any {
	since := time.Now().Add(-wd.dur()).UnixMilli()
	rs := a.mon.recent(since)
	var list []ReqRec
	for _, r := range rs {
		if wd.Host == "" || r.Host == wd.Host {
			list = append(list, r)
		}
	}
	if len(list) > 6000 { // keep the newest
		list = list[len(list)-6000:]
	}
	out := scatterPoints(list)
	out["from"], out["to"] = since, time.Now().UnixMilli()
	return out
}

// scatterPoints: [t, ms, status, host index] per request + the hosts and "METHOD uri" (for the
// hover and the click detail of a dot).
func scatterPoints(list []ReqRec) map[string]any {
	pts := make([][4]float64, 0, len(list))
	reqs := make([]string, 0, len(list))
	who := make([][3]string, 0, len(list)) // ip, country, via
	hosts := []string{}
	hi := map[string]int{}
	for _, r := range list {
		i, ok := hi[r.Host]
		if !ok {
			i = len(hosts)
			hi[r.Host] = i
			hosts = append(hosts, r.Host)
		}
		pts = append(pts, [4]float64{float64(r.T), r.Ms, float64(r.Status), float64(i)})
		u := r.URI
		if len(u) > 120 {
			u = u[:120] + "…"
		}
		reqs = append(reqs, strings.TrimSpace(r.Method+" "+u))
		who = append(who, [3]string{r.IP, r.CC, r.Via})
	}
	return map[string]any{"points": pts, "hosts": hosts, "reqs": reqs, "who": who}
}

// statusClasses: "2,4" → [2 4] (the dashboard's status filter); nil = all.
func statusClasses(v string) []int {
	var out []int
	for _, p := range strings.Split(v, ",") {
		if n, err := strconv.Atoi(strings.TrimSpace(p)); err == nil && n >= 0 && n <= 5 { // 0 = every class hidden: nothing matches
			out = append(out, n)
		}
	}
	return out
}

type topRow struct {
	Key   string  `json:"key"`
	N     int     `json:"n"`
	AvgMs float64 `json:"avgMs"`
	Err   float64 `json:"errPct"`
}

func (a *App) topData(wd Widget) map[string]any {
	since := time.Now().Add(-wd.dur()).UnixMilli()
	out := topFrom(wd, a.mon.recent(since))
	if a.mon.ringSpan() < wd.dur() {
		out["partial"] = true
	}
	return out
}

// topFrom: a ranking over the given requests.
func topFrom(wd Widget, rs []ReqRec) map[string]any {
	if wd.Dim == "slow" {
		var list []ReqRec
		for _, r := range rs {
			if wd.Host == "" || r.Host == wd.Host {
				list = append(list, r)
			}
		}
		sort.Slice(list, func(i, j int) bool { return list[i].Ms > list[j].Ms })
		if len(list) > wd.Limit {
			list = list[:wd.Limit]
		}
		return map[string]any{"slow": list}
	}
	type acc struct {
		n, e int
		ms   float64
	}
	m := map[string]*acc{}
	for _, r := range rs {
		if wd.Host != "" && r.Host != wd.Host {
			continue
		}
		var k string
		switch wd.Dim {
		case "host":
			k = r.Host
		case "path":
			k = r.URI
			if i := strings.IndexByte(k, '?'); i >= 0 {
				k = k[:i]
			}
			if wd.Host == "" {
				k = r.Host + k
			}
		case "status":
			k = strconv.Itoa(r.Status)
		case "client":
			if r.IP == "" || r.Via == "hidden" {
				continue // Docker's gateway says nothing about the client
			}
			k = r.IP
		case "country":
			if r.CC == "" {
				continue
			}
			k = r.CC
		}
		x := m[k]
		if x == nil {
			x = &acc{}
			m[k] = x
		}
		x.n++
		x.ms += r.Ms
		if r.Status >= 500 {
			x.e++
		}
	}
	rows := make([]topRow, 0, len(m))
	for k, x := range m {
		rows = append(rows, topRow{Key: k, N: x.n, AvgMs: math.Round(x.ms / float64(x.n)), Err: math.Round(float64(x.e)/float64(x.n)*1000) / 10})
	}
	sort.Slice(rows, func(i, j int) bool {
		return rows[i].N > rows[j].N || rows[i].N == rows[j].N && rows[i].Key < rows[j].Key
	})
	if len(rows) > wd.Limit {
		rows = rows[:wd.Limit]
	}
	return map[string]any{"rows": rows}
}

// ---------------------------------------------------------------- map: where requests come from

// geoRow: requests from one country; Blocked = refused at the door (403 / 429: basic block, WAF,
// country block, rate limit).
type geoRow struct {
	CC      string    `json:"cc"`
	N       int       `json:"n"`
	Blocked int       `json:"blocked"`
	St      [4]int    `json:"st"`    // 2xx, 3xx, 4xx, 5xx
	IPs     int       `json:"ips"`   // distinct client addresses
	Hosts   []hostCnt `json:"hosts"` // the sites they asked for, most first (up to 3)
}

type hostCnt struct {
	Host string `json:"host"`
	N    int    `json:"n"`
}

func stIndex(s int) int { return min(max(s/100, 2), 5) - 2 }

// topHosts: the 3 sites a country used most.
func topHosts(m map[string]int) []hostCnt {
	out := make([]hostCnt, 0, len(m))
	for h, n := range m {
		out = append(out, hostCnt{h, n})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].N > out[j].N || out[i].N == out[j].N && out[i].Host < out[j].Host })
	if len(out) > 3 {
		out = out[:3]
	}
	return out
}

func blockedStatus(s int) bool { return s == 403 || s == 429 }

// mapData: countries plus how many requests had a usable client address at all ("via" counts), so
// the widget can say why the map is empty (Docker rewrites the address) instead of looking broken.
func (a *App) mapData(wd Widget) map[string]any {
	since := time.Now().Add(-wd.dur()).UnixMilli()
	out := mapFrom(wd, a.mon.recent(since))
	if a.mon.ringSpan() < wd.dur() {
		out["partial"] = true
	}
	return out
}

// mapFrom: countries (with refusals) and client sources over the given requests.
func mapFrom(wd Widget, recs []ReqRec) map[string]any {
	m := map[string]*geoRow{}
	hosts := map[string]map[string]int{}
	ips := map[string]map[string]bool{}
	via := map[string]int{}
	total := 0
	for _, r := range recs {
		if wd.Host != "" && r.Host != wd.Host {
			continue
		}
		total++
		via[r.Via]++
		if r.CC == "" {
			continue
		}
		x := m[r.CC]
		if x == nil {
			x = &geoRow{CC: r.CC}
			m[r.CC] = x
			hosts[r.CC], ips[r.CC] = map[string]int{}, map[string]bool{}
		}
		x.N++
		x.St[stIndex(r.Status)]++
		hosts[r.CC][r.Host]++
		ips[r.CC][r.IP] = true
		if blockedStatus(r.Status) {
			x.Blocked++
		}
	}
	rows := make([]geoRow, 0, len(m))
	for cc, x := range m {
		x.Hosts, x.IPs = topHosts(hosts[cc]), len(ips[cc])
		rows = append(rows, *x)
	}
	return mapOut(rows, via, total)
}

func mapOut(rows []geoRow, via map[string]int, total int) map[string]any {
	sort.Slice(rows, func(i, j int) bool { return rows[i].N > rows[j].N || rows[i].N == rows[j].N && rows[i].CC < rows[j].CC })
	if len(rows) > 200 {
		rows = rows[:200]
	}
	if via[""] > 0 { // lines from before the field existed
		via["unknown"] += via[""]
		delete(via, "")
	}
	return map[string]any{"countries": rows, "via": via, "total": total}
}

func (m *Monitor) ringSpan() time.Duration {
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.reqs) < reqRingCap {
		// not full yet → complete since it began collecting — which is this process's start, not
		// forever: after a restart the per-minute buckets (metrics.json) reach back further than
		// the ring, and the request-level panels must then read the log database instead
		// (a reconnecting log stream replays lines since the last one counted, so the oldest entry
		// can be older than the process — the ring is complete from whichever is earlier)
		if m.ringStart == 0 {
			return 365 * 24 * time.Hour
		}
		start := m.ringStart
		if len(m.reqs) > 0 && m.reqs[0].T < start {
			start = m.reqs[0].T
		}
		return time.Since(time.UnixMilli(start))
	}
	return time.Since(time.UnixMilli(m.reqs[m.pos].T))
}

func (a *App) healthData() map[string]any {
	a.mon.mu.Lock()
	defer a.mon.mu.Unlock()
	list := make([]HealthState, 0, len(a.mon.health))
	for _, h := range a.mon.health {
		c := *h
		c.History = append([]HealthPoint(nil), h.History...)
		list = append(list, c)
	}
	sort.Slice(list, func(i, j int) bool {
		if list[i].OK != list[j].OK {
			return !list[i].OK
		}
		return list[i].Sub < list[j].Sub
	})
	return map[string]any{"services": list, "caddy": a.caddyRunState(context.Background())}
}

func (a *App) containersData(wd Widget) map[string]any {
	st := a.store.Snapshot().Settings
	want := wd.Containers
	if len(want) == 0 {
		want = []string{st.CaddyContainer}
		if autheliaInDocker(st) {
			want = append(want, st.AutheliaCtr)
		}
		if crowdsecInDocker(st) {
			want = append(want, st.CrowdSecContainer)
		}
		if host, err := hostnameSelf(); err == nil {
			want = append(want, host)
		}
	}
	a.mon.mu.Lock()
	defer a.mon.mu.Unlock()
	type row struct {
		Name    string     `json:"name"`
		Running bool       `json:"running"`
		Last    *CtrPoint  `json:"last,omitempty"`
		History []CtrPoint `json:"history"`
	}
	var rows []row
	for _, n := range want {
		n = strings.TrimSpace(n)
		if n == "" {
			continue
		}
		h, ok := a.mon.ctr[n]
		if !ok {
			// self is listed by container name, hostname is the short id
			for k, v := range a.mon.ctr {
				if strings.HasPrefix(n, k) || strings.HasPrefix(k, n) && len(n) >= 12 {
					h, ok, n = v, true, k
					break
				}
			}
		}
		r := row{Name: n, Running: ok && len(h) > 0 && time.Since(time.UnixMilli(h[len(h)-1].T)) < 2*time.Minute}
		if len(h) > 0 {
			l := h[len(h)-1]
			r.Last = &l
			r.History = append([]CtrPoint(nil), h[max(0, len(h)-60):]...)
		}
		rows = append(rows, r)
	}
	all := make([]string, 0, len(a.mon.ctr))
	for k := range a.mon.ctr {
		all = append(all, k)
	}
	sort.Strings(all)
	return map[string]any{"containers": rows, "known": all, "collected": !a.mon.ctrAt.IsZero()}
}

var (
	selfMu      sync.Mutex
	selfName    string
	selfNameErr error
	selfFixed   bool      // a name was found (or set by a test) — never looked up again
	selfTried   time.Time // last failed lookup
)

// inContainer: Docker leaves /.dockerenv in every container.
var inContainer = func() bool { _, err := os.Stat("/.dockerenv"); return err == nil }

// hostnameSelf: this container's name. A found name is kept for the life of the process; a failed
// lookup inside a container is retried (at most every 30 s) — right after a host reboot the Docker
// socket may not answer yet, and caching that failure left e.g. the access check without the
// gateways of the container's other networks until the next restart.
func hostnameSelf() (string, error) {
	selfMu.Lock()
	defer selfMu.Unlock()
	if selfFixed || (selfNameErr != nil && (!inContainer() || time.Since(selfTried) < 30*time.Second)) {
		return selfName, selfNameErr
	}
	if v := env("GM_SELF_CONTAINER", ""); v != "" {
		selfName, selfNameErr, selfFixed = v, nil, true
		return selfName, nil
	}
	h, err := os.Hostname()
	if err != nil {
		selfNameErr, selfTried = err, time.Now()
		return "", err
	}
	ctx, cancel := withTimeout(5 * time.Second)
	defer cancel()
	out, err := docker(ctx, nil, nil, "inspect", "-f", "{{.Name}}", h)
	if err != nil {
		// not a container (Gilmok runs on the host), or the socket is not ready yet:
		// the CLI's error text is not a name
		selfName, selfNameErr, selfTried = "", err, time.Now()
		return "", err
	}
	selfName, selfNameErr, selfFixed = strings.TrimPrefix(strings.TrimSpace(out), "/"), nil, true
	return selfName, nil
}

// setSelfName: tests.
func setSelfName(n string) (restore func()) {
	selfMu.Lock()
	prev, prevErr, prevFixed := selfName, selfNameErr, selfFixed
	selfName, selfNameErr, selfFixed = n, nil, true
	selfMu.Unlock()
	return func() {
		selfMu.Lock()
		selfName, selfNameErr, selfFixed = prev, prevErr, prevFixed
		selfMu.Unlock()
	}
}

func (a *App) certsData() map[string]any {
	a.mon.mu.Lock()
	defer a.mon.mu.Unlock()
	return map[string]any{"certs": a.mon.certs, "checked": a.mon.certsAt}
}

type dashEvent struct {
	T    int64  `json:"t"`
	Kind string `json:"kind"` // waf | 5xx
	Text string `json:"text"`
	Sub  string `json:"sub,omitempty"`
}

func (a *App) eventsData(wd Widget) map[string]any {
	since := time.Now().Add(-24 * time.Hour).UnixMilli()
	var evs []dashEvent
	for _, r := range a.mon.recent(since) {
		if r.Status >= 500 {
			evs = append(evs, dashEvent{T: r.T, Kind: "5xx", Text: fmt.Sprintf("%d %s", r.Status, r.Host), Sub: r.Method + " " + r.URI})
		}
	}
	a.mon.mu.Lock()
	for _, w := range a.mon.waf {
		if w.Time.UnixMilli() >= since {
			evs = append(evs, dashEvent{T: w.Time.UnixMilli(), Kind: "waf", Text: "WAF 차단 · 규칙 " + w.RuleID, Sub: w.URI})
		}
	}
	a.mon.mu.Unlock()
	sort.Slice(evs, func(i, j int) bool { return evs[i].T > evs[j].T })
	if len(evs) > 30 {
		evs = evs[:30]
	}
	return map[string]any{"events": evs}
}

func (a *App) postDashData(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Widgets []Widget    `json:"widgets"`
		At      int64       `json:"at"`    // unix ms; 0 = live (older clients: the widgets' own ranges ending here)
		Range   string      `json:"range"` // live: one of dashSpans for every widget; "" = each widget's own
		From    int64       `json:"from"`  // past: unix ms window From~To (at most dashMaxWindow)
		To      int64       `json:"to"`
		Filters *dashFilter `json:"filters"` // dashboard variables
	}
	if err := readJSON(r, &in); err != nil {
		fail(w, 400, err)
		return
	}
	// one request cannot ask for unbounded work: as many panels as a layout may hold, and filter
	// lists of a sane size (each value is a SQL parameter)
	if len(in.Widgets) > 40 {
		fail(w, 400, errors.New("패널은 한 번에 40개까지입니다"))
		return
	}
	if f := in.Filters; f != nil && (len(f.Hosts) > 200 || len(f.Countries) > 300 || len(f.Vias) > 10 || len(f.Classes) > 10) {
		fail(w, 400, errors.New("필터 값이 너무 많습니다 (사이트 200 · 국가 300개까지)"))
		return
	}
	a.touchDashboard()
	data := map[string]any{}
	end := time.Now()
	if in.At > 0 && in.At < end.UnixMilli() {
		end = time.UnixMilli(in.At)
	}
	var span time.Duration
	if in.From > 0 || in.To > 0 {
		if in.From <= 0 || in.To <= in.From {
			fail(w, 400, errors.New("과거 보기: 시작이 끝보다 앞이어야 합니다"))
			return
		}
		if time.Duration(in.To-in.From)*time.Millisecond > dashMaxWindow {
			fail(w, 400, errors.New("과거 보기: 기간은 최대 31일입니다"))
			return
		}
		if in.To > end.UnixMilli() {
			in.To = end.UnixMilli()
		}
		if in.To <= in.From {
			fail(w, 400, errors.New("과거 보기: 시작이 미래입니다"))
			return
		}
		end, in.At = time.UnixMilli(in.To), in.To
		span = time.Duration(in.To-in.From) * time.Millisecond
	} else if in.Range != "" {
		d, ok := dashSpans[in.Range]
		if !ok {
			fail(w, 400, fmt.Errorf("알 수 없는 기간: %s", in.Range))
			return
		}
		span = d
	}
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	flt := in.Filters.prepare()
	memo := recMemo{}
	oneHost, justHost := flt.onlyOneHost()
	for _, wd := range in.Widgets {
		if normalizeWidget(&wd) != nil {
			continue
		}
		wd.span = span
		if flt != nil && reqBased(wd) {
			if justHost { // one site and nothing else: the cheap per-site buckets
				if wd.Host == "" {
					wd.Host = oneHost
				} else if wd.Host != oneHost {
					wd.flt = flt // the panel's own site is outside the filter: empty, honestly
				}
			} else {
				wd.flt = flt
			}
			if wd.flt != nil {
				data[wd.ID] = a.filteredData(ctx, wd, end, in.At == 0 && wd.dur() <= 24*time.Hour, memo)
				continue
			}
		}
		if in.At > 0 || wd.dur() > 24*time.Hour {
			switch wd.Type {
			case "stat":
				data[wd.ID] = a.dbStat(ctx, wd, end)
			case "series":
				data[wd.ID] = a.dbSeriesData(ctx, wd, end)
			case "scatter":
				data[wd.ID] = a.dbScatter(ctx, wd, end)
			case "top":
				data[wd.ID] = a.dbTop(ctx, wd, end)
			case "map":
				data[wd.ID] = a.dbMap(ctx, wd, end)
			case "events":
				data[wd.ID] = a.dbEvents(ctx, end)
			default:
				if in.At > 0 {
					data[wd.ID] = map[string]any{"liveOnly": true}
					continue
				}
			}
			if _, done := data[wd.ID]; done {
				continue
			}
		}
		switch wd.Type {
		case "stat":
			data[wd.ID] = a.statData(wd)
		case "series":
			data[wd.ID] = a.seriesData(wd)
		case "scatter", "top", "map":
			// request-level panels: from memory when the ring covers the range, else from the log
			// database (after a restart the ring starts empty while the charts' buckets do not)
			if a.ldb != nil && a.mon.ringSpan() < wd.dur() {
				switch wd.Type {
				case "scatter":
					data[wd.ID] = a.dbScatter(ctx, wd, end)
				case "top":
					data[wd.ID] = a.dbTop(ctx, wd, end)
				default:
					data[wd.ID] = a.dbMap(ctx, wd, end)
				}
				continue
			}
			switch wd.Type {
			case "scatter":
				data[wd.ID] = a.scatterData(wd)
			case "top":
				data[wd.ID] = a.topData(wd)
			default:
				data[wd.ID] = a.mapData(wd)
			}
		case "health":
			data[wd.ID] = a.healthData()
		case "containers":
			data[wd.ID] = a.containersData(wd)
		case "certs":
			data[wd.ID] = a.certsData()
		case "events":
			data[wd.ID] = a.eventsData(wd)
		}
	}
	a.mon.mu.Lock()
	stream := map[string]any{"ok": a.mon.streamOK, "error": a.mon.streamErr, "lines": a.mon.lines}
	if a.mon.lastTs > 0 {
		stream["lastTs"] = a.mon.lastTs
	}
	a.mon.mu.Unlock()
	if c := a.canaryView(); c != nil {
		stream["canary"] = c
	}
	writeJSON(w, 200, map[string]any{"now": time.Now().UnixMilli(), "stream": stream, "data": data})
}

// getDashRequests: drill-down for a scatter selection (time × response-time box).
func (a *App) getDashRequests(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	f := func(k string, def float64) float64 {
		v, err := strconv.ParseFloat(q.Get(k), 64)
		if err != nil {
			return def
		}
		return v
	}
	// times are integers (unix ms): parse them as such — float64(MaxInt64) converts back to MinInt64
	ms := func(k string, def int64) int64 {
		v, err := strconv.ParseInt(q.Get(k), 10, 64)
		if err != nil {
			return def
		}
		return v
	}
	from, to := ms("from", 0), ms("to", time.Now().UnixMilli()+60_000)
	lo, hi := f("min", 0), f("max", math.MaxFloat64)
	host := strings.ToLower(q.Get("host"))
	classes := statusClasses(q.Get("st"))
	split := func(k string) []string {
		var out []string
		for _, x := range strings.Split(q.Get(k), ",") {
			if x = strings.TrimSpace(x); x != "" {
				out = append(out, x)
			}
		}
		return out
	}
	hs, ccs, vias := split("hosts"), split("cc"), split("via")
	if len(hs) > 200 || len(ccs) > 300 || len(vias) > 10 {
		fail(w, 400, errors.New("필터 값이 너무 많습니다 (사이트 200 · 국가 300개까지)"))
		return
	}
	vf := (&dashFilter{Hosts: hs, Countries: ccs, Vias: vias}).prepare()
	keep := func(status int) bool {
		if len(classes) == 0 {
			return true
		}
		for _, c := range classes {
			if status/100 == c {
				return true
			}
		}
		return false
	}
	if a.mon.ringSpan() < time.Since(time.UnixMilli(from)) || q.Get("db") == "1" {
		ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
		defer cancel()
		rows, err := a.ldb.QueryRequests(ctx, ReqQuery{From: from, To: to, Host: host, Classes: classes, Filter: vf, MinMs: lo, MaxMs: func() float64 {
			if hi > 1e11 {
				return 0
			}
			return hi
		}(), Limit: 300, SlowFirst: true})
		if err != nil {
			fail(w, 500, err)
			return
		}
		list := make([]ReqRec, 0, len(rows))
		for _, x := range rows {
			list = append(list, x.ReqRec)
		}
		writeJSON(w, 200, map[string]any{"total": len(list), "requests": list, "db": true})
		return
	}
	var out []ReqRec
	for _, x := range a.mon.recent(from) {
		if x.T <= to && x.Ms >= lo && x.Ms <= hi && (host == "" || x.Host == host) && keep(x.Status) && vf.match(x) {
			out = append(out, x)
		}
	}
	total := len(out)
	sort.Slice(out, func(i, j int) bool { return out[i].Ms > out[j].Ms })
	if len(out) > 300 {
		out = out[:300]
	}
	if out == nil {
		out = []ReqRec{}
	}
	writeJSON(w, 200, map[string]any{"total": total, "requests": out})
}

// getHealth: latest upstream probe per service (probed every 60 s, 30 s while the dashboard is open).
func (a *App) getHealth(w http.ResponseWriter, r *http.Request) {
	type hs struct {
		OK      bool    `json:"ok"`
		Ms      float64 `json:"ms"`
		Err     string  `json:"err,omitempty"`
		Checked int64   `json:"checked"`
		Recent  []bool  `json:"recent"`
	}
	out := map[string]hs{}
	a.mon.mu.Lock()
	empty := len(a.mon.health) == 0
	a.mon.mu.Unlock()
	if empty {
		a.probeHealth() // first call after a restart: answer with real results (dial timeout 3 s)
	}
	a.mon.mu.Lock()
	for id, h := range a.mon.health {
		x := hs{OK: h.OK, Ms: h.Ms, Err: h.Err}
		if n := len(h.History); n > 0 {
			x.Checked = h.History[n-1].T
			for _, p := range h.History[max(0, n-10):] {
				x.Recent = append(x.Recent, p.OK)
			}
		}
		out[id] = x
	}
	a.mon.mu.Unlock()
	writeJSON(w, 200, map[string]any{"services": out, "caddy": a.caddyRunState(r.Context())})
}
