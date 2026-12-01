package main

// Notifications: Gilmok's events (logdb Event) sent to Discord, Slack, Telegram or a webhook.
//
// Every event passes LogDB.Event; the hook maps it to a catalogue key (notifyKey). Each channel
// subscribes to keys. Failures go out at once; frequent warnings (login failures, WAF blocks,
// bans) are counted and sent as one message every 10 minutes. A channel that gets too many
// immediate messages in a minute has the rest folded into the next batch.
//
// The webhook URL / bot token are secrets: kept in Data.Notify (not Settings), never sent back to
// the UI (only a hint), left out of the settings export, masked in the audit log (field names
// secretUrl / botToken).

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
)

type NotifyChannel struct {
	ID        string   `json:"id"`
	Name      string   `json:"name"`
	Kind      string   `json:"kind"`                // discord | slack | telegram | webhook
	SecretURL string   `json:"secretUrl,omitempty"` // discord / slack / webhook — never sent to the UI
	BotToken  string   `json:"botToken,omitempty"`  // telegram — never sent to the UI
	ChatID    string   `json:"chatId,omitempty"`    // telegram
	Events    []string `json:"events"`
	Enabled   bool     `json:"enabled"`
}

type NotifyConf struct {
	Channels []NotifyChannel `json:"channels"`
}

type notifyKind struct {
	Key      string `json:"key"`
	Severity string `json:"severity"` // error | warning | info
	Batched  bool   `json:"batched"`
	Title    string `json:"title"`
	TitleEn  string `json:"-"`
}

var notifyCatalogue = []notifyKind{
	{"apply.failed", "error", false, "적용 실패", "Apply failed"},
	{"service.down", "error", false, "서비스 응답 없음", "Service down"},
	{"service.up", "info", false, "서비스 복구", "Service back up"},
	{"cert.expiring", "warning", false, "인증서 만료 임박", "Certificate expiring"},
	{"ddns.failed", "error", false, "DDNS 실패", "DDNS failed"},
	{"ddns.recovered", "info", false, "DDNS 복구", "DDNS recovered"},
	{"disk.low", "warning", false, "디스크 여유 부족", "Disk space low"},
	{"disk.critical", "error", false, "디스크 여유 매우 부족", "Disk space critical"},
	{"disk.recovered", "info", false, "디스크 여유 정상", "Disk space back to normal"},
	{"logs.broken", "error", false, "요청 로그 수집 끊김", "Request log collection broken"},
	{"update.available", "info", false, "새 이미지", "New image available"},
	{"update.done", "info", false, "자동 업데이트 완료", "Automatic update done"},
	{"update.failed", "error", false, "자동 업데이트 실패", "Automatic update failed"},
	{"stack.failed", "error", false, "관리형 컨테이너 작업 실패", "Managed container task failed"},
	{"backup.failed", "error", false, "예약 백업 실패", "Scheduled backup failed"},
	{"blocklist.failed", "warning", false, "차단 목록 갱신 실패", "Blocklist update failed"},
	{"login.locked", "error", false, "로그인 잠금", "Login locked"},
	{"login.failed", "warning", true, "로그인 실패", "Login failed"},
	{"waf.blocked", "warning", true, "WAF 차단", "WAF blocked"},
	{"ip.banned", "warning", true, "CrowdSec 차단", "CrowdSec ban"},
}

func notifyKindOf(key string) *notifyKind {
	for i := range notifyCatalogue {
		if notifyCatalogue[i].Key == key {
			return &notifyCatalogue[i]
		}
	}
	return nil
}

// defaultNotifyEvents: what a new channel gets — failures, recoveries, logins locked.
func defaultNotifyEvents() []string {
	var out []string
	for _, k := range notifyCatalogue {
		if !k.Batched && k.Key != "update.available" && k.Key != "update.done" {
			out = append(out, k.Key)
		}
	}
	return out
}

// notifyKey maps an event to a catalogue key ("" = not notified).
func notifyKey(e Event) string {
	a, lvl := e.Action, e.Level
	bad := lvl == "error" || lvl == "critical"
	switch {
	case e.Cat == "audit" && strings.HasPrefix(a, "적용 (") && bad:
		return "apply.failed"
	case a == "service.down":
		return "service.down"
	case a == "service.up":
		return "service.up"
	case a == "cert.expiring":
		return "cert.expiring"
	case a == "ddns.fail":
		return "ddns.failed"
	case a == "ddns.recover":
		return "ddns.recovered"
	case a == "disk.level":
		switch lvl {
		case "info":
			return "disk.recovered"
		case "warn":
			return "disk.low"
		}
		return "disk.critical"
	case a == "caddy.logstream" || a == "logs.canary":
		if lvl == "info" {
			return ""
		}
		return "logs.broken"
	case a == "update.available":
		return "update.available"
	case a == "update.auto":
		if bad {
			return "update.failed"
		}
		return "update.done"
	case strings.HasPrefix(a, "stack.") && bad:
		return "stack.failed"
	case a == "backup.fail":
		return "backup.failed"
	case a == "blocklist.fail":
		return "blocklist.failed"
	case a == "auth.step.lock" || a == "authelia.ban" || (a == "auth.login.fail" && bad):
		return "login.locked"
	case a == "auth.login.fail" || a == "authelia.login.fail":
		return "login.failed"
	case a == "waf.block":
		return "waf.blocked"
	case a == "crowdsec.ban":
		return "ip.banned"
	}
	return ""
}

// ---------------------------------------------------------------- dispatcher

type notifyBatch struct {
	n        int
	examples []string
	first    time.Time
}

type notifyStat struct {
	LastOK  int64  `json:"lastOk,omitempty"`
	LastErr string `json:"lastErr,omitempty"`
	ErrAt   int64  `json:"errAt,omitempty"`
	Sent    int    `json:"sent"`
}

type notifier struct {
	app     *App
	ch      chan Event
	mu      sync.Mutex
	batch   map[string]map[string]*notifyBatch // channel id → key → batch
	recent  map[string][]time.Time             // channel id → immediate sends in the last minute
	stats   map[string]*notifyStat
	certDay map[string]string // cert fqdn → day it was notified
	client  *http.Client
}

func newNotifier(a *App) *notifier {
	return &notifier{app: a, ch: make(chan Event, 512), batch: map[string]map[string]*notifyBatch{}, recent: map[string][]time.Time{}, stats: map[string]*notifyStat{}, certDay: map[string]string{},
		client: guardedClient(10*time.Second, false)} // LAN webhooks are fine, metadata / link-local never (safehttp.go)
}

// push: called for every event (never blocks; a full queue drops — the event is in the log DB anyway)
func (n *notifier) push(e Event) {
	if n == nil || notifyKey(e) == "" {
		return
	}
	select {
	case n.ch <- e:
	default:
	}
}

func (a *App) notifyLoop(ctx context.Context) {
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	certT := time.NewTicker(time.Hour)
	defer certT.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case e := <-a.ntf.ch:
			a.ntf.handle(e)
		case <-t.C:
			a.ntf.flush(false)
		case <-certT.C:
			a.ntf.checkCerts()
		}
	}
}

func (n *notifier) channels() []NotifyChannel {
	var out []NotifyChannel
	n.app.store.Read(func(d *Data) {
		if d.Notify != nil {
			out = append(out, d.Notify.Channels...)
		}
	})
	return out
}

// handle: one event → every subscribed channel, now or into the batch
func (n *notifier) handle(e Event) {
	key := notifyKey(e)
	k := notifyKindOf(key)
	if k == nil {
		return
	}
	text := e.Msg
	if e.Target != "" && !strings.Contains(text, e.Target) {
		text = e.Target + " — " + text
	}
	now := time.Now()
	for _, c := range n.channels() {
		if !c.Enabled || !contains(c.Events, key) {
			continue
		}
		n.mu.Lock()
		// keep the last minute of immediate sends; past 10 the rest wait for the batch
		rs := n.recent[c.ID][:0]
		for _, t := range n.recent[c.ID] {
			if now.Sub(t) < time.Minute {
				rs = append(rs, t)
			}
		}
		n.recent[c.ID] = rs
		later := k.Batched || len(rs) >= 10
		if later {
			if n.batch[c.ID] == nil {
				n.batch[c.ID] = map[string]*notifyBatch{}
			}
			b := n.batch[c.ID][key]
			if b == nil {
				b = &notifyBatch{first: now}
				n.batch[c.ID][key] = b
			}
			b.n++
			if len(b.examples) < 3 {
				b.examples = append(b.examples, truncate(text, 160))
			}
			n.mu.Unlock()
			continue
		}
		n.recent[c.ID] = append(n.recent[c.ID], now)
		n.mu.Unlock()
		n.send(c, k, text)
	}
}

// flush sends the batches older than 10 minutes (all of them with force)
func (n *notifier) flush(force bool) {
	type out struct {
		c    NotifyChannel
		k    *notifyKind
		text string
	}
	var todo []out
	chs := map[string]NotifyChannel{}
	for _, c := range n.channels() {
		chs[c.ID] = c
	}
	n.mu.Lock()
	for id, m := range n.batch {
		c, ok := chs[id]
		if !ok || !c.Enabled {
			delete(n.batch, id)
			continue
		}
		for key, b := range m {
			if !force && time.Since(b.first) < 10*time.Minute {
				continue
			}
			k := notifyKindOf(key)
			lines := []string{n.app.tr(fmt.Sprintf("최근 %d분 동안 %d건", max(1, int(time.Since(b.first).Minutes())), b.n))}
			for _, x := range b.examples {
				lines = append(lines, "· "+x)
			}
			if b.n > len(b.examples) {
				lines = append(lines, "…")
			}
			todo = append(todo, out{c, k, strings.Join(lines, "\n")})
			delete(m, key)
		}
	}
	n.mu.Unlock()
	for _, x := range todo {
		n.send(x.c, x.k, x.text)
	}
}

// checkCerts: a certificate with less than 14 days left (not one Caddy renews itself on its own CA),
// once a day per certificate
func (n *notifier) checkCerts() {
	m := n.app.mon
	if m == nil {
		return
	}
	m.mu.Lock()
	certs := append([]CertInfo(nil), m.certs...)
	m.mu.Unlock()
	day := time.Now().Format("2006-01-02")
	for _, c := range certs {
		if c.Err != "" || c.Internal || c.Days >= 14 || c.NotAfter.IsZero() {
			continue
		}
		n.mu.Lock()
		done := n.certDay[c.FQDN] == day
		n.certDay[c.FQDN] = day
		n.mu.Unlock()
		if !done {
			n.app.logEvent("system", "warn", "cert.expiring", c.FQDN, fmt.Sprintf("인증서가 %d일 뒤 만료됩니다 (%s) — Caddy가 자동 갱신하지 못하고 있습니다", c.Days, c.NotAfter.Format("2006-01-02")), nil)
		}
	}
}

func (a *App) tr(s string) string { return s } // messages are Korean; titles have English (notifyTitle)

func (n *notifier) title(k *notifyKind) string {
	lang := ""
	var label string
	n.app.store.Read(func(d *Data) {
		lang = d.Settings.Lang
		label = d.Settings.Domain
		if h := strings.TrimSpace(d.Settings.TopoHostName); h != "" {
			label = h
		}
	})
	t := k.Title
	if lang == "en" {
		t = k.TitleEn
	}
	mark := map[string]string{"error": "🔴", "warning": "🟠", "info": "🟢"}[k.Severity]
	if label != "" {
		return fmt.Sprintf("%s [Gilmok · %s] %s", mark, label, t)
	}
	return fmt.Sprintf("%s [Gilmok] %s", mark, t)
}

func (n *notifier) send(c NotifyChannel, k *notifyKind, text string) {
	err := n.deliver(context.Background(), c, k, n.title(k), text)
	n.mu.Lock()
	st := n.stats[c.ID]
	if st == nil {
		st = &notifyStat{}
		n.stats[c.ID] = st
	}
	if err != nil {
		st.LastErr, st.ErrAt = truncate(err.Error(), 200), time.Now().UnixMilli()
	} else {
		st.LastOK, st.Sent = time.Now().UnixMilli(), st.Sent+1
	}
	n.mu.Unlock()
	if err != nil {
		// recorded, never notified (notify.* is outside the catalogue)
		n.app.logEvent("system", "warn", "notify.fail", c.Name, "알림을 보내지 못했습니다: "+truncate(err.Error(), 200), nil)
	}
}

// deliver: one message to one channel (the secret is used here only, never logged)
func (n *notifier) deliver(ctx context.Context, c NotifyChannel, k *notifyKind, title, text string) error {
	var target string
	var body any
	switch c.Kind {
	case "discord":
		target, body = c.SecretURL, map[string]any{"content": truncate(title+"\n"+text, 1900), "allowed_mentions": map[string]any{"parse": []string{}}}
	case "slack":
		target, body = c.SecretURL, map[string]any{"text": truncate(title+"\n"+text, 3500)}
	case "telegram":
		target = "https://api.telegram.org/bot" + c.BotToken + "/sendMessage"
		body = map[string]any{"chat_id": c.ChatID, "text": truncate(title+"\n"+text, 3500), "disable_web_page_preview": true}
	case "webhook":
		target = c.SecretURL
		sev := "info"
		if k != nil {
			sev = k.Severity
		}
		key := ""
		if k != nil {
			key = k.Key
		}
		body = map[string]any{"source": "gilmok", "event": key, "severity": sev, "title": title, "message": text, "time": time.Now().UTC().Format(time.RFC3339)}
	default:
		return errors.New("알 수 없는 채널 종류")
	}
	b, _ := json.Marshal(body)
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	var last error
	for try := 0; try < 2; try++ {
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, target, bytes.NewReader(b))
		if err != nil {
			return errors.New("주소가 올바르지 않습니다")
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("User-Agent", "Gilmok/"+version)
		resp, err := n.client.Do(req)
		if err != nil {
			last = errors.New(scrubSecret(oneLine(err.Error()), c))
			continue
		}
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 300))
		resp.Body.Close()
		if resp.StatusCode < 300 {
			return nil
		}
		last = fmt.Errorf("HTTP %d %s", resp.StatusCode, scrubSecret(oneLine(string(msg)), c))
		if resp.StatusCode < 500 && resp.StatusCode != 429 {
			break // the request itself is wrong: retrying will not help
		}
	}
	return last
}

// scrubSecret keeps a token / URL out of an error text (Go's errors quote the URL)
func scrubSecret(s string, c NotifyChannel) string {
	for _, x := range []string{c.SecretURL, c.BotToken} {
		if x != "" {
			s = strings.ReplaceAll(s, x, "***")
		}
	}
	return s
}

// ---------------------------------------------------------------- validation · API

var (
	reTGToken = regexp.MustCompile(`^[0-9]{5,15}:[A-Za-z0-9_-]{30,64}$`)
	reTGChat  = regexp.MustCompile(`^(-?[0-9]{3,20}|@[A-Za-z0-9_]{5,32})$`)
)

func checkNotifyChannel(c *NotifyChannel) error {
	c.Name = strings.TrimSpace(c.Name)
	if c.Name == "" || len([]rune(c.Name)) > 40 {
		return errors.New("채널 이름을 적으세요 (40자까지)")
	}
	var evs []string
	for _, e := range c.Events {
		if notifyKindOf(e) != nil && !contains(evs, e) {
			evs = append(evs, e)
		}
	}
	sort.Strings(evs)
	c.Events = evs
	switch c.Kind {
	case "discord":
		c.BotToken, c.ChatID = "", ""
		u, err := url.Parse(c.SecretURL)
		if err != nil || u.Scheme != "https" || (u.Host != "discord.com" && u.Host != "discordapp.com" && !strings.HasSuffix(u.Host, ".discord.com")) || !strings.HasPrefix(u.Path, "/api/webhooks/") {
			return errors.New("Discord 웹훅 주소가 아닙니다 (https://discord.com/api/webhooks/…)")
		}
	case "slack":
		c.BotToken, c.ChatID = "", ""
		u, err := url.Parse(c.SecretURL)
		if err != nil || u.Scheme != "https" || u.Host != "hooks.slack.com" {
			return errors.New("Slack 웹훅 주소가 아닙니다 (https://hooks.slack.com/…)")
		}
	case "telegram":
		c.SecretURL = ""
		if !reTGToken.MatchString(c.BotToken) {
			return errors.New("텔레그램 봇 토큰 형식이 아닙니다 (BotFather가 준 123456:ABC… 값)")
		}
		if !reTGChat.MatchString(c.ChatID) {
			return errors.New("텔레그램 채팅 ID를 적으세요 (숫자 또는 @채널이름)")
		}
	case "webhook":
		c.BotToken, c.ChatID = "", ""
		if c.SecretURL == "" {
			return errors.New("웹훅 주소를 적으세요")
		}
		if err := checkServiceURL("웹훅 주소", c.SecretURL); err != nil {
			return err
		}
	default:
		return errors.New("채널 종류는 Discord · Slack · Telegram · 웹훅 중 하나입니다")
	}
	return nil
}

type notifyChannelView struct {
	ID      string      `json:"id"`
	Name    string      `json:"name"`
	Kind    string      `json:"kind"`
	Hint    string      `json:"hint"` // where it goes, without the secret part
	ChatID  string      `json:"chatId,omitempty"`
	Events  []string    `json:"events"`
	Enabled bool        `json:"enabled"`
	Stat    *notifyStat `json:"stat,omitempty"`
}

func notifyHint(c NotifyChannel) string {
	switch c.Kind {
	case "telegram":
		return "Telegram · " + c.ChatID
	default:
		if u, err := url.Parse(c.SecretURL); err == nil && u.Host != "" {
			return u.Scheme + "://" + u.Host + "/…"
		}
	}
	return ""
}

func (a *App) getNotify(w http.ResponseWriter, r *http.Request) {
	out := []notifyChannelView{}
	for _, c := range a.ntf.channels() {
		v := notifyChannelView{ID: c.ID, Name: c.Name, Kind: c.Kind, Hint: notifyHint(c), ChatID: c.ChatID, Events: c.Events, Enabled: c.Enabled}
		a.ntf.mu.Lock()
		if s := a.ntf.stats[c.ID]; s != nil {
			cp := *s
			v.Stat = &cp
		}
		a.ntf.mu.Unlock()
		out = append(out, v)
	}
	cat := make([]map[string]any, 0, len(notifyCatalogue))
	for _, k := range notifyCatalogue {
		cat = append(cat, map[string]any{"key": k.Key, "severity": k.Severity, "batched": k.Batched, "title": k.Title})
	}
	writeJSON(w, 200, map[string]any{"channels": out, "catalogue": cat, "defaults": defaultNotifyEvents()})
}

// POST /api/notify/channels (new) · PUT /api/notify/channels/{id} (a blank secret keeps the old one)
func (a *App) saveNotifyChannel(w http.ResponseWriter, r *http.Request) {
	var in NotifyChannel
	if err := readJSON(r, &in); err != nil {
		fail(w, 400, err)
		return
	}
	id := r.PathValue("id")
	err := a.store.Update(func(d *Data) error {
		if d.Notify == nil {
			d.Notify = &NotifyConf{}
		}
		if id == "" {
			if len(d.Notify.Channels) >= 10 {
				return errors.New("알림 채널은 10개까지입니다")
			}
			in.ID = newID()
			if err := checkNotifyChannel(&in); err != nil {
				return err
			}
			d.Notify.Channels = append(d.Notify.Channels, in)
			return nil
		}
		for i := range d.Notify.Channels {
			c := &d.Notify.Channels[i]
			if c.ID != id {
				continue
			}
			if in.SecretURL == "" && in.Kind == c.Kind {
				in.SecretURL = c.SecretURL
			}
			if in.BotToken == "" && in.Kind == c.Kind {
				in.BotToken = c.BotToken
			}
			in.ID = id
			if err := checkNotifyChannel(&in); err != nil {
				return err
			}
			*c = in
			return nil
		}
		return errors.New("채널이 없습니다")
	})
	if err != nil {
		fail(w, 400, err)
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "id": in.ID})
}

func (a *App) deleteNotifyChannel(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	_ = a.store.Update(func(d *Data) error {
		if d.Notify != nil {
			out := d.Notify.Channels[:0]
			for _, c := range d.Notify.Channels {
				if c.ID != id {
					out = append(out, c)
				}
			}
			d.Notify.Channels = out
		}
		return nil
	})
	writeJSON(w, 200, map[string]bool{"ok": true})
}

// POST /api/notify/test {id}: a test message now (the result is the delivery error, if any)
func (a *App) testNotifyChannel(w http.ResponseWriter, r *http.Request) {
	var in struct{ ID string }
	_ = readJSON(r, &in)
	for _, c := range a.ntf.channels() {
		if c.ID != in.ID {
			continue
		}
		k := &notifyKind{Key: "test", Severity: "info", Title: "알림 시험", TitleEn: "Test notification"}
		text := "길목 알림이 이 채널에 도착합니다. 받은 이벤트는 길목 설정 탭 › 알림에서 고릅니다."
		if err := a.ntf.deliver(r.Context(), c, k, a.ntf.title(k), text); err != nil {
			fail(w, 502, fmt.Errorf("보내지 못했습니다: %v", err))
			return
		}
		writeJSON(w, 200, map[string]bool{"ok": true})
		return
	}
	fail(w, 404, errors.New("채널이 없습니다"))
}
