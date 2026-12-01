package main

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
)

// BLK-01: entries a Cloudflare list accepts — never private / Tailscale / too-broad ranges
func TestBlocklistNormalize(t *testing.T) {
	cases := map[string]string{
		"203.0.113.7":     "203.0.113.7",
		"203.0.113.7/32":  "203.0.113.7",
		"198.51.100.0/24": "198.51.100.0/24",
		"1.0.0.0/7":       "",
		"10.1.2.3":        "",
		"192.168.0.0/16":  "",
		"100.100.1.2":     "", // Tailscale / CGNAT
		"127.0.0.1":       "",
		"0.0.0.0/8":       "",
		"224.0.0.1":       "",
		"2001:db8::1":     "2001:db8::/64",
		"2a00:1450::/32":  "2a00:1450::/32",
		"2000::/3":        "",
		"fe80::1":         "",
		"not an address":  "",
		"203.0.113.300":   "",
	}
	for in, want := range cases {
		if got := blkNormalize(in); got != want {
			t.Errorf("BLK-01 %q → %q, want %q", in, got, want)
		}
	}
	list := `# FireHOL style
; comment
1.10.16.0/20
10.0.0.0/8
198.51.100.9 ; SBL123
{"cidr":"203.0.113.0/24","sblid":"SBL1","rir":"apnic"}
{"type":"metadata","timestamp":1700000000}
2001:db8:1::/48
`
	got := strings.Join(parseBlocklist(strings.NewReader(list)), ",")
	if got != "1.10.16.0/20,198.51.100.9,203.0.113.0/24,2001:db8:1::/48" {
		t.Errorf("BLK-01 parse: %s", got)
	}
}

// BLK-02: subscription URLs are validated; turning it on needs at least one
func TestBlocklistSettings(t *testing.T) {
	for _, bad := range []string{"http://example.com/list.txt", "https://127.0.0.1/x", "https://192.168.1.10/x", "ftp://example.com/x", "https://169.254.169.254/latest"} {
		if _, err := checkBlocklistURLs(bad); err == nil {
			t.Errorf("BLK-02 accepted %q", bad)
		}
	}
	u, err := checkBlocklistURLs(" https://www.spamhaus.org/drop/drop_v4.json \n\nhttps://www.spamhaus.org/drop/drop_v4.json\n")
	if err != nil || u != "https://www.spamhaus.org/drop/drop_v4.json" {
		t.Errorf("BLK-02 dedupe: %q %v", u, err)
	}
	f := newFullApp(t)
	boss := f.admin(t)
	st := f.app.store.Snapshot().Settings
	st.CfBlockSubs, st.CfBlockSubURLs = true, ""
	b := mustJSON(st)
	if code, _ := boss.do("PUT", "/api/settings", b); code != 400 {
		t.Errorf("BLK-02 on without URLs: %d", code)
	}
	st.CfBlockSubURLs = "https://www.spamhaus.org/drop/drop_v4.json"
	boss.must(200, "PUT", "/api/settings", mustJSON(st))
	if v := boss.must(200, "GET", "/api/cfwaf/blocklist", ""); len(v["presets"].([]any)) == 0 {
		t.Error("BLK-02 no presets")
	}
}

// BLK-03: the subscriptions fill the shared Cloudflare list after the CrowdSec bans, a failed
// source keeps nothing private, and the block rule turns on for subscriptions alone
func TestBlocklistMerge(t *testing.T) {
	fake := &fakeCF{items: map[string][]string{}}
	srv := httptest.NewServer(fake)
	defer srv.Close()
	old := cfAPI
	cfAPI = srv.URL
	defer func() { cfAPI = old }()
	t.Setenv("GM_CF_TOKEN", "test-token-not-real-0000000000")
	t.Setenv("GM_CF_TOKEN_FILE", "")
	fake.rs = &cfRuleset{ID: "rs1"}

	oldFetch := fetchBlocklist
	defer func() { fetchBlocklist = oldFetch }()
	fetchBlocklist = func(ctx context.Context, u string) ([]string, error) {
		switch u {
		case "https://lists.example.com/a.txt":
			return parseBlocklist(strings.NewReader("198.51.100.0/24\n203.0.113.77\n10.0.0.0/8\n")), nil
		case "https://lists.example.com/b.txt":
			return nil, errors.New("HTTP 503")
		}
		return nil, fmt.Errorf("unexpected %s", u)
	}
	store, err := OpenStore(filepath.Join(t.TempDir(), "g.json"))
	if err != nil {
		t.Fatal(err)
	}
	a := &App{store: store, cf: NewCF()}
	a.cs.kick = make(chan struct{}, 1)
	_ = store.Update(func(x *Data) error {
		x.Settings.Domain, x.Settings.UseCloudflare = "example.com", true
		x.Settings.CfBlockSubs = true
		x.Settings.CfBlockSubURLs = "https://lists.example.com/a.txt\nhttps://lists.example.com/b.txt"
		return nil
	})
	ctx := context.Background()
	if err := a.applyCFWAF(ctx, &logger{}); err != nil {
		t.Fatal(err)
	}
	if len(fake.rs.Rules) != 1 || fake.rs.Rules[0].Ref != refCrowdSec || len(fake.lists) != 1 {
		t.Fatalf("BLK-03 rule/list for subscriptions alone: %+v %+v", fake.rs.Rules, fake.lists)
	}
	a.refreshBlocklists(ctx)
	if len(a.blk.Sources) != 2 || a.blk.Sources[1].Err == "" || a.blk.Sources[0].Count != 2 {
		t.Fatalf("BLK-03 sources: %+v", a.blk.Sources)
	}
	a.crowdsecSyncOnce() // CrowdSec off: subscriptions only
	if got := strings.Join(fake.items["list1"], ","); got != "198.51.100.0/24,203.0.113.77" {
		t.Fatalf("BLK-03 list: %q (%+v)", got, a.cs.status)
	}
	// with CrowdSec on, its bans go first and duplicates collapse
	lapi := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `[{"id":1,"origin":"crowdsec","type":"ban","scope":"Ip","value":"203.0.113.77"},{"id":2,"origin":"crowdsec","type":"ban","scope":"Ip","value":"192.0.2.5"}]`)
	}))
	defer lapi.Close()
	t.Setenv("GM_CROWDSEC_KEY", "k-test")
	_ = store.Update(func(x *Data) error {
		x.Settings.UseCrowdSec, x.Settings.CrowdSecEnabled, x.Settings.CrowdSecSync, x.Settings.CrowdSecLAPI = true, true, true, lapi.URL
		return nil
	})
	a.crowdsecSyncOnce()
	if got := strings.Join(fake.items["list1"], ","); got != "192.0.2.5,203.0.113.77,198.51.100.0/24" {
		t.Fatalf("BLK-03 merged list: %q (%+v)", got, a.cs.status)
	}
	// subscriptions off → the next refresh empties them
	_ = store.Update(func(x *Data) error { x.Settings.CfBlockSubs = false; return nil })
	a.refreshBlocklists(ctx)
	if len(a.blocklistItems()) != 0 {
		t.Error("BLK-03 items kept after turning off")
	}
}
