package main

// API tokens: scripts and other tools call the same API with `Authorization: Bearer gmt_…`.
//
//   - a token belongs to an account and can never do more than that account can right now
//     (permissions = the token's ∩ the owner's; owner disabled/deleted → the token stops working)
//   - "계정·접근 보안" can't be given to a token, and /api/auth/*, /api/tokens*, /api/accounts* are
//     closed to tokens — a leaked token can't create accounts, tokens or sessions
//   - step-up endpoints (reset, config restore, secrets…) stay closed: a token never counts as
//     "recently verified"
//   - optional allowed client addresses and an expiry; the access-path check (direct / proxy,
//     SSO) still applies first
//   - only the SHA-256 of the secret is stored; it is shown once when created
//   - the audit log names the token: "<owner> · 토큰 <name>"

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/http"
	"regexp"
	"strings"
	"time"
)

type APIToken struct {
	ID       string   `json:"id"`
	Name     string   `json:"name"`
	Owner    string   `json:"owner"`
	Hash     string   `json:"hash"` // sha256(secret), never sent to the UI
	Perms    []string `json:"perms"`
	IPs      []string `json:"ips,omitempty"` // allowed client addresses / CIDRs (empty = any)
	Created  int64    `json:"created"`
	Expires  int64    `json:"expires,omitempty"` // unix ms, 0 = never
	LastUsed int64    `json:"lastUsed,omitempty"`
	LastIP   string   `json:"lastIp,omitempty"`
}

const maxTokens = 50

var (
	reTokName   = regexp.MustCompile(`^[\p{L}\p{N} ._-]{1,40}$`)
	reTokBearer = regexp.MustCompile(`^gmt_([0-9a-f]{12})_([0-9a-f]{48})$`)
	// closed to tokens whatever their permissions
	reTokClosed = regexp.MustCompile(`^/api/(auth/|tokens|accounts|roles)`)
)

func tokHash(secret string) string {
	s := sha256.Sum256([]byte("gilmok-token|" + secret))
	return hex.EncodeToString(s[:])
}

func ipAllowed(list []string, ip string) bool {
	if len(list) == 0 {
		return true
	}
	p := net.ParseIP(ip)
	if p == nil {
		return false
	}
	for _, x := range list {
		if strings.Contains(x, "/") {
			if _, n, err := net.ParseCIDR(x); err == nil && n.Contains(p) {
				return true
			}
		} else if q := net.ParseIP(x); q != nil && q.Equal(p) {
			return true
		}
	}
	return false
}

// tokenSession: the request's bearer token as a session-shaped value (never stored in the
// session table, never recently verified). ok=false with err = a token was sent but is no good.
func (a *Auth) tokenSession(r *http.Request) (s *Session, perms map[string]bool, err error) {
	h := r.Header.Get("Authorization")
	if !strings.HasPrefix(h, "Bearer ") {
		return nil, nil, nil
	}
	m := reTokBearer.FindStringSubmatch(strings.TrimSpace(h[7:]))
	if m == nil {
		return nil, nil, errors.New("API 토큰 형식이 올바르지 않습니다")
	}
	if reTokClosed.MatchString(r.URL.Path) {
		return nil, nil, errors.New("이 API는 토큰으로 쓸 수 없습니다 — 화면에서 로그인해 사용하세요")
	}
	ip := clientIP(r)
	var tok APIToken
	found := false
	var why string
	a.store.Read(func(d *Data) {
		for _, t := range d.APITokens {
			if t.ID != m[1] {
				continue
			}
			if subtle.ConstantTimeCompare([]byte(t.Hash), []byte(tokHash(m[2]))) != 1 {
				break
			}
			found, tok = true, *t
			acct := d.account(t.Owner)
			switch {
			case t.Expires > 0 && time.Now().UnixMilli() > t.Expires:
				why = "API 토큰이 만료되었습니다"
			case !ipAllowed(t.IPs, ip):
				why = "이 주소에서는 이 API 토큰을 쓸 수 없습니다"
			case acct == nil || acct.Disabled:
				why = "토큰 주인 계정이 사용 중지되었거나 삭제되었습니다"
			case gateOf(d, acct) != "":
				why = "토큰 주인 계정이 먼저 할 일(비밀번호 변경·2단계 인증 등)을 마쳐야 합니다"
			default:
				own := d.permsOf(acct)
				perms = map[string]bool{}
				for _, p := range t.Perms {
					if own[p] && p != "accounts" {
						perms[p] = true
					}
				}
			}
			break
		}
	})
	key := "token|" + ip
	if !found {
		a.noteFail(key)
		return nil, nil, errors.New("API 토큰이 올바르지 않습니다")
	}
	if why != "" {
		return nil, nil, errors.New(why)
	}
	now := time.Now()
	if now.UnixMilli()-tok.LastUsed > 60_000 || tok.LastIP != ip {
		_ = a.store.Update(func(d *Data) error {
			for _, t := range d.APITokens {
				if t.ID == tok.ID {
					t.LastUsed, t.LastIP = now.UnixMilli(), ip
				}
			}
			return nil
		})
	}
	acc := accessOf(r.Context())
	return &Session{ID: "token:" + tok.ID, Created: now, LastSeen: now, IP: ip, UA: truncate(r.UserAgent(), 160), Via: acc.via,
		SSOUser: acc.ssoUser, User: tok.Owner, TokenName: tok.Name}, perms, nil
}

// ---------------------------------------------------------------- API

type tokenView struct {
	APIToken
	Hash    string `json:"hash,omitempty"`
	Expired bool   `json:"expired,omitempty"`
}

func viewToken(t *APIToken) tokenView {
	v := tokenView{APIToken: *t}
	v.APIToken.Hash = ""
	v.Expired = t.Expires > 0 && time.Now().UnixMilli() > t.Expires
	return v
}

// GET /api/tokens: my tokens; with 「계정·접근 보안」 everyone's
func (a *Auth) listTokens(w http.ResponseWriter, r *http.Request) {
	me := sessionOf(r.Context()).User
	all := a.can(r, "accounts")
	out := []tokenView{}
	a.store.Read(func(d *Data) {
		for _, t := range d.APITokens {
			if all || t.Owner == me {
				out = append(out, viewToken(t))
			}
		}
	})
	give := []permDef{} // what a new token of mine can get
	for _, p := range permCatalog {
		if p.ID != "accounts" && a.can(r, p.ID) {
			give = append(give, p)
		}
	}
	writeJSON(w, 200, map[string]any{"tokens": out, "all": all, "perms": give})
}

// POST /api/tokens {name, perms, ips, days}: the secret is in this response only
func (a *Auth) createToken(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Name  string   `json:"name"`
		Perms []string `json:"perms"`
		IPs   []string `json:"ips"`
		Days  int      `json:"days"`
	}
	if err := readJSON(r, &in); err != nil {
		fail(w, 400, err)
		return
	}
	in.Name = strings.TrimSpace(in.Name)
	if !reTokName.MatchString(in.Name) {
		fail(w, 400, errors.New("토큰 이름은 1~40자(글자·숫자·공백·. _ -)로 넣으세요"))
		return
	}
	if in.Days < 0 || in.Days > 3650 {
		fail(w, 400, errors.New("유효 기간은 0(무기한)~3650일입니다"))
		return
	}
	var ips []string
	for _, x := range in.IPs {
		if x = strings.TrimSpace(x); x == "" {
			continue
		}
		if net.ParseIP(x) == nil {
			if _, _, err := net.ParseCIDR(x); err != nil {
				fail(w, 400, fmt.Errorf("허용 주소 %q 를 알 수 없습니다 (IP 또는 CIDR)", x))
				return
			}
		}
		ips = append(ips, x)
	}
	if len(ips) > 20 {
		fail(w, 400, errors.New("허용 주소는 20개까지입니다"))
		return
	}
	me := sessionOf(r.Context()).User
	var perms []string
	seen := map[string]bool{}
	for _, p := range in.Perms {
		if seen[p] {
			continue
		}
		seen[p] = true
		if permName(p) == p && !contains(allPermIDs(), p) {
			fail(w, 400, fmt.Errorf("알 수 없는 권한 %q", p))
			return
		}
		if p == "accounts" {
			fail(w, 400, errors.New("「계정·접근 보안」 권한은 토큰에 줄 수 없습니다"))
			return
		}
		if !a.can(r, p) {
			fail(w, 403, fmt.Errorf("내 계정에 없는 권한은 줄 수 없습니다: 「%s」", permName(p)))
			return
		}
		perms = append(perms, p)
	}
	idb := make([]byte, 6)
	sb := make([]byte, 24)
	_, _ = rand.Read(idb)
	_, _ = rand.Read(sb)
	t := &APIToken{ID: hex.EncodeToString(idb), Name: in.Name, Owner: me, Hash: tokHash(hex.EncodeToString(sb)), Perms: perms, IPs: ips, Created: time.Now().UnixMilli()}
	if in.Days > 0 {
		t.Expires = time.Now().AddDate(0, 0, in.Days).UnixMilli()
	}
	err := a.store.Update(func(d *Data) error {
		if len(d.APITokens) >= maxTokens {
			return fmt.Errorf("API 토큰은 %d개까지 만들 수 있습니다", maxTokens)
		}
		for _, x := range d.APITokens {
			if x.Owner == me && x.Name == t.Name {
				return errors.New("같은 이름의 토큰이 이미 있습니다")
			}
		}
		d.APITokens = append(d.APITokens, t)
		return nil
	})
	if err != nil {
		fail(w, 400, err)
		return
	}
	a.audit(r, "security", "info", "token.create", t.Name, fmt.Sprintf("API 토큰을 만들었습니다 (권한: %s)", strings.Join(permNames(perms), ", ")), nil)
	writeJSON(w, 200, map[string]any{"token": viewToken(t), "secret": "gmt_" + t.ID + "_" + hex.EncodeToString(sb)})
}

// DELETE /api/tokens/{id}: mine, or anyone's with 「계정·접근 보안」
func (a *Auth) deleteToken(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	me := sessionOf(r.Context()).User
	all := a.can(r, "accounts")
	var name string
	err := a.store.Update(func(d *Data) error {
		for i, t := range d.APITokens {
			if t.ID != id {
				continue
			}
			if t.Owner != me && !all {
				return errForbidden
			}
			name = t.Name
			d.APITokens = append(d.APITokens[:i], d.APITokens[i+1:]...)
			return nil
		}
		return errNotFound
	})
	switch {
	case errors.Is(err, errForbidden):
		fail(w, 403, errors.New("다른 사람의 토큰은 「계정·접근 보안」 권한이 있어야 지울 수 있습니다"))
		return
	case err != nil:
		fail(w, 404, errors.New("토큰이 없습니다"))
		return
	}
	a.audit(r, "security", "info", "token.delete", name, "API 토큰을 지웠습니다", nil)
	writeJSON(w, 200, map[string]any{"ok": true})
}

var (
	errForbidden = errors.New("forbidden")
	errNotFound  = errors.New("not found")
)

func permNames(ids []string) []string {
	out := make([]string, 0, len(ids))
	for _, p := range ids {
		out = append(out, permName(p))
	}
	if len(out) == 0 {
		out = append(out, "보기만")
	}
	return out
}
