package main

// Site options beyond "one upstream": several backends with load balancing and health checks, a
// redirect-only site, a maintenance page, security headers, a simple password (basic auth) and an
// IP allow list. Each is written into the site block marked "# gilmok" and recognized on import, so
// a Caddyfile → services → Caddyfile round trip keeps them.
//
// Values are checked before they reach the Caddyfile: addresses without spaces / quotes / braces,
// paths starting with "/", URLs that parse, a plain-text maintenance message, bcrypt hashes made
// here (the password itself is never stored; the hash never goes to the UI).

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"regexp"
	"strconv"
	"strings"

	"golang.org/x/crypto/bcrypt"
)

type BasicUser struct {
	User     string `json:"user"`
	Hash     string `json:"hash,omitempty"`     // bcrypt — stripped before the UI sees a service
	Password string `json:"password,omitempty"` // input only (new / changed password), never stored
	HasPass  bool   `json:"hasPassword,omitempty"`
}

var (
	lbPolicies   = map[string]bool{"": true, "random": true, "round_robin": true, "least_conn": true, "ip_hash": true, "first": true}
	reBasicUser  = regexp.MustCompile(`^[A-Za-z0-9._@-]{1,64}$`)
	reHealthPath = regexp.MustCompile(`^/[A-Za-z0-9._~/%-]*$`)
	reBcrypt     = regexp.MustCompile(`\$2[aby]\$\d\d\$[./A-Za-z0-9]{53}`)
	reMaintMsg   = regexp.MustCompile(`<p class="m">(.*?)</p>`)
)

func upstreamOK(u string) bool {
	return u != "" && !strings.ContainsAny(u, " \t\r\n{}#\"'`")
}

// checkSiteOpts validates and normalizes the options (prev = the stored service, for kept hashes).
func checkSiteOpts(s *Service, prev *Service) error {
	var ups []string
	for _, u := range s.MoreUpstreams {
		u = strings.TrimSpace(u)
		if u == "" {
			continue
		}
		if !upstreamOK(u) {
			return fmt.Errorf("추가 대상 %q 은 공백 없이 host:port 형식으로 입력하세요", u)
		}
		if !contains(ups, u) && u != s.Upstream {
			ups = append(ups, u)
		}
	}
	if len(ups) > 20 {
		return errors.New("추가 대상은 20개까지입니다")
	}
	s.MoreUpstreams = ups
	if !lbPolicies[s.LBPolicy] {
		return errors.New("부하 분산 방식이 올바르지 않습니다")
	}
	s.HealthURI = strings.TrimSpace(s.HealthURI)
	if s.HealthURI != "" && (!reHealthPath.MatchString(s.HealthURI) || len(s.HealthURI) > 200) {
		return errors.New("상태 확인 경로는 / 로 시작하는 경로입니다 (예: /health)")
	}
	s.RedirectTo = strings.TrimSpace(s.RedirectTo)
	if s.RedirectTo != "" {
		u, err := url.Parse(s.RedirectTo)
		if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" || strings.ContainsAny(s.RedirectTo, " \t\r\n{}\"'`#") {
			return errors.New("넘겨줄 주소는 http(s)://로 시작하는 주소입니다 (예: https://new.example.com)")
		}
		switch s.RedirectCode {
		case 301, 302, 307, 308:
		default:
			s.RedirectCode = 302
		}
	} else {
		s.RedirectCode, s.RedirectPath = 0, false
	}
	// the maintenance message lands inside a Caddyfile string: plain text only
	s.MaintMsg = strings.Map(func(r rune) rune {
		switch r {
		case '`', '{', '}', '#', '<', '>', '"', '\\', '\n', '\r', '\t':
			return -1
		}
		return r
	}, strings.TrimSpace(s.MaintMsg))
	if len([]rune(s.MaintMsg)) > 200 {
		s.MaintMsg = string([]rune(s.MaintMsg)[:200])
	}
	// basic auth: new passwords are hashed here; a blank one keeps the stored hash
	old := map[string]string{}
	if prev != nil {
		for _, b := range prev.BasicAuth {
			old[b.User] = b.Hash
		}
	}
	var users []BasicUser
	for _, b := range s.BasicAuth {
		b.User = strings.TrimSpace(b.User)
		if b.User == "" {
			continue
		}
		if !reBasicUser.MatchString(b.User) {
			return fmt.Errorf("간단 비밀번호의 사용자 이름 %q 은 영문·숫자·._@- 만 쓸 수 있습니다", b.User)
		}
		for _, u := range users {
			if u.User == b.User {
				return fmt.Errorf("간단 비밀번호 사용자 %q 가 두 번 있습니다", b.User)
			}
		}
		hash := b.Hash
		if !reBcrypt.MatchString(hash) {
			hash = ""
		}
		if b.Password != "" {
			if len(b.Password) < 8 || len(b.Password) > 72 {
				return errors.New("간단 비밀번호는 8~72자입니다")
			}
			h, err := bcrypt.GenerateFromPassword([]byte(b.Password), 12)
			if err != nil {
				return err
			}
			hash = string(h)
		} else if hash == "" {
			hash = old[b.User]
		}
		if hash == "" {
			return fmt.Errorf("간단 비밀번호 사용자 %q 의 비밀번호를 정하세요", b.User)
		}
		users = append(users, BasicUser{User: b.User, Hash: hash})
	}
	if len(users) > 50 {
		return errors.New("간단 비밀번호 사용자는 50명까지입니다")
	}
	s.BasicAuth = users
	// allow list
	var ips []string
	for _, x := range s.AllowIPs {
		x = strings.TrimSpace(x)
		if x == "" {
			continue
		}
		if ip := net.ParseIP(x); ip != nil {
			x = ip.String()
		} else if _, n, err := net.ParseCIDR(x); err == nil {
			x = n.String()
		} else {
			return fmt.Errorf("허용 IP %q 는 IP 주소나 CIDR(예: 192.168.1.0/24)로 적으세요", x)
		}
		if !contains(ips, x) {
			ips = append(ips, x)
		}
	}
	if len(ips) > 100 {
		return errors.New("허용 IP는 100개까지입니다")
	}
	s.AllowIPs = ips
	return nil
}

// siteOptDirectives: the option lines that go before the service's own extra directives.
func siteOptDirectives(s *Service) string {
	var sb strings.Builder
	if len(s.AllowIPs) > 0 {
		sb.WriteString("\t@gm_allow not client_ip " + strings.Join(s.AllowIPs, " ") + " # gilmok\n")
		sb.WriteString("\trespond @gm_allow 403 # gilmok\n")
	}
	if len(s.BasicAuth) > 0 {
		// Caddy runs basic_auth before respond: without this matcher an address outside the allow
		// list would get the login prompt instead of 403
		if len(s.AllowIPs) > 0 {
			sb.WriteString("\t@gm_allowed client_ip " + strings.Join(s.AllowIPs, " ") + " # gilmok\n")
			sb.WriteString("\tbasic_auth @gm_allowed { # gilmok\n")
		} else {
			sb.WriteString("\tbasic_auth { # gilmok\n")
		}
		for _, b := range s.BasicAuth {
			sb.WriteString("\t\t" + b.User + " " + b.Hash + "\n")
		}
		sb.WriteString("\t}\n")
	}
	if s.SecHeaders {
		sb.WriteString("\theader { # gilmok\n")
		sb.WriteString("\t\tStrict-Transport-Security \"max-age=31536000\"\n")
		sb.WriteString("\t\tX-Content-Type-Options nosniff\n")
		sb.WriteString("\t\tX-Frame-Options SAMEORIGIN\n")
		sb.WriteString("\t\tReferrer-Policy strict-origin-when-cross-origin\n")
		sb.WriteString("\t\t-Server\n")
		sb.WriteString("\t}\n")
	}
	if s.Maintenance {
		msg := s.MaintMsg
		if msg == "" {
			msg = "잠시 점검 중입니다. 곧 다시 열립니다. · Under maintenance — back soon."
		}
		sb.WriteString("\theader Retry-After 600 # gilmok\n")
		sb.WriteString("\trespond `<!doctype html><meta charset=utf-8><meta name=viewport content=\"width=device-width\"><title>점검 중 · Maintenance</title><body style=\"font-family:system-ui,sans-serif;max-width:32rem;margin:15vh auto;padding:0 1rem;color:rgb(40,44,52)\"><h1>점검 중 · Maintenance</h1><p class=\"m\">" + msg + "</p></body>` 503 # gilmok maintenance\n")
	}
	return sb.String()
}

// proxyDirective: how the site answers — redirect, or reverse_proxy (one line, or a block with
// load balancing / health checks).
func proxyDirective(s *Service) string {
	if s.RedirectTo != "" {
		to := strings.TrimRight(s.RedirectTo, "/")
		if s.RedirectPath {
			to += "{uri}"
		}
		return "\tredir " + to + " " + strconv.Itoa(s.RedirectCode) + " # gilmok\n"
	}
	u := strings.TrimSpace(s.Upstream)
	if u == "" {
		return ""
	}
	if len(s.MoreUpstreams) == 0 && s.LBPolicy == "" && s.HealthURI == "" {
		return "\treverse_proxy " + u + "\n"
	}
	var sb strings.Builder
	sb.WriteString("\treverse_proxy " + strings.Join(append([]string{u}, s.MoreUpstreams...), " ") + " { # gilmok\n")
	if s.LBPolicy != "" {
		sb.WriteString("\t\tlb_policy " + s.LBPolicy + "\n")
	}
	if s.HealthURI != "" {
		sb.WriteString("\t\thealth_uri " + s.HealthURI + "\n\t\thealth_interval 30s\n")
	}
	if len(s.MoreUpstreams) > 0 {
		// a backend that fails is skipped for a while (passive check)
		sb.WriteString("\t\tfail_duration 30s\n")
	}
	sb.WriteString("\t}\n")
	return sb.String()
}

// importSiteOpt: one top-level line of a site body on import. It returns the index of the last
// line it consumed (-1 = not an option line).
func importSiteOpt(s *Service, body []string, i int, code, comment string) int {
	gil := comment == "gilmok" || strings.HasPrefix(comment, "gilmok ")
	if !gil {
		return -1
	}
	f := strings.Fields(code)
	switch {
	case strings.HasPrefix(code, "@gm_allow not client_ip "):
		s.AllowIPs = append(s.AllowIPs, f[3:]...)
		return i
	case strings.HasPrefix(code, "respond @gm_allow"), strings.HasPrefix(code, "header Retry-After"), strings.HasPrefix(code, "@gm_allowed client_ip "):
		return i
	case code == "basic_auth {", code == "basic_auth @gm_allowed {":
		end := blockEnd(body, i)
		for _, l := range body[i+1 : end] {
			if p := strings.Fields(stripComment(strings.TrimSpace(l))); len(p) == 2 {
				s.BasicAuth = append(s.BasicAuth, BasicUser{User: p[0], Hash: p[1]})
			}
		}
		return end
	case code == "header {":
		s.SecHeaders = true
		return blockEnd(body, i)
	case strings.HasPrefix(code, "respond `") && strings.HasPrefix(comment, "gilmok maintenance"):
		s.Maintenance = true
		if m := reMaintMsg.FindStringSubmatch(strings.TrimSpace(body[i])); m != nil && !strings.HasPrefix(m[1], "잠시 점검 중입니다.") {
			s.MaintMsg = m[1]
		}
		return i
	case len(f) >= 2 && f[0] == "redir":
		to := f[1]
		if strings.HasSuffix(to, "{uri}") {
			to, s.RedirectPath = strings.TrimSuffix(to, "{uri}"), true
		}
		s.RedirectTo, s.RedirectCode = to, 302
		if len(f) >= 3 {
			if c, err := strconv.Atoi(f[2]); err == nil {
				s.RedirectCode = c
			}
		}
		return i
	case len(f) >= 3 && f[0] == "reverse_proxy" && f[len(f)-1] == "{":
		ups := f[1 : len(f)-1]
		s.Upstream = ups[0]
		s.MoreUpstreams = append([]string(nil), ups[1:]...)
		end := blockEnd(body, i)
		for _, l := range body[i+1 : end] {
			p := strings.Fields(stripComment(strings.TrimSpace(l)))
			if len(p) == 2 && p[0] == "lb_policy" {
				s.LBPolicy = p[1]
			}
			if len(p) == 2 && p[0] == "health_uri" {
				s.HealthURI = p[1]
			}
		}
		return end
	}
	return -1
}

// maskSecrets hides basic-auth hashes in text shown to users (plan / diff).
func maskBcrypt(text string) string { return reBcrypt.ReplaceAllString(text, "***") }

// publicServices: services as the UI sees them — no password hashes, a "password set" flag instead.
func publicServices(in []*Service) []*Service {
	out := make([]*Service, len(in))
	for i, s := range in {
		if len(s.BasicAuth) == 0 {
			out[i] = s
			continue
		}
		cp := *s
		cp.BasicAuth = make([]BasicUser, len(s.BasicAuth))
		for j, b := range s.BasicAuth {
			cp.BasicAuth[j] = BasicUser{User: b.User, HasPass: b.Hash != ""}
		}
		out[i] = &cp
	}
	return out
}
