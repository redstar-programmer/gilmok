package main

// Apply-failure diagnosis: when Caddy rejects the generated Caddyfile, say which site and why, so
// the apply screen can offer "apply without that site" and a next step instead of a raw error.
//
// The site: Caddy's error carries the line ("/dev/stdin:42", "Caddyfile:42"); Gilmok wrote the file,
// so the line falls in one site block, whose address is a service's name. Without a line, a site
// name in the message, or the feature the message is about (a missing WAF module → the sites that
// use WAF).

import (
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

type applyCulprit struct {
	ID        string `json:"id"`
	Subdomain string `json:"subdomain"`
	Line      int    `json:"line,omitempty"`
}

// caddyApplyError: a validation failure with what Gilmok could tell about it.
type caddyApplyError struct {
	msg      string
	Culprits []applyCulprit
	Hint     string
}

func (e *caddyApplyError) Error() string { return e.msg }

var (
	reCaddyLine = regexp.MustCompile(`(?:/dev/stdin|Caddyfile|\.caddyfile)[^:\s]*:(\d+)`)
	caddyHints  = []struct {
		re      *regexp.Regexp
		hint    string
		feature string // "waf" | "geo" | "" — the sites using it are the culprits when no line says otherwise
	}{
		{regexp.MustCompile(`(?i)(unrecognized directive: (coraza_waf|waf)\b|module not registered: http\.handlers\.waf)`),
			"이 Caddy에는 WAF(Coraza) 모듈이 없습니다. WAF를 쓰는 사이트의 WAF를 끄거나, Coraza가 들어 있는 Caddy 이미지로 바꾸세요 (Caddy 탭 › 연결).", "waf"},
		{regexp.MustCompile(`(?i)(maxmind|geolocation)`),
			"이 Caddy에는 국가 차단(MaxMind GeoIP) 모듈이 없습니다. 국가 차단을 끄거나 그 모듈이 든 Caddy 이미지로 바꾸세요.", "geo"},
		{regexp.MustCompile(`(?i)(dns\.providers\.cloudflare|unknown dns provider|acme_dns)`),
			"이 Caddy에는 Cloudflare DNS 모듈이 없어 DNS 인증(acme_dns)을 쓸 수 없습니다. 기본 골격에서 acme_dns를 빼거나 그 모듈이 든 Caddy 이미지로 바꾸세요.", ""},
		{regexp.MustCompile(`(?i)ambiguous site definition`),
			"같은 주소의 사이트가 둘 있습니다. 서비스의 서브도메인이나 추가 지시어·기본 골격에 같은 주소가 없는지 확인하세요.", ""},
		{regexp.MustCompile(`(?i)(file to import not found|no such snippet|import .*not found)`),
			"가져오려는 스니펫(import)이 기본 골격에 없습니다. Caddy 탭 › Caddy 설정 › 기본 골격에 그 스니펫을 넣거나 추가 지시어의 import를 지우세요.", ""},
		{regexp.MustCompile(`(?i)(wrong argument count|unexpected token|unexpected '\}'|expecting|syntax)`),
			"지시어 문법이 맞지 않습니다. 그 사이트의 「고급 설정 › 추가 지시어」를 확인하세요.", ""},
		{regexp.MustCompile(`(?i)(\.pem|\.crt|\.key).*(no such file|cannot find)|no such file or directory`),
			"설정이 가리키는 파일(인증서·CA 등)이 Caddy 컨테이너 안에 없습니다. 경로와 마운트를 확인하세요.", ""},
		{regexp.MustCompile(`(?i)unrecognized directive: (\S+)`),
			"Caddy가 모르는 지시어입니다. 추가 지시어의 오타이거나, 그 지시어를 쓰는 모듈이 이 Caddy 이미지에 없습니다.", ""},
		{regexp.MustCompile(`(?i)(address already in use|bind: )`),
			"포트를 다른 프로그램이 쓰고 있습니다. Caddy의 포트 설정(Caddy 탭 › Caddy 설정 › 포트)이나 같은 포트를 쓰는 다른 컨테이너를 확인하세요.", ""},
	}
)

// siteBlocks: line ranges (1-based, inclusive) of the top-level site blocks of a Caddyfile, with
// their address line.
type siteBlock struct {
	head       string
	start, end int
}

func siteBlocks(content string) []siteBlock {
	var out []siteBlock
	depth := 0
	var cur *siteBlock
	for i, line := range strings.Split(content, "\n") {
		n := i + 1
		t := strings.TrimSpace(stripComment(line))
		if depth == 0 && strings.HasSuffix(t, "{") && t != "{" && !strings.HasPrefix(t, "(") && !strings.HasPrefix(t, "#") {
			out = append(out, siteBlock{head: strings.TrimSpace(strings.TrimSuffix(t, "{")), start: n})
			cur = &out[len(out)-1]
		}
		depth += strings.Count(t, "{") - strings.Count(t, "}")
		if depth <= 0 {
			depth = 0
			if cur != nil {
				cur.end = n
				cur = nil
			}
		}
	}
	return out
}

// diagnoseCaddy: the culprits and a hint for a validation error of `content` built from `gen`.
func diagnoseCaddy(errText, content string, gen Data) ([]applyCulprit, string) {
	byFQDN := map[string]*Service{}
	for _, s := range gen.Services {
		if s.Enabled && !s.DNSOnly {
			byFQDN[strings.ToLower(gen.Settings.FQDN(s.Subdomain))] = s
		}
	}
	add := func(out []applyCulprit, s *Service, line int) []applyCulprit {
		for _, c := range out {
			if c.ID == s.ID {
				return out
			}
		}
		return append(out, applyCulprit{ID: s.ID, Subdomain: s.Subdomain, Line: line})
	}
	var culprits []applyCulprit
	// 1) the line
	for _, m := range reCaddyLine.FindAllStringSubmatch(errText, -1) {
		line, _ := strconv.Atoi(m[1])
		for _, b := range siteBlocks(content) {
			if line >= b.start && line <= b.end {
				for _, addr := range strings.Split(b.head, ",") {
					host := strings.ToLower(strings.TrimSpace(addr))
					if i := strings.LastIndex(host, ":"); i > 0 && !strings.Contains(host[i:], "]") {
						host = host[:i]
					}
					if s := byFQDN[host]; s != nil {
						culprits = add(culprits, s, line)
					}
				}
			}
		}
	}
	// 2) a site name in the message
	if len(culprits) == 0 {
		low := strings.ToLower(errText)
		names := make([]string, 0, len(byFQDN))
		for n := range byFQDN {
			names = append(names, n)
		}
		sort.Strings(names)
		for _, n := range names {
			if strings.Contains(low, n) {
				culprits = add(culprits, byFQDN[n], 0)
			}
		}
	}
	hint := ""
	for _, h := range caddyHints {
		if !h.re.MatchString(errText) {
			continue
		}
		hint = h.hint
		// 3) the feature the message is about
		if len(culprits) == 0 && h.feature == "waf" {
			for _, s := range gen.Services {
				if s.Enabled && !s.DNSOnly && s.WAF != "" {
					culprits = add(culprits, s, 0)
				}
			}
		}
		break
	}
	sort.Slice(culprits, func(i, j int) bool { return culprits[i].Subdomain < culprits[j].Subdomain })
	return culprits, hint
}

func culpritText(cs []applyCulprit) string {
	var parts []string
	for _, c := range cs {
		if c.Line > 0 {
			parts = append(parts, fmt.Sprintf("%s (%d번째 줄)", c.Subdomain, c.Line))
		} else {
			parts = append(parts, c.Subdomain)
		}
	}
	return strings.Join(parts, ", ")
}
