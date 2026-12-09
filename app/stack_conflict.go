package main

// Before Gilmok installs a managed Caddy / Authelia / CrowdSec: is another one of the same kind
// already there? Two of a kind are not an error by themselves (moving from an old one to a managed
// one is a normal path), but two things really clash:
//
//   - the compose service name is a DNS alias on the network (authelia, caddy, crowdsec). When an
//     old container answers the same name on the network the new one joins, "authelia:9091" goes to
//     either of them at random — a running one makes the install fail, a stopped one is a warning;
//   - two Authelias on one domain with the same session cookie name overwrite each other's login.
//     A managed Authelia uses its own cookie name (stack_authelia.go), so that is only explained.

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
)

// kindOfImage: caddy / authelia / crowdsec by image name ("" = none of them).
func kindOfImage(img string) string {
	img = strings.ToLower(img)
	switch {
	case strings.Contains(img, "authelia"):
		return "authelia"
	case strings.Contains(img, "crowdsec"):
		return "crowdsec"
	case strings.Contains(img, "caddy"):
		return "caddy"
	}
	return ""
}

type kindCtr struct {
	Name    string
	State   string
	Managed string              // gilmok.managed label
	Nets    map[string][]string // network → the names it answers to there
}

// sameKindContainers: every container of that kind except `skip` and Gilmok itself.
func (a *App) sameKindContainers(ctx context.Context, kind, skip string) []kindCtr {
	raw, err := docker(ctx, nil, nil, "ps", "-a", "--format", "{{json .}}")
	if err != nil {
		return nil
	}
	self := a.store.Snapshot().SelfName
	var out []kindCtr
	for _, l := range strings.Split(raw, "\n") {
		var c struct{ Names, Image, State string }
		if json.Unmarshal([]byte(strings.TrimSpace(l)), &c) != nil || c.Names == "" || c.Names == skip || c.Names == self {
			continue
		}
		if kindOfImage(c.Image) != kind {
			continue
		}
		k := kindCtr{Name: c.Names, State: c.State, Nets: map[string][]string{}}
		if s, err := docker(ctx, nil, nil, "inspect", "-f", `{{json .NetworkSettings.Networks}}|{{index .Config.Labels "gilmok.managed"}}`, c.Names); err == nil {
			js, mg, _ := strings.Cut(strings.TrimSpace(s), "|")
			k.Managed = mg
			var nets map[string]struct {
				Aliases  []string
				DNSNames []string
			}
			if json.Unmarshal([]byte(js), &nets) == nil {
				for n, v := range nets {
					names := append([]string{c.Names}, v.Aliases...)
					names = append(names, v.DNSNames...)
					k.Nets[n] = names
				}
			}
		}
		out = append(out, k)
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].State == "running" && out[j].State != "running" })
	return out
}

// stackTargetNetworks: the network(s) the install would join (same rule as stackInstall/stackNetwork).
func (a *App) stackTargetNetworks(ctx context.Context, name string, o map[string]string) []string {
	if n := o["network"]; n != "" {
		return []string{n}
	}
	if name != "caddy" {
		if n := a.caddyNetwork(ctx); n != "" {
			return []string{n}
		}
	}
	if self := a.store.Snapshot().SelfName; self != "" {
		if ns := ctrNetworks(ctx, self); len(ns) > 0 {
			return ns
		}
	}
	return []string{"gilmok-net"}
}

// checkSameKind adds the 「이미 있는 <종류>」 preflight line(s).
func (a *App) checkSameKind(ctx context.Context, r *CheckResult, name string, o map[string]string) {
	label := stackKinds[name].Label
	others := a.sameKindContainers(ctx, name, o["container"])
	if len(others) == 0 {
		r.add("same-kind", fmt.Sprintf("이미 있는 %s", label), "ok", fmt.Sprintf("다른 %s 컨테이너 없음", label))
		return
	}
	alias := name // the compose service name of every managed stack
	targets := a.stackTargetNetworks(ctx, name, o)
	var list []string
	var clashRun, clashStop []string
	for _, c := range others {
		st := "정지"
		if c.State == "running" {
			st = "실행 중"
		}
		if c.Managed != "" {
			st += ", 길목이 설치한 것"
		}
		list = append(list, fmt.Sprintf("%s (%s)", c.Name, st))
		for _, n := range targets {
			for _, nm := range c.Nets[n] {
				if strings.EqualFold(nm, alias) {
					s := fmt.Sprintf("%s — %s 네트워크", c.Name, n)
					if c.State == "running" {
						clashRun = append(clashRun, s)
					} else {
						clashStop = append(clashStop, s)
					}
				}
			}
		}
	}
	if len(clashRun) > 0 {
		r.add("same-kind-dns", fmt.Sprintf("이름 충돌 (%s)", alias), "fail", fmt.Sprintf(
			"%s 가 이미 「%s」 이름으로 응답합니다. 새 %s도 같은 네트워크에서 같은 이름을 쓰게 되어, %s 로 접속하는 곳(Caddy 등)이 두 컨테이너 중 아무 곳으로나 갑니다. "+
				"지금 쓰는 것을 계속 쓰려면 「이미 있는 컨테이너에 연결」을 고르고, 바꾸려면 옛 컨테이너를 먼저 정지하거나 설치 옵션에서 다른 네트워크를 고르세요",
			strings.Join(clashRun, ", "), alias, label, alias))
	} else if len(clashStop) > 0 {
		r.add("same-kind-dns", fmt.Sprintf("이름 충돌 (%s)", alias), "warn", fmt.Sprintf(
			"정지된 %s 가 같은 네트워크에서 「%s」 이름을 씁니다 — 다시 켜면 두 컨테이너가 같은 이름으로 응답합니다. 더 쓰지 않으면 지우세요",
			strings.Join(clashStop, ", "), alias))
	}
	why := ""
	switch name {
	case "authelia":
		why = "같은 도메인에서 Authelia 두 개가 함께 돌면 어느 쪽 사용자·세션으로 로그인하는지 헷갈립니다(길목이 설치하는 Authelia는 쿠키 이름을 따로 써서 서로 로그인을 지우지는 않습니다). 옮겨 가는 중이 아니라면 「이미 있는 컨테이너에 연결」을 고르세요"
	case "caddy":
		why = "같은 호스트 포트(80·443 등)는 둘이 함께 쓸 수 없습니다 — 아래 포트 점검을 보세요. 옮겨 가는 중이 아니라면 「이미 있는 컨테이너에 연결」을 고르세요"
	default:
		why = "CrowdSec 두 개가 같은 로그를 읽으면 차단이 두 번 판정됩니다. 옮겨 가는 중이 아니라면 「이미 있는 컨테이너에 연결」을 고르세요"
	}
	r.add("same-kind", fmt.Sprintf("이미 있는 %s", label), "warn", fmt.Sprintf("이미 있음: %s — %s", strings.Join(list, ", "), why))
}
