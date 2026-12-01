"""0.1.27 features against real Docker (after fresh_install.py, before integration.py — that one
resets at the end). Gilmok runs hardened (cap_drop ALL + 3, no-new-privileges) like deploy/.

    python fresh_install.py && python ops.py && python integration.py

Covers: real site options through the installed Caddy (load balancing + failover, redirect,
maintenance, security headers, basic auth, allow list), apply diagnosis + "apply without that
site", notifications to a real webhook receiver (test + apply.failed), canary + log-evasion,
API tokens over real HTTP (and refused from another container), scheduled backups, the recovery
CLI inside the container, SSRF refusals, and timings (apply with 40 option-heavy sites, token
throughput). Everything created here is removed again.
"""
import json
import subprocess
import sys
import time
import urllib.request

import fresh_install as fi
from integration import Client, site

BASE, DOMAIN = fi.BASE, fi.DOMAIN
check = fi.check
NET = "gm-e2e-net"
CONTAINERS = ["e2e-b1", "e2e-b2", "e2e-hook"]


def sh(*a):
    return subprocess.run(a, capture_output=True, text=True, encoding="utf-8", errors="replace")


def docker_run(name, *args):
    sh("docker", "rm", "-f", name)
    return sh("docker", "run", "-d", "--name", name, "--network", NET, *args)


def body_text(b):
    return b.decode("utf-8", "replace")


def main():
    pw = open(fi.PW_FILE).read().strip()
    a = Client()
    code, _ = a.do("POST", "/api/auth/login", {"name": "tester", "password": pw})
    if not check("OPS-0 로그인", code == 200, f"HTTP {code}"):
        return finish()
    made = []  # service ids to remove at the end
    try:
        run(a, made)
    except Exception as ex:
        import traceback
        traceback.print_exc()
        check("OPS 예외", False, str(ex)[:300])
    finally:
        for sid in made:
            a.do("DELETE", "/api/services/" + sid)
        a.do("POST", "/api/apply", {})
        for c in CONTAINERS:
            sh("docker", "rm", "-f", c)
    finish()


def finish():
    bad = [r for r in fi.results if not r[1]]
    print(f"\n== ops: {len(fi.results) - len(bad)}/{len(fi.results)} passed")
    for r in bad:
        print("FAIL", r[0], "—", r[2])
    sys.exit(1 if bad else 0)


def svc(a, made, body):
    body = {"exposure": "public", "enabled": True, **body}
    code, m = a.do("POST", "/api/services", body)
    if code == 200:
        made.append(m["id"])
    return code, m


def apply(a, skip=None):
    t0 = time.time()
    code, m = a.do("POST", "/api/apply", {"skip": skip or []})
    return code, m, time.time() - t0


def run(a, made):
    # ---- hardened container
    st = sh("docker", "exec", "gm-e2e", "grep", "-E", "CapEff|NoNewPrivs", "/proc/1/status").stdout
    check("OPS-H1 길목 컨테이너 권한 축소 (CapEff=0xb, NoNewPrivs=1)", "000000000000000b" in st and "NoNewPrivs:\t1" in st, st.replace("\n", " "))

    # ---- backends + webhook receiver
    for n in ("e2e-b1", "e2e-b2"):
        docker_run(n, "caddy:2-alpine", "caddy", "respond", "--listen", ":80", "--body", "hello from " + n)
    # webhook receiver: busybox httpd + a CGI script that appends every request body to /tmp/got
    cgi = "#!/bin/sh\necho Content-Type: text/plain\necho\nhead -c $CONTENT_LENGTH >> /tmp/got\necho >> /tmp/got\necho ok\n"
    docker_run("e2e-hook", "busybox:1.37", "sh", "-c",
               f"mkdir -p /www/cgi-bin && printf '{cgi}' > /www/cgi-bin/notify-secret-path && chmod +x /www/cgi-bin/notify-secret-path && touch /tmp/got && exec httpd -f -p 80 -h /www")
    time.sleep(3)

    # ---- site options through the real Caddy
    svc(a, made, {"subdomain": "lb", "upstream": "e2e-b1:80", "moreUpstreams": ["e2e-b2:80"], "lbPolicy": "round_robin", "healthUri": "/", "secHeaders": True})
    svc(a, made, {"subdomain": "go", "redirectTo": "https://new.example.com", "redirectCode": 308, "redirectPath": True})
    svc(a, made, {"subdomain": "wip", "upstream": "e2e-b1:80", "maintenance": True, "maintMsg": "곧 돌아옵니다"})
    svc(a, made, {"subdomain": "fam", "upstream": "e2e-b1:80", "basicAuth": [{"user": "mom", "password": "a long passphrase"}]})
    svc(a, made, {"subdomain": "lan", "upstream": "e2e-b1:80", "allowIps": ["203.0.113.0/24"], "basicAuth": [{"user": "mom", "password": "a long passphrase"}]})
    code, m, dt = apply(a)
    check("OPS-S0 사이트 옵션 적용", code == 200 and m.get("ok"), (m.get("error") or "") + f" ({dt:.1f}s)")
    time.sleep(2)
    seen = [body_text(site(f"lb.{DOMAIN}")[2]).strip() for _ in range(6)]
    check("OPS-S1 부하 분산: 두 대상이 번갈아 응답", {"hello from e2e-b1", "hello from e2e-b2"} <= set(seen), ", ".join(seen))
    c, hs, _, _ = site(f"lb.{DOMAIN}")
    check("OPS-S2 보안 헤더·Server 제거", all(k in hs for k in ("strict-transport-security", "x-content-type-options", "x-frame-options", "referrer-policy")) and "server" not in hs, str(sorted(hs)))
    sh("docker", "stop", "e2e-b2")
    time.sleep(35)
    seen = [body_text(site(f"lb.{DOMAIN}")[2]).strip() for _ in range(6)]
    check("OPS-S3 대상 하나 정지 → 상태 확인으로 빠짐", seen.count("hello from e2e-b1") == 6, ", ".join(seen))
    c, hs, _, _ = site(f"go.{DOMAIN}", "/a/b?x=1")
    check("OPS-S4 리디렉트 308 + 경로·쿼리 유지", c == 308 and hs.get("location") == "https://new.example.com/a/b?x=1", f"{c} {hs.get('location')}")
    c, hs, b, _ = site(f"wip.{DOMAIN}")
    check("OPS-S5 점검 중 503 + Retry-After + 문구", c == 503 and hs.get("retry-after") == "600" and "곧 돌아옵니다" in body_text(b), f"{c}")
    import base64
    good = "Basic " + base64.b64encode(b"mom:a long passphrase").decode()
    badc = "Basic " + base64.b64encode(b"mom:wrong").decode()
    r = (site(f"fam.{DOMAIN}")[0], site(f"fam.{DOMAIN}", headers={"Authorization": badc})[0], site(f"fam.{DOMAIN}", headers={"Authorization": good})[0])
    check("OPS-S6 간단 비밀번호 401/401/200", r == (401, 401, 200), str(r))
    r = (site(f"lan.{DOMAIN}")[0], site(f"lan.{DOMAIN}", headers={"Authorization": good})[0])
    check("OPS-S7 허용 IP 밖은 로그인 창 없이 403", r == (403, 403), str(r))
    st = a.do("GET", "/api/state")[1]
    raw = json.dumps(st)
    check("OPS-S8 상태 응답에 bcrypt 해시 없음", "$2a$" not in raw and "$2b$" not in raw and '"hasPassword": true' in raw)

    # ---- notifications to a real receiver
    code, m = a.do("POST", "/api/notify/channels", {"name": "x", "kind": "webhook", "secretUrl": "http://169.254.169.254/latest", "events": ["apply.failed"], "enabled": True})
    check("OPS-N1 메타데이터 주소 웹후크 거부", code == 400, str(code))
    code, m = a.do("POST", "/api/notify/channels", {"name": "e2e", "kind": "webhook", "secretUrl": "http://e2e-hook/cgi-bin/notify-secret-path", "events": ["apply.failed", "service.down"], "enabled": True})
    ch = m.get("id") if code == 200 else None
    check("OPS-N2 웹후크 채널 추가", code == 200, str(m)[:200])
    code, m = a.do("POST", "/api/notify/test", {"id": ch})
    time.sleep(1)
    got = sh("docker", "exec", "e2e-hook", "cat", "/tmp/got").stdout
    check("OPS-N3 시험 알림이 실제로 도착 (JSON·제목)", code == 200 and '"title"' in got, f"{code} {got[:160]}")
    lst = json.dumps(a.do("GET", "/api/notify")[1])
    check("OPS-N4 채널 목록에 비밀 경로 없음", "notify-secret-path" not in lst)

    # ---- apply diagnosis + apply without that site (and the failure notification)
    code, m = svc(a, made, {"subdomain": "broken", "upstream": "e2e-b1:80", "extra": "definitely_not_a_directive on"})
    broken = m.get("id")
    code, m, dt = apply(a)
    cul = [c["subdomain"] for c in m.get("culprits") or []]
    check("OPS-D1 검증 실패 → 문제 사이트 지목", code == 200 and not m.get("ok") and cul == ["broken"] and m.get("hint"), f"{cul} hint={bool(m.get('hint'))} ({dt:.1f}s)")
    check("OPS-D2 실패해도 기존 사이트는 그대로 동작", site(f"wip.{DOMAIN}")[0] == 503)
    time.sleep(3)
    got = sh("docker", "exec", "e2e-hook", "cat", "/tmp/got").stdout
    check("OPS-N5 적용 실패 알림 도착 (문제 사이트 포함)", "broken" in got and "apply.failed" in got, got[-200:])
    code, m, dt = apply(a, [broken])
    pend = a.do("GET", "/api/state")[1].get("pending") or []
    check("OPS-D3 그 사이트만 빼고 적용 성공, 적용 대기에 남음", code == 200 and m.get("ok") and any("broken" in p for p in pend), f"{m.get('error')} pending={pend[:3]}")
    try:
        bc = site(f"broken.{DOMAIN}")[0]
    except Exception:
        bc = 0
    check("OPS-D4 뺀 사이트는 Caddy에 없음 (대상 응답 없음)", bc != 200, str(bc))
    a.do("DELETE", "/api/services/" + broken)
    made.remove(broken)
    a.do("DELETE", "/api/notify/channels/" + ch)

    # ---- canary + log evasion
    code, m = a.do("GET", "/api/check/caddy")
    item = next((i for i in m.get("checks") or [] if i.get("id") == "canary"), {})
    check("OPS-C1 요청 로그 실제 기록 (시험 요청)", item.get("status") == "ok", f"{item.get('status')} {item.get('detail') or item.get('msg') or ''}"[:200])
    t0 = int(time.time() * 1000)
    site(f"wip.{DOMAIN}", "/?q=/.well-known/gilmok-canary/smuggle")
    time.sleep(4)
    code, m = a.do("GET", f"/api/dash/requests?from={t0 - 1000}&host=wip.{DOMAIN}")
    check("OPS-C2 canary 경로를 끼운 요청도 기록됨 (로그 회피 불가)", "gilmok-canary/smuggle" in json.dumps(m), json.dumps(m)[:200])

    # ---- API tokens over real HTTP
    code, m = a.do("POST", "/api/tokens", {"name": "e2e", "perms": ["config"], "days": 1})
    secret, tid = m.get("secret"), (m.get("token") or {}).get("id")
    check("OPS-T1 토큰 발급", code == 200 and secret, str(code))

    def treq(path, method="GET", body=None):
        req = urllib.request.Request(BASE + path, method=method, data=json.dumps(body).encode() if body else None,
                                     headers={"Authorization": "Bearer " + secret, "Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(req, timeout=30) as r:
                return r.status
        except urllib.error.HTTPError as e:
            return e.code
    check("OPS-T2 토큰으로 조회·저장 (X-GM 없이)", treq("/api/state") == 200 and treq("/api/services", "POST", {"subdomain": "tok", "upstream": "e2e-b1:80", "exposure": "public"}) == 200)
    tok = {x["subdomain"]: x for x in a.do("GET", "/api/state")[1]["services"]}.get("tok")
    if tok:
        made.append(tok["id"])
    check("OPS-T3 토큰으로 토큰·계정 API 불가", treq("/api/tokens") in (401, 403) and treq("/api/accounts") in (401, 403))
    other = sh("docker", "run", "--rm", "--network", NET, "curlimages/curl:latest", "-s", "-o", "/dev/null", "-w", "%{http_code}",
               "-H", "Authorization: Bearer " + secret, "http://gm-e2e:8080/api/state").stdout
    check("OPS-T4 같은 네트워크의 다른 컨테이너에서는 토큰이 있어도 403", other == "403", other)
    t0 = time.time()
    n = 300
    codes = [treq("/api/health") for _ in range(n)]
    dt = time.time() - t0
    check("OPS-P1 토큰 요청 300건", all(c == 200 for c in codes), f"{n / dt:.0f} req/s, 평균 {dt / n * 1000:.1f}ms")
    a.do("DELETE", "/api/tokens/" + tid)
    check("OPS-T5 지운 토큰은 바로 거부", treq("/api/state") == 401)

    # ---- backups
    code, m = a.do("POST", "/api/config/backups")
    ls = sh("docker", "exec", "gm-e2e", "ls", "-l", "/data/backups/config").stdout
    check("OPS-B1 설정 백업 (0600)", code == 200 and "-rw-------" in ls, ls.splitlines()[-1] if ls else "")
    name = m.get("name", "")
    code, raw = a.do("GET", "/api/config/backups/" + name, raw=True)
    check("OPS-B2 백업 받기 — 비밀값 없음", code == 200 and b"proxySecret" not in raw and b"$argon2id$" not in raw and b"notify-secret-path" not in raw)

    # ---- recovery CLI inside the hardened container
    code, m = a.do("POST", "/api/accounts", {"name": "lost", "display": "lost", "role": "viewer"})
    r = sh("docker", "exec", "gm-e2e", "gilmok", "reset-password", "--user", "lost")
    temp = next((l.split(":", 1)[1].strip() for l in r.stdout.splitlines() if ":" in l and ("임시" in l or "Temporary" in l)), "")
    b = Client()
    code, mm = b.do("POST", "/api/auth/login", {"name": "lost", "password": temp})
    gate = b.do("GET", "/api/state")[1].get("gate")
    check("OPS-R1 reset-password → 임시 비밀번호로 로그인, 변경 강제", r.returncode == 0 and code == 200 and gate == "password", f"rc={r.returncode} login={code} gate={gate}")
    a.do("DELETE", "/api/accounts/lost")

    # ---- performance: apply with 40 option-heavy sites
    ids = []
    for i in range(40):
        code, m = svc(a, made, {"subdomain": f"p{i:02d}", "upstream": "e2e-b1:80", "moreUpstreams": ["e2e-b2:80"], "lbPolicy": "least_conn",
                                "secHeaders": True, "allowIps": ["10.0.0.0/8"] if i % 2 else [], "basicAuth": [{"user": "u", "password": "a long passphrase"}] if i % 3 == 0 else []})
        ids.append(m.get("id"))
    code, m, dt = apply(a)
    check("OPS-P2 사이트 45개 적용 (검증·백업·reload)", code == 200 and m.get("ok") and dt < 60, f"{dt:.1f}s {m.get('error') or ''}")
    r = None
    for _ in range(30):  # Caddy issues a local certificate per new site first
        try:
            r = (site(f"p38.{DOMAIN}")[0], site(f"p39.{DOMAIN}")[0])
            break
        except Exception:
            time.sleep(2)
    check("OPS-P3 적용 후 새 사이트 응답 (허용 목록 밖은 403)", r == (200, 403), str(r))


if __name__ == "__main__":
    main()
