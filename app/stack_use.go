package main

// 「길목이 설치한 것 / 기존 컨테이너」 in the connection step (사용자 요구: the two are not mixed).
//
//   GET  /api/stacks                 each view now carries `settings`: what using the managed stack sets
//   POST /api/stacks/{name}/use      point Gilmok's settings at the installed managed stack (adopt) —
//                                    the same as right after an install, for when settings were changed
//   POST /api/import {container}     import the Caddyfile an existing Caddy container loads (read only):
//                                    the file Gilmok sees through its mounts, else `cat` inside the container
//   POST /api/import {path}          a Caddyfile on this server

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"unicode/utf8"
)

// managedSettings: the settings adopting rec would give (shown, and locked, in the form).
func managedSettings(name string, rec *ManagedStack) map[string]string {
	if rec == nil {
		return nil
	}
	var d Data
	stackKinds[name].adopt(&d, rec)
	st := d.Settings
	switch name {
	case "caddy":
		return map[string]string{"caddyMode": st.CaddyMode, "caddyContainer": st.CaddyContainer, "caddyfilePath": st.CaddyfilePath, "caddyfileInCtr": st.CaddyfileInCtr}
	case "authelia":
		return map[string]string{"autheliaMode": "", "autheliaContainer": st.AutheliaCtr, "autheliaConfig": st.AutheliaConfig, "autheliaUsers": st.AutheliaUsers, "autheliaCtrDir": st.AutheliaCtrDir}
	case "crowdsec":
		return map[string]string{"crowdsecMode": "", "crowdsecContainer": st.CrowdSecContainer, "crowdsecLapi": st.CrowdSecLAPI}
	}
	return nil
}

func (a *App) postStackUse(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	k := stackKinds[name]
	rec := a.store.Snapshot().Stacks[name]
	if k == nil || rec == nil {
		fail(w, 404, errors.New("길목이 설치한 구성요소가 아닙니다 — 먼저 설치하세요"))
		return
	}
	if err := a.store.Update(func(d *Data) error {
		if x := d.Stacks[name]; x != nil {
			k.adopt(d, x)
		}
		return nil
	}); err != nil {
		fail(w, 500, err)
		return
	}
	if name == "caddy" {
		a.syncCrowdSecAcquis()
	}
	a.auth.audit(r, "audit", "info", "관리형 구성요소 사용", rec.Container, fmt.Sprintf("길목이 설치한 %s(%s)를 쓰도록 설정했습니다", k.Label, rec.Container), nil)
	writeJSON(w, 200, map[string]any{"ok": true, "settings": managedSettings(name, rec)})
}

// readCaddySource: the text of a Caddyfile on this server (path) or of an existing container.
func (a *App) readCaddySource(ctx context.Context, path, ctr string) (string, error) {
	if path != "" {
		p := filepath.Clean(path)
		if !filepath.IsAbs(p) || a.pathDenied(p) {
			return "", errors.New("읽을 수 없는 경로입니다")
		}
		fi, err := os.Stat(p)
		if err != nil || fi.IsDir() || fi.Size() > 1<<20 {
			return "", fmt.Errorf("%s 을(를) 읽지 못했습니다 (1MB 이하 파일만)", p)
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return "", err
		}
		return string(b), nil
	}
	if !reStackCtr.MatchString(ctr) {
		return "", errors.New("컨테이너 이름이 올바르지 않습니다")
	}
	loc, err := a.locateFiles(ctx, "caddy", ctr)
	if err != nil {
		return "", err
	}
	if p := loc.Settings["caddyfilePath"]; p != "" {
		if b, err := os.ReadFile(p); err == nil && len(b) <= 1<<20 {
			return string(b), nil
		}
	}
	in := loc.Settings["caddyfileInCtr"]
	if in == "" {
		in = "/etc/caddy/Caddyfile"
	}
	out, err := ctrExec(ctr, nil, "cat", in)
	if err != nil {
		return "", fmt.Errorf("%s 컨테이너의 %s 을(를) 읽지 못했습니다: %s", ctr, in, oneLine(out))
	}
	if len(out) > 1<<20 || !utf8.ValidString(out) || !strings.Contains(out, "{") {
		return "", fmt.Errorf("%s 컨테이너의 %s 이(가) Caddyfile이 아닌 것 같습니다", ctr, in)
	}
	return out, nil
}
