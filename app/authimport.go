package main

// Import Authelia's files from elsewhere (Authelia 탭 › 「Authelia 설정 가져오기…」), like
// 「Caddyfile 가져오기」: a configuration.yml and/or users_database.yml picked on this server or on
// the user's PC.
//
//   POST /api/authelia/import {config, users, mode, usersMode, overwrite, rules, dry}   step-up
//     config / users: {name, content} (PC) or {path} (this server)
//     mode: options  — take only the options the settings screen knows (session, 2FA, mail …) into the
//                      current file; paths, secrets and the rest of the current file stay (recommended:
//                      the imported file's /secrets and storage paths rarely exist in this container)
//           replace  — the imported file becomes configuration.yml; its access_control is replaced by
//                      Gilmok's (generated from the services)
//     usersMode: merge (add new users; overwrite → also replace same-name users) | replace
//     rules: the imported access_control rules set policy and groups of services that already use
//            the Authelia login (no new gates are opened silently)
//     dry: preview only
//
// Writing goes through applyAutheliaFile: validate (config) → back up → write → restart → roll back.

import (
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
)

type authImportFile struct {
	Name    string `json:"name"`
	Content string `json:"content"`
	Path    string `json:"path"`
}

type authImportReq struct {
	Config    *authImportFile `json:"config"`
	Users     *authImportFile `json:"users"`
	Mode      string          `json:"mode"`
	UsersMode string          `json:"usersMode"`
	Overwrite bool            `json:"overwrite"`
	Rules     bool            `json:"rules"`
	Dry       bool            `json:"dry"`
	// The imported smtp notifier often had its password in the old container's environment
	// (AUTHELIA_NOTIFIER_SMTP_PASSWORD_FILE): give it here, or keep the current notifier.
	SMTPPassword string `json:"smtpPassword"`
	KeepNotifier bool   `json:"keepNotifier"`
}

type optChange struct {
	Path   string `json:"path"`
	From   string `json:"from"`
	To     string `json:"to"`
	Secret bool   `json:"secret,omitempty"`
}

func (a *App) readImportFile(r *http.Request, f *authImportFile) (string, string, error) {
	if f.Path != "" {
		if !a.auth.can(r, "system") {
			return "", "", errors.New("서버의 파일을 읽으려면 「연결·시스템」 권한이 필요합니다")
		}
		p := filepath.Clean(f.Path)
		if !filepath.IsAbs(p) || a.pathDenied(p) {
			return "", "", errors.New("읽을 수 없는 경로입니다")
		}
		fi, err := os.Stat(p)
		if err != nil || fi.IsDir() || fi.Size() > 1<<20 {
			return "", "", fmt.Errorf("%s 을(를) 읽지 못했습니다 (1MB 이하 파일만)", p)
		}
		b, err := os.ReadFile(p)
		return string(b), filepath.Base(p), err
	}
	if len(f.Content) > 1<<20 {
		return "", "", errors.New("1MB 이하 파일만 가져올 수 있습니다")
	}
	return strings.ReplaceAll(f.Content, "\r\n", "\n"), f.Name, nil
}

// importOptions: the catalog values of the imported file that differ from the current one.
func importOptions(cur, imp string) (set map[string]string, notifier string, changes []optChange, skipped []string) {
	set, changes, skipped = map[string]string{}, []optChange{}, []string{}
	ce, ie := yamlEntries(cur), yamlEntries(imp)
	for _, o := range autheliaOpts {
		e := yFind(ie, o.Path)
		if e == nil || e.ValStart < 0 || e.Block {
			continue
		}
		if strings.Contains(e.Value, "{{") {
			skipped = append(skipped, o.Path)
			continue
		}
		if _, err := aOptRaw(&o, e.Value); err != nil {
			skipped = append(skipped, o.Path)
			continue
		}
		from := ""
		if c := yFind(ce, o.Path); c != nil && c.ValStart >= 0 {
			from = c.Value
		}
		if from == e.Value {
			continue
		}
		set[o.Path] = e.Value
		ch := optChange{Path: o.Path, From: from, To: e.Value}
		if o.Type == "secret" {
			ch.Secret, ch.From, ch.To = true, "", ""
		}
		changes = append(changes, ch)
	}
	curN, impN := "", ""
	for _, n := range []string{"smtp", "filesystem"} {
		if yamlHas(cur, "notifier."+n) && curN == "" {
			curN = n
		}
		if yamlHas(imp, "notifier."+n) && impN == "" {
			impN = n
		}
	}
	if impN != "" && impN != curN {
		notifier = impN
		changes = append(changes, optChange{Path: "notifier", From: curN, To: impN})
	}
	return
}

// templateRefs: {{ … }} templates in a file (they must resolve inside this Authelia container).
func templateRefs(text string) []string {
	var out []string
	seen := map[string]bool{}
	for _, l := range strings.Split(text, "\n") {
		for {
			i := strings.Index(l, "{{")
			if i < 0 {
				break
			}
			j := strings.Index(l[i:], "}}")
			if j < 0 {
				break
			}
			t := strings.TrimSpace(l[i : i+j+2])
			if !seen[t] {
				seen[t] = true
				out = append(out, t)
			}
			l = l[i+j+2:]
		}
	}
	return out
}

// smtpNeedsPassword: the smtp notifier logs in (a username) but neither the file nor this
// container's environment holds the password — Authelia's startup check would then fail
// against the mail server and the import would be rolled back.
func smtpNeedsPassword(st Settings, text string) bool {
	if !yamlHas(text, "notifier.smtp") {
		return false
	}
	if u, _ := yamlGet(text, "notifier.smtp.username"); strings.Trim(u, `'" `) == "" {
		return false
	}
	if p, ok := yamlGet(text, "notifier.smtp.password"); ok && strings.Trim(p, `'" `) != "" {
		return false
	}
	if !autheliaInDocker(st) || st.AutheliaCtr == "" {
		return false // the environment is unknown: say nothing rather than block
	}
	ctx, cancel := withTimeout(10 * time.Second)
	defer cancel()
	env, err := docker(ctx, nil, nil, "inspect", "-f", "{{range .Config.Env}}{{println .}}{{end}}", st.AutheliaCtr)
	if err != nil {
		return false
	}
	for _, l := range strings.Split(env, "\n") {
		l = strings.TrimSpace(l)
		if strings.HasPrefix(l, "AUTHELIA_NOTIFIER_SMTP_PASSWORD_FILE=") || strings.HasPrefix(l, "AUTHELIA_NOTIFIER_SMTP_PASSWORD=") {
			return false
		}
	}
	return true
}

var reSecretRef = regexp.MustCompile(`secret\s+"([^"]+)"`)

// templateProblems: why the {{ … }} templates of an imported configuration.yml cannot resolve
// in this Authelia container — the template filter is off, or a secret file it reads is missing.
// Only definite answers count: an unreadable inspect or a container without `test` says nothing.
func templateProblems(st Settings, refs []string) []string {
	if len(refs) == 0 || !autheliaInDocker(st) || st.AutheliaCtr == "" {
		return nil
	}
	var out []string
	ctx, cancel := withTimeout(10 * time.Second)
	defer cancel()
	if env, err := docker(ctx, nil, nil, "inspect", "-f", "{{range .Config.Env}}{{println .}}{{end}}", st.AutheliaCtr); err == nil {
		f := ""
		for _, l := range strings.Split(env, "\n") {
			if v, ok := strings.CutPrefix(strings.TrimSpace(l), "X_AUTHELIA_CONFIG_FILTERS="); ok {
				f = v
			}
		}
		if !strings.Contains(f, "template") {
			out = append(out, fmt.Sprintf("이 Authelia 컨테이너(%s)는 템플릿 필터가 꺼져 있어 {{ … }}를 풀지 못합니다. 컨테이너에 환경변수 X_AUTHELIA_CONFIG_FILTERS=template 이 있어야 합니다.", st.AutheliaCtr))
		}
	}
	var missing []string
	seen := map[string]bool{}
	for _, t := range refs {
		for _, m := range reSecretRef.FindAllStringSubmatch(t, -1) {
			p := m[1]
			if seen[p] || !strings.HasPrefix(p, "/") {
				continue
			}
			seen[p] = true
			if _, err := ctrExec(st.AutheliaCtr, nil, "test", "-r", p); err != nil && strings.Contains(err.Error(), "exit status 1") {
				missing = append(missing, p)
			}
		}
	}
	if len(missing) > 0 {
		out = append(out, fmt.Sprintf("가져온 파일이 읽는 비밀 파일 %d개가 이 컨테이너에 없습니다: %s. 같은 경로에 파일을 두거나 「설정 항목만」으로 가져오세요.", len(missing), strings.Join(missing, ", ")))
	}
	return out
}

func (a *App) postAutheliaImport(w http.ResponseWriter, r *http.Request) {
	var in authImportReq
	if err := readJSON(r, &in); err != nil {
		fail(w, 400, err)
		return
	}
	if in.Config == nil && in.Users == nil {
		fail(w, 400, errors.New("가져올 파일이 없습니다"))
		return
	}
	if in.Config != nil && !a.auth.can(r, "system") {
		fail(w, 403, errors.New("configuration.yml 가져오기에는 「연결·시스템」 권한이 필요합니다"))
		return
	}
	if in.Users != nil && !a.auth.can(r, "authelia_users") {
		fail(w, 403, errors.New("사용자 가져오기에는 「Authelia 사용자」 권한이 필요합니다"))
		return
	}
	if in.Mode == "" {
		in.Mode = "options"
	}
	if in.UsersMode == "" {
		in.UsersMode = "merge"
	}
	if in.Mode != "options" && in.Mode != "replace" || in.UsersMode != "merge" && in.UsersMode != "replace" {
		fail(w, 400, errors.New("mode: options|replace, usersMode: merge|replace"))
		return
	}
	d := a.store.Snapshot()
	st := d.Settings
	res := map[string]any{"dry": in.Dry}
	var notes []string

	// ---- configuration.yml
	var cfgNew string
	var cfgCur []byte
	var rulesSvcs []*Service
	var rulesChanged []string
	if in.Config != nil {
		imp, name, err := a.readImportFile(r, in.Config)
		if err != nil {
			fail(w, 400, err)
			return
		}
		if len(yamlEntries(imp)) == 0 {
			fail(w, 400, fmt.Errorf("%s 은(는) Authelia 설정 파일이 아닌 것 같습니다", name))
			return
		}
		if cfgCur, err = os.ReadFile(st.AutheliaConfig); err != nil {
			fail(w, 400, fmt.Errorf("현재 configuration.yml 을(를) 읽지 못했습니다 — Authelia 탭 › 연결에서 경로를 먼저 정하세요: %v", err))
			return
		}
		info := map[string]any{"name": name, "mode": in.Mode}
		switch in.Mode {
		case "options":
			set, notifier, changes, skipped := importOptions(string(cfgCur), imp)
			if in.KeepNotifier {
				for k := range set {
					if strings.HasPrefix(k, "notifier.") {
						delete(set, k)
					}
				}
				notifier = ""
				kept := changes[:0]
				for _, ch := range changes {
					if ch.Path != "notifier" && !strings.HasPrefix(ch.Path, "notifier.") {
						kept = append(kept, ch)
					}
				}
				changes = kept
			}
			if len(set) > 0 || notifier != "" {
				if cfgNew, _, err = applyAutheliaOptions(string(cfgCur), set, nil, notifier, st.AutheliaCtrDir); err != nil {
					fail(w, 400, fmt.Errorf("가져온 값으로 설정을 만들지 못했습니다: %v", err))
					return
				}
			}
			info["changes"], info["skipped"] = changes, skipped
			if len(skipped) > 0 {
				notes = append(notes, fmt.Sprintf("템플릿이거나 형식이 다른 항목 %d개는 건너뜁니다: %s", len(skipped), strings.Join(skipped, ", ")))
			}
		case "replace":
			live := ExtractAccessControl(string(cfgCur))
			if live == "" {
				live = GenerateAccessControl(d)
			}
			cfgNew = ReplaceAccessControl(imp, live)
			info["lines"] = len(strings.Split(imp, "\n"))
			info["templates"] = templateRefs(imp)
			notes = append(notes, "access_control 블록은 길목이 서비스 설정으로 만든 것으로 바꿉니다")
			if refs := templateRefs(imp); len(refs) > 0 {
				notes = append(notes, fmt.Sprintf("템플릿 %d개는 이 Authelia 컨테이너 안에서 풀려야 합니다 (파일·환경변수가 없으면 검증에서 막히고 적용되지 않습니다)", len(refs)))
			}
		}
		if in.SMTPPassword != "" && cfgNew != "" && yamlHas(cfgNew, "notifier.smtp") {
			if cfgNew, _, err = applyAutheliaOptions(cfgNew, map[string]string{"notifier.smtp.password": in.SMTPPassword}, nil, "", st.AutheliaCtrDir); err != nil {
				fail(w, 400, err)
				return
			}
		}
		if cfgNew == string(cfgCur) {
			cfgNew = ""
		}
		if cfgNew != "" && smtpNeedsPassword(st, cfgNew) {
			info["smtpPassword"] = true
			if !in.Dry {
				fail(w, 400, errors.New("가져온 메일(SMTP) 설정에 비밀번호가 없습니다 — 비밀번호를 넣거나 「지금 알림 설정 유지」를 고르세요"))
				return
			}
		}
		info["unchanged"] = cfgNew == ""
		res["config"] = info
		if in.Rules {
			// a copy of the services: the imported rules set policy / groups of Authelia-gated ones
			for _, s := range d.Services {
				c := *s
				c.Authelia.Groups = append([]string{}, s.Authelia.Groups...)
				rulesSvcs = append(rulesSvcs, &c)
			}
			if _, err := ApplyAccessControlToImport(imp, rulesSvcs, st); err != nil {
				fail(w, 400, err)
				return
			}
			for i, s := range rulesSvcs {
				o := d.Services[i]
				if s.Authelia.Policy != o.Authelia.Policy || strings.Join(s.Authelia.Groups, ",") != strings.Join(o.Authelia.Groups, ",") {
					rulesChanged = append(rulesChanged, s.Subdomain)
				}
			}
			res["rules"] = map[string]any{"services": rulesChanged}
		}
	}

	// ---- users_database.yml
	var usersNew []byte
	var usersCur []byte
	newGroups := []string{}
	if in.Users != nil {
		imp, name, err := a.readImportFile(r, in.Users)
		if err != nil {
			fail(w, 400, err)
			return
		}
		iu, err := parseUsersYAML([]byte(imp))
		if err != nil {
			fail(w, 400, fmt.Errorf("%s: %v", name, err))
			return
		}
		a.usersMu.Lock()
		defer a.usersMu.Unlock()
		if usersCur, err = os.ReadFile(st.AutheliaUsers); err != nil {
			fail(w, 400, fmt.Errorf("현재 users_database.yml 을(를) 읽지 못했습니다 — Authelia 탭 › 연결에서 경로를 먼저 정하세요: %v", err))
			return
		}
		cu, err := LoadUsers(st.AutheliaUsers)
		if err != nil {
			fail(w, 400, err)
			return
		}
		add, upd, same, del := []string{}, []string{}, []string{}, []string{}
		out := map[string]*AUser{}
		if in.UsersMode == "merge" {
			for k, v := range cu {
				out[k] = v
			}
		}
		for n, u := range iu {
			c, ok := cu[n]
			switch {
			case !ok:
				add = append(add, n)
				out[n] = u
			case userEqual(c, u):
				same = append(same, n)
				out[n] = c
			case in.UsersMode == "replace" || in.Overwrite:
				upd = append(upd, n)
				out[n] = u
			default:
				same = append(same, n) // kept as it is (overwrite off)
			}
		}
		if in.UsersMode == "replace" {
			for n := range cu {
				if _, ok := iu[n]; !ok {
					del = append(del, n)
				}
			}
		}
		known := d.groupSet()
		gs := map[string]bool{}
		for _, u := range out {
			for _, g := range u.Groups {
				if !known[g] && !gs[g] {
					gs[g] = true
					newGroups = append(newGroups, g)
				}
			}
		}
		for _, l := range [][]string{add, upd, same, del, newGroups} {
			sort.Strings(l)
		}
		if len(add)+len(upd)+len(del) > 0 {
			if usersNew, err = MarshalUsers(out); err != nil {
				fail(w, 500, err)
				return
			}
		}
		res["users"] = map[string]any{"name": name, "add": add, "update": upd, "same": same, "remove": del, "newGroups": newGroups, "mode": in.UsersMode}
	}
	res["notes"] = notes
	// What blocks the import, found before anything is written: the preview runs the same
	// validation as the import, so a file Authelia would refuse is never offered for import.
	problems := []string{}
	var refs []string
	if in.Config != nil && in.Mode == "replace" {
		refs = templateRefs(cfgNew)
	}
	if in.Dry {
		if cfgNew != "" {
			if err := validateAutheliaConfig(st, cfgNew); err != nil {
				problems = append(problems, templateProblems(st, refs)...)
				res["validateError"] = err.Error()
			}
		}
		res["problems"] = problems
		writeJSON(w, 200, res)
		return
	}

	// ---- apply: configuration → users → service rules
	var log []string
	ok := true
	var failErr error
	if cfgNew != "" {
		lines, err := a.applyAutheliaFile("config", st.AutheliaConfig, "configuration.yml", cfgNew, cfgCur)
		log = append(log, lines...)
		if err != nil {
			ok, failErr = false, err
			problems = append(problems, templateProblems(st, refs)...)
		}
	}
	res["problems"] = problems
	if ok && usersNew != nil {
		if len(newGroups) > 0 {
			_ = a.store.Update(func(x *Data) error {
				have := x.groupSet()
				for _, g := range newGroups {
					if !have[g] {
						x.AGroups = append(x.AGroups, AGroup{Name: g, Desc: "Authelia 사용자 파일에서 가져옴"})
					}
				}
				return nil
			})
		}
		lines, err := a.applyAutheliaFile("users", st.AutheliaUsers, "users_database.yml", string(usersNew), usersCur)
		log = append(log, lines...)
		if err != nil {
			ok, failErr = false, err
		}
	}
	if ok && len(rulesChanged) > 0 {
		_ = a.store.Update(func(x *Data) error {
			by := map[string]*Service{}
			for _, s := range rulesSvcs {
				by[s.ID] = s
			}
			for _, s := range x.Services {
				if n := by[s.ID]; n != nil && s.Authelia.Enabled {
					s.Authelia.Policy, s.Authelia.Groups = n.Authelia.Policy, n.Authelia.Groups
				}
			}
			x.markDirty("Authelia 규칙 가져오기")
			return nil
		})
		log = append(log, fmt.Sprintf("• 서비스 %d개의 정책·그룹을 가져온 규칙으로 바꿨습니다 (적용 대기)", len(rulesChanged)))
	}
	res["ok"], res["log"] = ok, log
	if failErr != nil {
		res["error"] = failErr.Error()
	}
	level := "info"
	if !ok {
		level = "warn"
	}
	a.auth.audit(r, "audit", level, "Authelia 설정 가져오기", "", map[bool]string{true: "Authelia 설정 가져오기 완료", false: "Authelia 설정 가져오기 실패 — 되돌림"}[ok],
		map[string]any{"config": in.Config != nil, "users": in.Users != nil, "mode": in.Mode, "usersMode": in.UsersMode, "rules": len(rulesChanged)})
	writeJSON(w, 200, res)
}

func userEqual(a, b *AUser) bool {
	return a.Password == b.Password && a.DisplayName == b.DisplayName && a.Email == b.Email && a.Disabled == b.Disabled &&
		strings.Join(a.Groups, ",") == strings.Join(b.Groups, ",")
}
