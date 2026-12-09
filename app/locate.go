package main

// Where are an existing container's config files, as Gilmok sees them?
//
//   GET /api/docker/locate?kind=authelia|caddy&container=<name>   — 「연결·시스템」 permission
//
// The user picks a running Caddy / Authelia; Gilmok reads that container (docker inspect): the path
// it loads (its --config argument, else the image default), then its mounts turn that into a host
// path, and Gilmok's own mounts turn the host path into the path Gilmok reads and writes. For
// Authelia the users file comes from configuration.yml (authentication_backend.file.path).
//
// When the host folder is not mounted into Gilmok, the answer says which folder to add — Gilmok
// cannot reach files it does not see, and editing them through `docker exec` would bypass the
// in-place write that single-file binds need (CLAUDE.md 함정 2).

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path"
	"regexp"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

type LocatedFile struct {
	Key    string `json:"key"`    // the Settings key it fills
	Label  string `json:"label"`  // e.g. configuration.yml
	InCtr  string `json:"inCtr"`  // inside the target container
	Host   string `json:"host"`   // on the host ("" = not on a mount: inside the image)
	Local  string `json:"local"`  // where Gilmok reads it ("" = Gilmok cannot see it)
	Exists bool   `json:"exists"` // Local exists
	Volume string `json:"volume,omitempty"`
}

type Located struct {
	Container string            `json:"container"`
	Kind      string            `json:"kind"`
	State     string            `json:"state"`
	Files     []LocatedFile     `json:"files"`
	Settings  map[string]string `json:"settings"`        // keys to fill (only what was found)
	Mount     []string          `json:"mount,omitempty"` // host folders to mount into Gilmok, if any
	Notes     []string          `json:"notes,omitempty"`
}

type ctrMount struct {
	Type        string
	Name        string
	Source      string
	Destination string
}

func (a *App) getDockerLocate(w http.ResponseWriter, r *http.Request) {
	if !a.auth.can(r, "system") {
		fail(w, 403, errors.New("「연결·시스템」 권한이 필요합니다"))
		return
	}
	kind, ctr := r.URL.Query().Get("kind"), strings.TrimSpace(r.URL.Query().Get("container"))
	if kind != "authelia" && kind != "caddy" {
		fail(w, 400, errors.New("kind 는 authelia 또는 caddy"))
		return
	}
	if !reStackCtr.MatchString(ctr) {
		fail(w, 400, errors.New("컨테이너 이름이 올바르지 않습니다"))
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	out, err := a.locateFiles(ctx, kind, ctr)
	if err != nil {
		fail(w, 404, err)
		return
	}
	writeJSON(w, 200, out)
}

func (a *App) locateFiles(ctx context.Context, kind, ctr string) (Located, error) {
	out := Located{Container: ctr, Kind: kind, Settings: map[string]string{}}
	raw, err := docker(ctx, nil, nil, "inspect", "-f", `{{json .Mounts}}|{{json .Path}}|{{json .Args}}|{{json .Config.Env}}|{{.State.Status}}`, ctr)
	if err != nil {
		return out, fmt.Errorf("%s 컨테이너를 찾지 못했습니다", ctr)
	}
	parts := strings.SplitN(strings.TrimSpace(raw), "|", 5)
	if len(parts) < 5 {
		return out, errors.New("docker inspect 결과를 읽지 못했습니다")
	}
	var mounts []ctrMount
	var cmdPath string
	var args, envs []string
	_ = json.Unmarshal([]byte(parts[0]), &mounts)
	_ = json.Unmarshal([]byte(parts[1]), &cmdPath)
	_ = json.Unmarshal([]byte(parts[2]), &args)
	_ = json.Unmarshal([]byte(parts[3]), &envs)
	out.State = parts[4]
	argv := append([]string{cmdPath}, args...)

	// Gilmok's own view: inside a container its mounts, on the host the path itself
	inCtr := a.store.Snapshot().SelfName != ""
	var self []mountInfo
	if inCtr {
		if self, err = selfMounts(); err != nil {
			out.Notes = append(out.Notes, err.Error())
		}
	}
	mountSet := map[string]bool{}
	resolve := func(key, label, p string) LocatedFile {
		f := LocatedFile{Key: key, Label: label, InCtr: p}
		m := mountFor(p, mounts)
		if m == nil {
			return f
		}
		rest := strings.TrimPrefix(path.Clean(p), strings.TrimRight(m.Destination, "/"))
		f.Host = strings.TrimRight(m.Source, "/\\") + rest
		if m.Type == "volume" {
			f.Volume = m.Name
		}
		f.Host = hostFromDaemon(normHost(f.Host)) // D:\x → d:/x, Docker Desktop daemon form → host form
		disp := f.Host
		if inCtr {
			if l, ok := localFor(f.Host, self); ok {
				f.Local = l
			}
		} else {
			f.Local = disp
		}
		if f.Local != "" {
			if fi, err := os.Stat(f.Local); err == nil && !fi.IsDir() {
				f.Exists = true
			}
		}
		if !f.Exists && inCtr {
			dir := hostFromDaemon(normHost(strings.TrimRight(m.Source, "/\\")))
			if m.Type == "bind" && dir != "" {
				if path.Clean(p) == path.Clean(m.Destination) { // single-file bind: mount the folder that holds it
					dir = path.Dir(dir)
				}
				if !mountSet[dir] {
					mountSet[dir] = true
					out.Mount = append(out.Mount, dir)
				}
			}
		}
		return f
	}

	switch kind {
	case "authelia":
		cfg := argValue(argv, "--config", "-c")
		if i := strings.IndexByte(cfg, ','); i >= 0 {
			cfg = cfg[:i] // several files: the first holds access_control in a usual setup
		}
		if cfg == "" {
			cfg = envValue(envs, "X_AUTHELIA_CONFIG")
		}
		if cfg == "" {
			cfg = "/config/configuration.yml"
		}
		cf := resolve("autheliaConfig", "configuration.yml", cfg)
		out.Files = append(out.Files, cf)
		out.Settings["autheliaCtrDir"] = path.Dir(cfg)
		users := ""
		if cf.Exists {
			if b, err := os.ReadFile(cf.Local); err == nil {
				users = autheliaUsersPath(b)
			}
		} else if out.State == "running" {
			if b, err := docker(ctx, nil, nil, "exec", ctr, "cat", cfg); err == nil {
				users = autheliaUsersPath([]byte(b))
			}
		}
		if users == "" {
			users = path.Join(path.Dir(cfg), "users_database.yml")
			out.Notes = append(out.Notes, "configuration.yml 에서 authentication_backend.file.path 를 찾지 못해 같은 폴더의 users_database.yml 로 보았습니다")
		}
		uf := resolve("autheliaUsers", "users_database.yml", users)
		out.Files = append(out.Files, uf)
	case "caddy":
		cfg := argValue(argv, "--config", "-c")
		if cfg == "" {
			cfg = "/etc/caddy/Caddyfile"
		}
		out.Settings["caddyfileInCtr"] = cfg
		out.Files = append(out.Files, resolve("caddyfilePath", "Caddyfile", cfg))
	}
	for _, f := range out.Files {
		if f.Exists {
			out.Settings[f.Key] = f.Local
		}
		if f.Host == "" {
			out.Notes = append(out.Notes, fmt.Sprintf("%s 가 마운트된 폴더가 아니라 컨테이너 이미지 안에 있습니다 — 길목이 고칠 수 없으니 그 파일을 호스트 폴더로 마운트해 쓰세요", f.InCtr))
		} else if f.Volume != "" && !f.Exists && inCtr {
			out.Notes = append(out.Notes, fmt.Sprintf("이름 있는 볼륨 %s 안에 있습니다 — 길목 compose에도 같은 볼륨을 마운트하세요 (예: %s:/stacks/%s)", f.Volume, f.Volume, kind))
		}
	}
	return out, nil
}

// mountFor: the mount holding p (longest destination prefix).
func mountFor(p string, ms []ctrMount) *ctrMount {
	p = path.Clean(p)
	var best *ctrMount
	for i := range ms {
		d := strings.TrimRight(ms[i].Destination, "/")
		if d == "" {
			continue
		}
		if (p == d || strings.HasPrefix(p, d+"/")) && (best == nil || len(d) > len(strings.TrimRight(best.Destination, "/"))) {
			best = &ms[i]
		}
	}
	return best
}

// argValue: "--config x", "--config=x", "-c x".
func argValue(argv []string, names ...string) string {
	for i, a := range argv {
		for _, n := range names {
			if a == n && i+1 < len(argv) {
				return argv[i+1]
			}
			if v, ok := strings.CutPrefix(a, n+"="); ok {
				return v
			}
		}
	}
	return ""
}

func envValue(env []string, key string) string {
	for _, e := range env {
		if v, ok := strings.CutPrefix(e, key+"="); ok {
			return v
		}
	}
	return ""
}

var reUsersPath = regexp.MustCompile(`(?m)^authentication_backend:.*\n(?:[ \t#].*\n|\n)*?[ \t]+file:.*\n(?:[ \t#].*\n|\n)*?[ \t]+path:[ \t]*['"]?([^'"\s#]+)`)

// autheliaUsersPath: authentication_backend.file.path ("" when not a file backend / unreadable).
func autheliaUsersPath(b []byte) string {
	var c struct {
		AuthenticationBackend struct {
			File struct {
				Path string `yaml:"path"`
			} `yaml:"file"`
		} `yaml:"authentication_backend"`
	}
	p := ""
	if yaml.Unmarshal(b, &c) == nil {
		p = c.AuthenticationBackend.File.Path
	} else if m := reUsersPath.FindSubmatch(b); m != nil {
		p = string(m[1]) // {{ secret }} templates are not plain YAML — read the one key by its layout
	}
	p = strings.TrimSpace(p)
	if !strings.HasPrefix(p, "/") || strings.Contains(p, "{{") {
		return ""
	}
	return path.Clean(p)
}
