package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// 「길목이 설치한 것 / 기존 컨테이너」: managed values in /api/stacks, switching to the managed stack,
// and importing the Caddyfile of an existing container (mounted or only inside the container).
func TestStackUseAndCaddyImportSources(t *testing.T) {
	f := newFullApp(t)
	stackDir := filepath.Join(f.dir, "stacks", "caddy")
	os.MkdirAll(filepath.Join(stackDir, "conf"), 0o755)
	host := t.TempDir() // the old Caddy's folder, as Gilmok sees it (Gilmok runs on the host here)
	old := "{\n\temail old@example.com\n}\n\nphotos.example.com {\n\treverse_proxy immich:2283\n}\n"
	os.WriteFile(filepath.Join(host, "Caddyfile"), []byte(old), 0o644)
	mounts, _ := json.Marshal([]map[string]string{{"Type": "bind", "Source": host, "Destination": "/etc/caddy"}})
	inside := "{\n\temail in@example.com\n}\n\nmovies.example.com {\n\treverse_proxy jelly:8096\n}\n"
	installFakeDocker(t, func(args []string, stdin []byte) (string, error) {
		j := strings.Join(args, " ")
		switch {
		case strings.HasPrefix(j, "inspect") && strings.Contains(j, "old-caddy"):
			return fmt.Sprintf(`%s|"caddy"|["run","--config","/etc/caddy/Caddyfile"]|[]|running`, mounts), nil
		case strings.HasPrefix(j, "inspect") && strings.Contains(j, "baked-caddy"):
			return `[]|"caddy"|["run","--config","/srv/Caddyfile"]|[]|running`, nil
		case strings.HasPrefix(j, "exec baked-caddy cat /srv/Caddyfile"):
			return inside, nil
		case strings.HasPrefix(j, "inspect"), strings.HasPrefix(j, "ps"):
			return "", fmt.Errorf("no such container")
		}
		return "", fmt.Errorf("unexpected: %s", j)
	})
	f.set(func(d *Data) {
		d.Settings.Domain, d.Settings.UseCaddy, d.Settings.CaddyContainer = "example.com", true, "old-caddy"
		d.Stacks = map[string]*ManagedStack{"caddy": {Name: "caddy", Container: "gilmok-caddy", Dir: stackDir}}
	})
	c := f.admin(t)

	// the stack list says what the managed Caddy uses
	m := c.must(200, "GET", "/api/stacks", "")
	ms := m["stacks"].(map[string]any)["caddy"].(map[string]any)["settings"].(map[string]any)
	if ms["caddyContainer"] != "gilmok-caddy" || !strings.HasSuffix(ms["caddyfilePath"].(string), filepath.Join("conf", "Caddyfile")) || ms["caddyfileInCtr"] != "/etc/caddy/Caddyfile" {
		t.Fatalf("managed settings: %v", ms)
	}

	// import from an existing container: its mounted file
	m = c.must(200, "POST", "/api/import", `{"container":"old-caddy"}`)
	if m["imported"].(float64) != 1 || !strings.Contains(f.app.store.Snapshot().Settings.CaddyBase, "old@example.com") {
		t.Fatalf("container import: %v", m)
	}
	// a container whose Caddyfile is only inside it: read with cat
	m = c.must(200, "POST", "/api/import", `{"container":"baked-caddy"}`)
	d := f.app.store.Snapshot()
	// (with a Gilmok-installed Caddy an existing base is kept: only the sites come in)
	if len(d.Services) != 1 || d.Services[0].Subdomain != "movies" {
		t.Fatalf("cat import: %v %+v", m, d.Services)
	}
	// a server path: allowed outside Gilmok's data, refused inside it and for bad names
	m = c.must(200, "POST", "/api/import", fmt.Sprintf(`{"path":%q}`, filepath.Join(host, "Caddyfile")))
	if f.app.store.Snapshot().Services[0].Subdomain != "photos" {
		t.Fatalf("path import: %v", m)
	}
	os.WriteFile(filepath.Join(f.dir, "x.Caddyfile"), []byte(old), 0o644)
	if code, _ := c.do("POST", "/api/import", fmt.Sprintf(`{"path":%q}`, filepath.Join(f.dir, "x.Caddyfile"))); code != 400 {
		t.Fatalf("data folder: %d", code)
	}
	if code, _ := c.do("POST", "/api/import", `{"container":"bad name;rm"}`); code != 400 {
		t.Fatalf("bad container name: %d", code)
	}

	// use the managed Caddy: settings point at it
	c.must(200, "POST", "/api/stacks/caddy/use", "{}")
	st := f.app.store.Snapshot().Settings
	if st.CaddyContainer != "gilmok-caddy" || st.CaddyfilePath != filepath.Join(stackDir, "conf", "Caddyfile") || st.CaddyMode != "docker" {
		t.Fatalf("use: %+v", st)
	}
	if code, _ := c.do("POST", "/api/stacks/authelia/use", "{}"); code != 404 {
		t.Fatalf("use without install: %d", code)
	}
	// a viewer can do neither
	v := f.user(t, c, "viewer5", "viewer")
	if code, _ := v.do("POST", "/api/stacks/caddy/use", "{}"); code != 403 {
		t.Fatalf("viewer use: %d", code)
	}
	if code, _ := v.do("POST", "/api/import", `{"container":"old-caddy"}`); code != 403 {
		t.Fatalf("viewer import: %d", code)
	}
}
