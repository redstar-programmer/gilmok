package main

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// MIG-R (real Docker, GM_REAL_DOCKER=1 and the dev stack's gm-test-authelia): a fresh managed
// Authelia takes over the dev Authelia — secrets (_FILE), OIDC templates, users, DB — and starts.
func TestRealAutheliaMigrate(t *testing.T) {
	if os.Getenv("GM_REAL_DOCKER") != "1" {
		t.Skip("set GM_REAL_DOCKER=1 to run against the local Docker")
	}
	const from, ctr = "gm-test-authelia", "gm-mig-authelia"
	if out, _ := exec.Command("docker", "inspect", "-f", "{{.State.Status}}", from).CombinedOutput(); strings.TrimSpace(string(out)) != "running" {
		t.Skip("the dev stack (gm-test-authelia) is not running")
	}
	f := newFullApp(t)
	dockerRun = runDocker
	dir := t.TempDir()
	t.Cleanup(func() {
		exec.Command("docker", "compose", "--project-directory", dir, "-f", filepath.Join(dir, "compose.yml"), "down").Run()
	})
	rec := &ManagedStack{Name: "authelia", Container: ctr, Network: "gmtest", Dir: dir, HostDir: filepath.ToSlash(dir), Options: map[string]string{"portal": "auth", "adminUser": "admin"}, Installed: time.Now()}
	f.set(func(d *Data) {
		d.Settings.Domain = "example.test"
		d.Stacks = map[string]*ManagedStack{"authelia": rec}
	})
	k := stackKinds["authelia"]
	o := map[string]string{"portal": "auth", "adminUser": "admin", "secretPassword": "fresh-password-1"}
	if err := k.render(f.app, o, dir, rec.HostDir, rec.Network, ctr, func(string, ...any) {}); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if out, err := stackCompose(ctx, k, dir, nil, "up", "-d"); err != nil {
		t.Fatalf("fresh up: %s", out)
	}
	if err := k.verify(f.app, ctr); err != nil {
		t.Fatalf("fresh start: %v", err)
	}

	p, err := f.app.planAutheliaMigrate(ctx, from, true)
	if err != nil {
		t.Fatal(err)
	}
	for _, it := range p.Items {
		t.Logf("%-6s %s → %s (%d B) %s", it.Kind, it.From, it.To, it.Size, it.Note)
	}
	for _, w := range p.Warnings {
		t.Logf("warn: %s", w)
	}
	var lines []string
	err = f.app.runAutheliaMigrate(p, true, func(s string, a ...any) { lines = append(lines, strings.TrimSpace(fmt.Sprintf(s, a...))) })
	t.Log(strings.Join(lines, "\n"))
	if err != nil {
		t.Fatalf("migrate: %v", err)
	}
	users, _ := LoadUsers(filepath.Join(dir, "config", "users_database.yml"))
	if users["admin"] != nil || len(users) == 0 {
		t.Fatalf("users not moved: %v", users)
	}
	if b, _ := os.ReadFile(filepath.Join(dir, "migrated.env")); !strings.Contains(string(b), "X_AUTHELIA_CONFIG_FILTERS") {
		t.Fatalf("migrated.env:\n%s", b)
	}
	for _, l := range lines {
		if strings.Contains(l, "fresh-password-1") {
			t.Fatal("a secret in the job log")
		}
	}
}
