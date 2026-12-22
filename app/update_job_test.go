package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// UPD-10: the image update runs in the background — recreating Caddy cuts the connection of a
// screen that reaches Gilmok through it, so the answer must not depend on that one request.
func TestUpdateJobBackground(t *testing.T) {
	f := newFullApp(t)
	boss := f.admin(t)
	stack := t.TempDir()
	os.WriteFile(filepath.Join(stack, "docker-compose.yml"), []byte("services:\n  authelia:\n    image: authelia/authelia\n"), 0o644)
	installFakeDocker(t, func(args []string, _ []byte) (string, error) {
		j := strings.Join(args, " ")
		switch {
		case strings.Contains(j, "{{json .Config.Labels}}"):
			return `{"com.docker.compose.project":"auth","com.docker.compose.service":"authelia"}`, nil
		case strings.Contains(j, "{{.Id}}"):
			return "id-1", nil
		case strings.Contains(j, "{{.Config.Image}}|{{.Image}}"):
			return "authelia/authelia:latest|sha256:img", nil
		case strings.HasPrefix(j, "compose") && strings.Contains(j, " pull"):
			time.Sleep(2500 * time.Millisecond) // longer than POST waits
			return "pulled", nil
		case strings.HasPrefix(j, "compose"), strings.HasPrefix(j, "image"), strings.HasPrefix(j, "tag"):
			return "ok", nil
		}
		return "", fmt.Errorf("unexpected %s", j)
	})
	_ = f.app.store.Update(func(d *Data) error {
		d.Settings.AutheliaCtr, d.Settings.AutheliaStackDir, d.Settings.AutheliaService = "auth", stack, "authelia"
		return nil
	})

	m := boss.must(200, "POST", "/api/system/update", `{"target":"authelia"}`)
	if m["running"] != true || m["target"] != "authelia" {
		t.Fatalf("a long update must answer at once and keep running: %v", m)
	}
	// a second one while the first runs is refused
	if code, _ := boss.do("POST", "/api/system/update", `{"target":"caddy"}`); code != 409 {
		t.Fatalf("second update: %d", code)
	}
	deadline := time.Now().Add(10 * time.Second)
	for m["running"] == true && time.Now().Before(deadline) {
		time.Sleep(200 * time.Millisecond)
		m = boss.must(200, "GET", "/api/system/update", "")
	}
	if m["running"] == true || m["ok"] != true {
		t.Fatalf("result: %v", m)
	}
	if log, _ := m["log"].([]any); len(log) == 0 {
		t.Fatalf("log missing: %v", m)
	}
	// unknown target: 400 straight away
	if code, _ := boss.do("POST", "/api/system/update", `{"target":"x"}`); code != 400 {
		t.Fatalf("unknown target: %d", code)
	}
}
