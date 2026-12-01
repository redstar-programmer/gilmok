package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// RECOV-01: with the app running, the command leaves a request the app applies — new password,
// 2FA cleared, lockouts and sessions gone; RECOV-02: with no app, it changes the data file itself.
func TestRecoveryCLI(t *testing.T) {
	f := newFullApp(t)
	boss := f.admin(t)
	enableTOTP(t, boss)
	// lock the account out
	for i := 0; i < 12; i++ {
		f.app.auth.noteFail("127.0.0.1|boss")
	}
	stop := make(chan struct{})
	go func() { // the running app's watcher
		for {
			select {
			case <-stop:
				return
			default:
				f.app.takeRecovery(filepath.Join(f.dir, "recovery.req"), filepath.Join(f.dir, "recovery.res"))
				time.Sleep(50 * time.Millisecond)
			}
		}
	}()
	out, _ := os.CreateTemp(t.TempDir(), "out")
	defer out.Close()
	if err := cliResetPassword(f.dir, []string{"--password", "recovered passphrase 2026", "--clear-2fa"}, out, 3*time.Second); err != nil {
		t.Fatal(err)
	}
	close(stop)
	b, _ := os.ReadFile(out.Name())
	if strings.Contains(string(b), "recovered passphrase") {
		t.Error("RECOV-01 a chosen password was printed")
	}
	if code, _ := boss.do("GET", "/api/state", ""); code != 401 {
		t.Errorf("RECOV-01 the old session survived: %d", code)
	}
	c := f.client(t)
	c.must(200, "POST", "/api/auth/login", `{"name":"boss","password":"recovered passphrase 2026"}`) // no code: 2FA cleared, not locked
	var sec bool
	for _, e := range f.events(t, "security") {
		if e.Action == "auth.cli.reset" && e.Level == "critical" {
			sec = true
		}
	}
	if !sec {
		t.Error("RECOV-01 no security event")
	}
	// RECOV-02: no running app → the file itself; a generated password must be changed
	out2, _ := os.CreateTemp(t.TempDir(), "out")
	defer out2.Close()
	if err := cliResetPassword(f.dir, []string{"--user", "boss"}, out2, 300*time.Millisecond); err != nil {
		t.Fatal(err)
	}
	b, _ = os.ReadFile(out2.Name())
	if !strings.Contains(string(b), "임시 비밀번호:") {
		t.Fatalf("RECOV-02 output: %s", b)
	}
	st, err := OpenStore(filepath.Join(f.dir, "gilmok.json"))
	if err != nil {
		t.Fatal(err)
	}
	if d := st.Snapshot(); !d.account("boss").MustChange {
		t.Error("RECOV-02 a generated password is not marked temporary")
	}
	if _, err := os.Stat(filepath.Join(f.dir, "recovery.req")); err == nil {
		t.Error("RECOV-02 the request file was left behind")
	}
	// bad input
	if err := cliResetPassword(f.dir, []string{"--user", "nobody"}, out2, time.Millisecond); err == nil {
		t.Error("RECOV unknown account accepted")
	}
	if err := cliResetPassword(f.dir, []string{"--password", "short"}, out2, time.Millisecond); err == nil {
		t.Error("RECOV weak password accepted")
	}
}
