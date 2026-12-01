package main

import (
	"os"
	"strings"
	"testing"
	"time"
)

// BACKUP-01: once a day at the chosen hour, newest N kept; BACKUP-02: list / download / now need
// 「구성 변경」 and the file has no secrets.
func TestScheduledBackups(t *testing.T) {
	f := newFullApp(t)
	boss := f.admin(t)
	viewer := f.user(t, boss, "viewer4", "viewer")
	f.set(func(d *Data) {
		d.Settings.BackupDaily, d.Settings.BackupHour, d.Settings.BackupKeep = true, 3, 2
		d.ProxySecret = "proxy-secret-value"
	})
	at := time.Date(2026, 12, 1, 3, 10, 0, 0, time.Local)
	f.app.backupTick(at.Add(-time.Hour)) // not the hour
	if l, _ := f.app.configBackups(); len(l) != 0 {
		t.Fatalf("BACKUP-01 wrong hour wrote %d", len(l))
	}
	f.app.backupTick(at)
	f.app.backupTick(at.Add(20 * time.Minute)) // same day: nothing more
	if l, _ := f.app.configBackups(); len(l) != 1 {
		t.Fatalf("BACKUP-01 daily: %d files", len(l))
	}
	for i := 0; i < 3; i++ {
		time.Sleep(1100 * time.Millisecond) // file names are per second
		boss.must(200, "POST", "/api/config/backups", "")
	}
	list := boss.must(200, "GET", "/api/config/backups", "")["backups"].([]any)
	if len(list) != 2 {
		t.Fatalf("BACKUP-01 keep 2: %d", len(list))
	}
	name := list[0].(map[string]any)["name"].(string)
	body := boss.raw("GET", "/api/config/backups/"+name, "").Body.String()
	if !strings.Contains(body, `"format"`) || strings.Contains(body, "proxy-secret-value") {
		t.Errorf("BACKUP-02 file content: %s", truncate(body, 200))
	}
	if code, _ := viewer.do("GET", "/api/config/backups", ""); code != 403 {
		t.Errorf("BACKUP-02 a viewer listed backups: %d", code)
	}
	if code, _ := boss.do("GET", "/api/config/backups/..%2Fgilmok.json", ""); code != 400 && code != 404 {
		t.Errorf("BACKUP-02 traversal: %d", code)
	}
	// a failure is a system event
	os.RemoveAll(f.app.configBackupDir())
	os.WriteFile(f.app.configBackupDir(), []byte("x"), 0o600) // a file where the folder should be
	f.app.backupTick(at.AddDate(0, 0, 1))
	var failed bool
	for _, e := range f.events(t, "system") {
		if e.Action == "backup.fail" {
			failed = true
		}
	}
	if !failed {
		t.Error("BACKUP-01 a failed backup left no event")
	}
}
