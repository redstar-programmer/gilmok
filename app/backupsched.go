package main

// Scheduled settings backups: once a day at BackupHour (local time) the same file "설정 내보내기"
// gives (no secrets, no accounts) is written to <data>/backups/config/, keeping the newest
// BackupKeep files. A failure is a system event (→ notification "backup.failed").

import (
	"encoding/json"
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

var reConfigBackup = regexp.MustCompile(`^gilmok-config-\d{8}-\d{6}\.json$`)

func (a *App) configBackupDir() string { return filepath.Join(a.dataDir, "backups", "config") }

// writeConfigBackup writes one backup now and prunes the old ones.
func (a *App) writeConfigBackup(why string) (string, error) {
	d := a.store.Snapshot()
	b, err := json.MarshalIndent(configFrom(d), "", "  ")
	if err != nil {
		return "", err
	}
	dir := a.configBackupDir()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	name := "gilmok-config-" + time.Now().Format("20060102-150405") + ".json"
	if err := os.WriteFile(filepath.Join(dir, name), b, 0o600); err != nil {
		return "", err
	}
	keep := d.Settings.BackupKeep
	if keep <= 0 {
		keep = 14
	}
	list, _ := a.configBackups()
	for i := keep; i < len(list); i++ {
		_ = os.Remove(filepath.Join(dir, list[i].Name))
	}
	a.logEvent("system", "info", "backup.ok", name, "설정 백업을 저장했습니다 ("+why+")", nil)
	return name, nil
}

type configBackupInfo struct {
	Name string    `json:"name"`
	Size int64     `json:"size"`
	Time time.Time `json:"time"`
}

// configBackups: newest first
func (a *App) configBackups() ([]configBackupInfo, error) {
	ents, err := os.ReadDir(a.configBackupDir())
	if err != nil {
		if os.IsNotExist(err) {
			return []configBackupInfo{}, nil
		}
		return nil, err
	}
	out := []configBackupInfo{}
	for _, e := range ents {
		if !reConfigBackup.MatchString(e.Name()) {
			continue
		}
		if fi, err := e.Info(); err == nil {
			out = append(out, configBackupInfo{e.Name(), fi.Size(), fi.ModTime()})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name > out[j].Name })
	return out, nil
}

// backupLoop: checks every 10 minutes whether today's backup is due.
func (a *App) backupLoop() {
	for {
		time.Sleep(10 * time.Minute)
		a.backupTick(time.Now())
	}
}

func (a *App) backupTick(now time.Time) {
	st := a.store.Snapshot().Settings
	if !st.BackupDaily || now.Hour() != st.BackupHour {
		return
	}
	today := "gilmok-config-" + now.Format("20060102") + "-"
	list, _ := a.configBackups()
	for _, b := range list {
		if strings.HasPrefix(b.Name, today) {
			return // already done today
		}
	}
	if _, err := a.writeConfigBackup("매일 자동"); err != nil {
		a.logEvent("system", "error", "backup.fail", a.configBackupDir(), "예약 설정 백업에 실패했습니다: "+oneLine(err.Error()), nil)
	}
}

// ---------------------------------------------------------------- API

func (a *App) getConfigBackups(w http.ResponseWriter, r *http.Request) {
	list, err := a.configBackups()
	if err != nil {
		fail(w, 500, err)
		return
	}
	writeJSON(w, 200, map[string]any{"backups": list, "dir": a.configBackupDir()})
}

func (a *App) postConfigBackupNow(w http.ResponseWriter, r *http.Request) {
	name, err := a.writeConfigBackup("지금 백업")
	if err != nil {
		fail(w, 500, fmt.Errorf("백업하지 못했습니다: %w", err))
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "name": name})
}

// GET /api/config/backups/{name}: one backup file (the same content as an export)
func (a *App) getConfigBackupFile(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	if !reConfigBackup.MatchString(name) {
		fail(w, 400, errors.New("백업 파일 이름이 올바르지 않습니다"))
		return
	}
	b, err := os.ReadFile(filepath.Join(a.configBackupDir(), name))
	if err != nil {
		fail(w, 404, errors.New("백업이 없습니다"))
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="`+name+`"`)
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write(b)
}
