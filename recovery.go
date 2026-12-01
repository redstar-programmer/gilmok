package main

// Emergency account recovery from the host:
//
//	docker exec <container> gilmok reset-password [--user NAME] [--password PW] [--clear-2fa]
//
// Whoever can run docker exec already controls the host, so this asks nothing more. The command
// does not touch the data file while Gilmok runs (the running app would overwrite it): it leaves a
// request (<data>/recovery.req, the new password's hash — never the password) that the running app
// applies within a second and answers in <data>/recovery.res. When no app answers (it is stopped),
// the command applies the change to the data file itself.
//
// Effects: new password (a generated one must be changed at the next login), the account is
// enabled, its lockouts and sessions end, trusted devices stop working (new password = new stamp),
// with --clear-2fa the authenticator and recovery codes are removed. A critical security event
// records it.

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

type recoveryReq struct {
	Nonce    string `json:"nonce"`
	User     string `json:"user"`
	Hash     string `json:"hash"`
	Temp     bool   `json:"temp"` // generated: must change at the next login
	Clear2FA bool   `json:"clear2fa"`
	Ts       int64  `json:"ts"`
}

type recoveryRes struct {
	Nonce string `json:"nonce"`
	OK    bool   `json:"ok"`
	Err   string `json:"err,omitempty"`
}

// runCLI handles a command-line subcommand; false = start the server as usual.
func runCLI(args []string) bool {
	if len(args) < 2 {
		return false
	}
	switch args[1] {
	case "reset-password":
		if err := cliResetPassword(env("GM_DATA", "/data"), args[2:], os.Stdout, 8*time.Second); err != nil {
			fmt.Fprintln(os.Stderr, "오류:", err)
			os.Exit(1)
		}
		return true
	case "help", "-h", "--help":
		fmt.Println("사용법: gilmok reset-password [--user 이름] [--password 새비밀번호] [--clear-2fa]")
		return true
	}
	return false
}

func cliResetPassword(dataDir string, args []string, out *os.File, wait time.Duration) error {
	fs := flag.NewFlagSet("reset-password", flag.ContinueOnError)
	user := fs.String("user", "", "계정 이름 (비우면 관리자가 한 명일 때 그 계정)")
	pw := fs.String("password", "", "새 비밀번호 (비우면 임시 비밀번호를 만들고 다음 로그인 때 바꾸게 함)")
	clear := fs.Bool("clear-2fa", false, "2단계 인증(인증 앱·복구 코드)도 지움")
	if err := fs.Parse(args); err != nil {
		return err
	}
	store, err := OpenStore(filepath.Join(dataDir, "gilmok.json"))
	if err != nil {
		return fmt.Errorf("데이터를 읽지 못했습니다: %w", err)
	}
	d := store.Snapshot()
	name := strings.ToLower(strings.TrimSpace(*user))
	if name == "" {
		var admins []string
		for _, a := range d.Accounts {
			if !a.Bootstrap && d.permsOf(a)["accounts"] {
				admins = append(admins, a.Name)
			}
		}
		sort.Strings(admins)
		if len(admins) != 1 {
			return fmt.Errorf("관리자 계정이 %d개입니다 — --user 로 고르세요 (%s)", len(admins), strings.Join(admins, ", "))
		}
		name = admins[0]
	}
	if d.account(name) == nil {
		return fmt.Errorf("계정 %q가 없습니다", name)
	}
	plain, temp := *pw, false
	if plain == "" {
		plain, temp = randomPassword(), true
	} else if err := validatePassword(name, plain); err != nil {
		return err
	}
	hash, err := HashPassword(plain)
	if err != nil {
		return err
	}
	nb := make([]byte, 8)
	_, _ = rand.Read(nb)
	req := recoveryReq{Nonce: hex.EncodeToString(nb), User: name, Hash: hash, Temp: temp, Clear2FA: *clear, Ts: time.Now().UnixMilli()}
	reqPath, resPath := filepath.Join(dataDir, "recovery.req"), filepath.Join(dataDir, "recovery.res")
	b, _ := json.Marshal(req)
	if err := os.WriteFile(reqPath, b, 0o600); err != nil {
		return fmt.Errorf("요청 파일을 쓰지 못했습니다: %w", err)
	}
	applied := false
	for end := time.Now().Add(wait); time.Now().Before(end); time.Sleep(200 * time.Millisecond) {
		rb, err := os.ReadFile(resPath)
		if err != nil {
			continue
		}
		var res recoveryRes
		if json.Unmarshal(rb, &res) != nil || res.Nonce != req.Nonce {
			continue
		}
		_ = os.Remove(resPath)
		if !res.OK {
			return errors.New(res.Err)
		}
		applied = true
		break
	}
	if !applied {
		// nobody answered: Gilmok is not running — change the data file directly
		_ = os.Remove(reqPath)
		if err := store.Update(func(d *Data) error { return applyRecovery(d, req) }); err != nil {
			return err
		}
	}
	fmt.Fprintf(out, "계정 %s 의 비밀번호를 바꿨습니다.\n", name)
	if temp {
		fmt.Fprintf(out, "임시 비밀번호: %s\n(다음 로그인 때 새 비밀번호로 바꾸게 됩니다)\n", plain)
	}
	if *clear {
		fmt.Fprintln(out, "2단계 인증(인증 앱·복구 코드)을 지웠습니다. 로그인한 뒤 다시 설정하세요.")
	}
	fmt.Fprintln(out, "이 계정의 로그인 잠금·세션·신뢰 기기는 모두 풀렸습니다.")
	return nil
}

// applyRecovery changes the account in the data (shared by the running app and the CLI).
func applyRecovery(d *Data, req recoveryReq) error {
	x := d.account(req.User)
	if x == nil {
		return fmt.Errorf("계정 %q가 없습니다", req.User)
	}
	if !strings.HasPrefix(req.Hash, "$argon2id$") {
		return errors.New("잘못된 요청입니다")
	}
	x.Hash, x.MustChange, x.PwChanged, x.Disabled, x.Bootstrap = req.Hash, req.Temp, time.Now(), false, false
	x.Trusted = nil
	if req.Clear2FA {
		x.TOTP, x.TOTPPending, x.Recovery, x.TOTPLast = "", "", nil, 0
	}
	return nil
}

// recoveryWatch: the running app applies a request left by the CLI (checked every second).
func (a *App) recoveryWatch() {
	reqPath, resPath := filepath.Join(a.dataDir, "recovery.req"), filepath.Join(a.dataDir, "recovery.res")
	for {
		time.Sleep(time.Second)
		a.takeRecovery(reqPath, resPath)
	}
}

func (a *App) takeRecovery(reqPath, resPath string) {
	b, err := os.ReadFile(reqPath)
	if err != nil {
		return
	}
	_ = os.Remove(reqPath)
	var req recoveryReq
	res := recoveryRes{}
	if json.Unmarshal(b, &req) != nil || req.Nonce == "" || time.Since(time.UnixMilli(req.Ts)) > time.Minute {
		res.Err = "요청이 오래됐거나 잘못됐습니다 — 다시 실행하세요"
	} else {
		res.Nonce = req.Nonce
		if err := a.store.Update(func(d *Data) error { return applyRecovery(d, req) }); err != nil {
			res.Err = err.Error()
		} else {
			res.OK = true
			if a.auth != nil {
				a.auth.mu.Lock()
				for k := range a.auth.fails {
					if strings.HasSuffix(k, "|"+req.User) || k == globalKey {
						delete(a.auth.fails, k)
					}
				}
				a.auth.mu.Unlock()
				a.auth.revokeUser(req.User, nil)
			}
			what := "비밀번호 재설정"
			if req.Clear2FA {
				what += " + 2단계 인증 삭제"
			}
			a.logEvent("security", "critical", "auth.cli.reset", req.User, what+" — 서버 명령(gilmok reset-password)으로 복구했습니다", nil)
		}
	}
	out, _ := json.Marshal(res)
	_ = os.WriteFile(resPath, out, 0o600)
}
