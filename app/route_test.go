package main

import (
	"errors"
	"net"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Without the Docker socket (plain `docker run -p`), host-published ports are still recognized via
// the container's default route; other addresses on the network stay refused.
func TestDefaultRouteGateway(t *testing.T) {
	p := filepath.Join(t.TempDir(), "route")
	// 172.17.0.1 as little-endian hex = 010011AC
	os.WriteFile(p, []byte("Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n"+
		"eth0\t00000000\t010011AC\t0003\t0\t0\t0\t00000000\t0\t0\t0\n"+
		"eth0\t000011AC\t00000000\t0001\t0\t0\t0\t0000FFFF\t0\t0\t0\n"), 0o644)
	old := procNetRoute
	procNetRoute = p
	defer func() { procNetRoute = old }()

	gws := defaultRouteGateways()
	if len(gws) != 1 || !gws[0].Equal(net.ParseIP("172.17.0.1")) {
		t.Fatalf("gateways = %v", gws)
	}

	procNetRoute = filepath.Join(t.TempDir(), "missing")
	if g := defaultRouteGateways(); g != nil {
		t.Fatalf("no route file should give nothing: %v", g)
	}
}

// A container on two networks (the user's compose default + the proxy network): Docker may forward
// the host-published port through the second network's gateway. If the Docker socket did not answer
// at start, that gateway must still be learned later — not only after a restart.
func TestGatewayRetryAfterDockerFailure(t *testing.T) {
	p := filepath.Join(t.TempDir(), "route")
	os.WriteFile(p, []byte("Iface\tDestination\tGateway \tFlags\n"+
		"eth0\t00000000\t010012AC\t0003\n"), 0o644) // default route via 172.18.0.1
	oldRoute, oldIn := procNetRoute, inContainer
	procNetRoute, inContainer = p, func() bool { return true }
	defer func() { procNetRoute, inContainer = oldRoute, oldIn }()
	restore := setSelfName("")
	defer restore()
	selfMu.Lock()
	selfFixed, selfNameErr = false, nil
	selfMu.Unlock()

	up := false
	installFakeDocker(t, func(args []string, _ []byte) (string, error) {
		if !up {
			return "", errors.New("Cannot connect to the Docker daemon")
		}
		if strings.Contains(strings.Join(args, " "), "{{.Name}}") {
			return "/gilmok\n", nil
		}
		return `{"gilmok_default":{"Gateway":"172.18.0.1"},"reverseproxy":{"Gateway":"172.19.0.1"}}`, nil
	})
	store, _ := OpenStore(filepath.Join(t.TempDir(), "g.json"))
	a := newAuth(&App{store: store})
	req := func() access {
		r := httptest.NewRequest("GET", "/", nil)
		r.RemoteAddr = "172.19.0.1:5555"
		return a.checkAccess(r)
	}
	if acc := req(); acc.ok {
		t.Fatal("without Docker only the default route's gateway is known")
	}
	up = true
	// a minute later (both caches of the failed lookup are short)
	a.gwAt = a.gwAt.Add(-time.Minute)
	selfMu.Lock()
	selfTried = selfTried.Add(-time.Minute)
	selfMu.Unlock()
	if acc := req(); !acc.ok || acc.via != "direct" {
		t.Fatalf("second network's gateway after Docker came up: %+v", acc)
	}
	if n, _ := hostnameSelf(); n != "gilmok" {
		t.Fatalf("self name = %q", n)
	}
}
