package main

// guardedClient: an HTTP client for addresses a user typed (notification webhooks, blocklist
// subscriptions). The URL check at save time only sees the name, so the address is checked again
// when the connection is made — after DNS and after every redirect:
//   - never: link-local (169.254/16 = cloud metadata, fe80::/10), unspecified, multicast
//   - publicOnly: also loopback, private ranges and 100.64/10 (Tailscale / CGNAT)
// Redirects: at most 3, and an https request may not be redirected to http.

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"syscall"
	"time"
)

var errGuardedAddr = errors.New("허용되지 않는 주소로 연결하려 했습니다")

func guardedIPOK(ip net.IP, publicOnly bool) bool {
	if ip == nil || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast() || ip.IsUnspecified() || ip.IsInterfaceLocalMulticast() {
		return false
	}
	if v4 := ip.To4(); v4 != nil && v4[0] == 169 && v4[1] == 254 {
		return false
	}
	if publicOnly && (ip.IsLoopback() || ip.IsPrivate() || cgnat.Contains(ip)) {
		return false
	}
	return true
}

func guardedClient(timeout time.Duration, publicOnly bool) *http.Client {
	d := &net.Dialer{Timeout: 10 * time.Second, Control: func(network, address string, _ syscall.RawConn) error {
		host, _, err := net.SplitHostPort(address)
		if err != nil {
			return err
		}
		if !guardedIPOK(net.ParseIP(host), publicOnly) {
			return fmt.Errorf("%w (%s)", errGuardedAddr, host)
		}
		return nil
	}}
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.Proxy = nil // the address check must see the real destination
	tr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		return d.DialContext(ctx, network, addr)
	}
	return &http.Client{Timeout: timeout, Transport: tr, CheckRedirect: func(req *http.Request, via []*http.Request) error {
		if len(via) >= 3 {
			return errors.New("리디렉트가 너무 많습니다")
		}
		if via[0].URL.Scheme == "https" && req.URL.Scheme != "https" {
			return errors.New("https 주소가 http로 리디렉트되었습니다")
		}
		if blockedHost(req.URL.Hostname()) {
			return fmt.Errorf("%w (%s)", errGuardedAddr, req.URL.Hostname())
		}
		return nil
	}}
}
