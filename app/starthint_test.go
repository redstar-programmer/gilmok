package main

import (
	"strings"
	"testing"
)

// A crashed Authelia that the restart policy brought back: the useful lines are the first run's
// error / fatal, not the tail (the next run's trace output) — the case behind a confusing report.
func TestFailureLinesAndHint(t *testing.T) {
	log := strings.Join([]string{
		`time="x" level=trace msg="Dialing Startup Check Connection" provider=notifier`,
		`time="x" level=error msg="Error occurred running a startup check" error="dial tcp: i/o timeout" provider=notification`,
		`time="x" level=fatal msg="The following providers had errors during startup: notification"`,
		`time="y" level=trace msg="Performing Startup Check" provider=storage`,
		`time="y" level=trace msg="Performing Startup Check" provider=user`,
		`time="y" level=trace msg="Dialing Startup Check Connection" provider=notifier`,
	}, "\n")
	got := failureLines(log, 8)
	if !strings.Contains(got, "i/o timeout") || !strings.Contains(got, "level=fatal") || strings.Contains(got, "level=trace") {
		t.Fatalf("failure lines:\n%s", got)
	}
	if h := autheliaStartHint(got); !strings.Contains(h, "SMTP") {
		t.Fatalf("hint: %q", h)
	}
	if h := autheliaStartHint(`level=error msg="Error occurred running a startup check" provider=storage`); !strings.Contains(h, "encryption_key") {
		t.Fatalf("storage hint: %q", h)
	}
	if failureLines("a\nb\nc", 2) != "b\nc" {
		t.Fatal("no error lines → the tail")
	}
}

// The real Authelia line (seen in a probe container) carries caller= and a Go stack= — dropped.
func TestFailureLinesDropStack(t *testing.T) {
	l := `time="x" level=error msg="Error occurred running a startup check" caller="github.com/a/startup.go:104 doStartupCheck" error="failed to dial connection: connection refused" provider=notification stack="github.com/a/startup.go:104 doStartupCheck\ngithub.com/b \"q\" c"`
	got := failureLines(l, 8)
	if strings.Contains(got, "stack=") || strings.Contains(got, "caller=") || !strings.Contains(got, "connection refused") || !strings.Contains(got, "provider=notification") {
		t.Fatalf("%s", got)
	}
}
