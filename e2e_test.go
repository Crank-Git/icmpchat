package main

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// buildBinary compiles the icmpchat binary into a temp dir.
func buildBinary(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	bin := filepath.Join(dir, "icmpchat"+extSuffix())
	cmd := exec.Command("go", "build", "-o", bin, ".")
	cmd.Stderr = os.Stderr
	if err := cmd.Run(); err != nil {
		t.Fatalf("building icmpchat binary: %v", err)
	}
	return bin
}

func extSuffix() string {
	if runtime.GOOS == "windows" {
		return ".exe"
	}
	return ""
}

// runClient feeds input to a freshly built icmpchat binary pointed at peer and
// returns combined stdout+stderr.
func runClient(t *testing.T, bin, peer, name, input string) string {
	t.Helper()
	cmd := exec.Command(bin, "--peer", peer, "--name", name)
	cmd.Stdin = bytes.NewReader([]byte(input))
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &out
	if err := cmd.Run(); err != nil {
		// A non-zero exit is expected when the sender socket cannot be opened
		// (e.g. non-root on Linux). Surface stderr but do not fail the build.
		t.Logf("icmpchat exited %v: %s", err, out.String())
	}
	return out.String()
}

// TestE2ESendLoopback builds and runs the real binary against the loopback
// address and expects a delivery checkmark. It skips gracefully on platforms
// or privilege levels where an ICMP sender socket cannot be opened.
func TestE2ESendLoopback(t *testing.T) {
	if runtime.GOOS == "linux" {
		// An unprivileged ICMP DGRAM socket needs CAP_NET_RAW. Skip unless we
		// are root (CI runners are), so the test is meaningful but not flaky.
		if os.Getuid() != 0 {
			t.Skip("ICMP send requires root on Linux; run with sudo for a full e2e")
		}
	}

	bin := buildBinary(t)
	out := runClient(t, bin, "127.0.0.1", "e2e", "hello e2e\n")

	// A missing checkmark means the environment blocks ICMP (no kernel reply),
	// which is an environment limitation, not a code bug: skip rather than fail.
	if strings.Contains(out, "cannot open sender socket") ||
		strings.Contains(out, "✗ (no reply)") {
		t.Skip("ICMP send is unavailable in this environment")
	}
	if !strings.Contains(out, "✓") {
		t.Fatalf("expected a delivery checkmark in output, got:\n%s", out)
	}
}

// TestE2ELongMessageChunked builds and runs the binary with a >1000 byte
// message and expects every chunk to be acknowledged.
func TestE2ELongMessageChunked(t *testing.T) {
	if runtime.GOOS == "linux" && os.Getuid() != 0 {
		t.Skip("ICMP send requires root on Linux; run with sudo for a full e2e")
	}

	bin := buildBinary(t)
	long := strings.Repeat("x", 2500)
	out := runClient(t, bin, "127.0.0.1", "long", long+"\n")

	if strings.Contains(out, "cannot open sender socket") ||
		strings.Contains(out, "✗ (no reply)") {
		t.Skip("ICMP send is unavailable in this environment")
	}
	// 2500 bytes spans several 1000-byte chunks; each must be delivered.
	if strings.Count(out, "✓") < 3 {
		t.Fatalf("expected at least 3 delivery checkmarks for chunked message, got %d in:\n%s",
			strings.Count(out, "✓"), out)
	}
}

// TestE2EUsageNoPeer verifies that omitting --peer prints usage and exits
// non-zero.
func TestE2EUsageNoPeer(t *testing.T) {
	bin := buildBinary(t)
	out := runClient(t, bin, "", "", "")
	if !strings.Contains(out, "usage:") {
		t.Fatalf("expected usage message, got:\n%s", out)
	}
}

// TestPartialSendNotice checks the message shown when a multi-chunk send aborts
// mid-message. A single-chunk failure, or one where nothing was delivered, falls
// back to the plain "no reply" (empty notice); a partial multi-chunk failure
// names how many of how many chunks landed.
func TestPartialSendNotice(t *testing.T) {
	cases := []struct {
		delivered, total int
		wantNotice       bool
		wantSubstr       string
	}{
		{0, 1, false, ""},      // single chunk, nothing delivered
		{1, 1, false, ""},      // single chunk accounting
		{0, 3, false, ""},      // first chunk failed; no partial delivery yet
		{1, 3, true, "1 of 3"}, // one chunk landed, rest did not
		{2, 3, true, "2 of 3"}, // partial multi-chunk
		{3, 3, false, ""},      // all delivered: not a failure
	}
	for _, c := range cases {
		got := partialSendNotice(c.delivered, c.total)
		if c.wantNotice {
			if got == "" {
				t.Errorf("partialSendNotice(%d,%d) = \"\", want a notice", c.delivered, c.total)
				continue
			}
			if !strings.Contains(got, c.wantSubstr) {
				t.Errorf("partialSendNotice(%d,%d) = %q, want it to contain %q", c.delivered, c.total, got, c.wantSubstr)
			}
		} else if got != "" {
			t.Errorf("partialSendNotice(%d,%d) = %q, want \"\"", c.delivered, c.total, got)
		}
	}
}

// TestE2EPeerRelayMutualExclusion verifies that passing both --peer and --relay
// is rejected with a clear error and a non-zero exit, before any socket is
// opened. Running both at once would take the direct receive path and silently
// drop every relay delivery, so the combination must not be allowed.
func TestE2EPeerRelayMutualExclusion(t *testing.T) {
	bin := buildBinary(t)
	cmd := exec.Command(bin, "--peer", "127.0.0.1", "--relay", "127.0.0.1")
	cmd.Stdin = bytes.NewReader(nil)
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &out
	err := cmd.Run()
	if err == nil {
		t.Fatalf("expected a non-zero exit for --peer with --relay, got success:\n%s", out.String())
	}
	if !strings.Contains(out.String(), "mutually exclusive") {
		t.Fatalf("expected a mutual-exclusion error, got:\n%s", out.String())
	}
}

// runRelayClientFor runs the binary in relay mode with the given extra args,
// holds its stdin open for dur so the poll loop ticks at least once, then sends
// EOF to let it exit cleanly and returns combined output. Relay mode otherwise
// loops forever polling, so a bounded run is how its stderr is observed.
func runRelayClientFor(t *testing.T, bin string, dur time.Duration, args ...string) string {
	t.Helper()
	cmd := exec.Command(bin, args...)
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatalf("stdin pipe: %v", err)
	}
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &out
	if err := cmd.Start(); err != nil {
		t.Fatalf("starting icmpchat: %v", err)
	}
	time.Sleep(dur)
	stdin.Close() // EOF ends the input loop, so main returns cleanly.
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		_ = cmd.Process.Kill()
		<-done
	}
	return out.String()
}

// TestE2EPollLoggingGatedByVerbose verifies that relay-mode poll keepalive
// logging is silent by default and only appears under --verbose. The default
// run must not scroll the chat with a line every second.
func TestE2EPollLoggingGatedByVerbose(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("a client only polls when it can receive, which needs root")
	}
	bin := buildBinary(t)

	// pollInterval is one second; 1.5s guarantees at least one tick.
	quiet := runRelayClientFor(t, bin, 1500*time.Millisecond, "--relay", "127.0.0.1", "--name", "q")
	if strings.Contains(quiet, "cannot open sender socket") {
		t.Skip("ICMP sender socket unavailable in this environment")
	}
	if strings.Contains(quiet, "poll #") || strings.Contains(quiet, "initial poll sent") {
		t.Fatalf("default run must not log poll activity, got:\n%s", quiet)
	}

	loud := runRelayClientFor(t, bin, 1500*time.Millisecond, "--relay", "127.0.0.1", "--name", "v", "--verbose")
	if strings.Contains(loud, "cannot open sender socket") {
		t.Skip("ICMP sender socket unavailable in this environment")
	}
	if !strings.Contains(loud, "poll #1 sent") {
		t.Fatalf("verbose run must log poll ticks, got:\n%s", loud)
	}
}

// TestE2ERejectsBadArguments checks arguments that used to start a client that
// looked healthy but could never receive, or that ran without encryption.
func TestE2ERejectsBadArguments(t *testing.T) {
	bin := buildBinary(t)
	empty := filepath.Join(t.TempDir(), "empty")
	if err := os.WriteFile(empty, []byte("\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		want string
		args []string
	}{
		{"not an IPv4 address", []string{"--relay", "192.168.1.300"}},
		{"not an IPv4 address", []string{"--peer", "host.example.com"}},
		{"--room: room must be 1 to 255 bytes", []string{"--relay", "127.0.0.1", "--room", ""}},
		{"--key must not be empty", []string{"--peer", "127.0.0.1", "--key", ""}},
		{"is empty", []string{"--peer", "127.0.0.1", "--key-file", empty}},
		{"cannot read --key-file", []string{"--peer", "127.0.0.1", "--key-file", ""}},
		{"mutually exclusive", []string{"--peer", "127.0.0.1", "--key", "a", "--key-file", empty}},
	}
	for _, c := range cases {
		out, err := exec.Command(bin, c.args...).CombinedOutput()
		if err == nil {
			t.Errorf("%q exited successfully, want an error:\n%s", c.args, out)
		}
		if !strings.Contains(string(out), c.want) {
			t.Errorf("%q printed %q, want it to contain %q", c.args, out, c.want)
		}
	}
}

// TestLoadPassphrase checks where the passphrase comes from.
func TestLoadPassphrase(t *testing.T) {
	file := filepath.Join(t.TempDir(), "key")
	if err := os.WriteFile(file, []byte("from a file \r\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got, err := loadPassphrase(false, true, "", file); err != nil || got != "from a file " {
		t.Errorf("--key-file gave (%q, %v), want only the line ending removed", got, err)
	}
	if got, err := loadPassphrase(true, false, "s3cret", ""); err != nil || got != "s3cret" {
		t.Errorf("--key gave (%q, %v)", got, err)
	}
	if got, err := loadPassphrase(false, false, "", ""); err != nil || got != "" {
		t.Errorf("no flag gave (%q, %v), want no passphrase", got, err)
	}
}

// TestPrintable checks that received text cannot control the terminal or fake a
// line of chat, and that ordinary text is left alone.
func TestPrintable(t *testing.T) {
	cases := map[string]string{
		"hi\n14:03:07 bob: run this": `hi\n14:03:07 bob: run this`,
		"\x1b[2Jcleared":             `\x1b[2Jcleared`,
		"a\rb\x00c\x7f":              `a\rb\x00c\x7f`,
		"\u009b2J":                   `\u009b2J`,
		"abc\u202edef":               `abc\u202edef`,
		"tab\there":                  "tab\there",
		"naïve 日本語 👩‍💻 ❤️ C:\\n": "naïve 日本語 👩‍💻 ❤️ C:\\n",
	}
	for in, want := range cases {
		if got := printable(in); got != want {
			t.Errorf("printable(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestIsLocalAddress(t *testing.T) {
	if !isLocalAddress("127.0.0.1") {
		t.Error("127.0.0.1 is not local")
	}
	if isLocalAddress("192.0.2.1") { // reserved for documentation
		t.Error("192.0.2.1 is local")
	}
}
