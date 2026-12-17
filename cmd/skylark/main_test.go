package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/betulaydurmuss/skylark/internal/demo"
	"github.com/betulaydurmuss/skylark/internal/pcap"
)

func call(args ...string) (int, string, string) {
	var out, errb bytes.Buffer
	code := run(args, &out, &errb)
	return code, out.String(), errb.String()
}

// demoFiles writes the demo capture and its policy.
func demoFiles(t *testing.T) (pcapFile, policyFile string) {
	t.Helper()
	dir := t.TempDir()
	pcapFile, policyFile = filepath.Join(dir, "demo.pcap"), filepath.Join(dir, "demo.policy")
	if code, out, stderr := call("demo", "-o", pcapFile, "-policy-out", policyFile); code != 0 {
		t.Fatal(out, stderr)
	}
	return pcapFile, policyFile
}

func TestUsage(t *testing.T) {
	if code, _, stderr := call(); code != 2 || !strings.Contains(stderr, "audit") || !strings.Contains(stderr, "never sends a frame") {
		t.Fatalf("%d %s", code, stderr)
	}
	if code, out, _ := call("version"); code != 0 || out != "skylark dev\n" {
		t.Fatal(out)
	}
	if code, _, _ := call("nope"); code != 2 {
		t.Fatal("unknown command")
	}
	for _, args := range [][]string{{"audit"}, {"networks"}, {"clients"}, {"channels"}, {"learn"}, {"policy"}, {"network", "x.pcap"}} {
		if code, _, _ := call(args...); code != 2 {
			t.Errorf("%v: %d", args, code)
		}
	}
}

func TestAudit(t *testing.T) {
	file, pol := demoFiles(t)
	code, out, _ := call("audit", "-policy", pol, file)
	if code != 0 || !strings.Contains(out, "under attack") || !strings.Contains(out, "evil-twin") || !strings.Contains(out, "policy demo.policy") {
		t.Fatalf("%d\n%s", code, out)
	}
	code, out, _ = call("audit", "-format", "json", "-code", "probe-leak", file)
	var v struct {
		Summary  struct{ Networks int }
		Findings []struct{ Code, Subject string }
	}
	if code != 0 || json.Unmarshal([]byte(out), &v) != nil || v.Summary.Networks != 71 || len(v.Findings) < 3 || v.Findings[0].Code != "probe-leak" {
		t.Fatalf("%d %s", code, out)
	}
	if code, _, _ := call("audit", "-policy", pol, "-fail-on", "bad", file); code != 1 {
		t.Fatal("an attacked link should fail -fail-on bad")
	}
	for _, args := range [][]string{{"-fail-on", "info"}, {"-level", "loud"}, {"-code", "nope"}, {"-format", "xml"}, {"-policy", filepath.Join(t.TempDir(), "none")}} {
		if code, _, stderr := call(append(append([]string{"audit"}, args...), file)...); code != 1 || stderr == "" {
			t.Errorf("%v: %d %s", args, code, stderr)
		}
	}
	code, out, _ = call("audit", "-format", "markdown", "-limit", "1", file, filepath.Join(filepath.Dir(file), "*.pcap"))
	if code != 0 || !strings.Contains(out, "# Wireless audit: 2 captures") {
		t.Fatalf("two files: %d\n%s", code, out)
	}
}

func TestAuditStdin(t *testing.T) {
	file, _ := demoFiles(t)
	f, err := os.Open(file)
	if err != nil {
		t.Fatal(err)
	}
	old := os.Stdin
	os.Stdin = f
	defer func() { os.Stdin = old; f.Close() }()
	if code, out, _ := call("networks", "-"); code != 0 || !strings.Contains(out, "Studio Net") {
		t.Fatalf("%d %s", code, out)
	}
}

func TestBadFiles(t *testing.T) {
	dir := t.TempDir()
	text := filepath.Join(dir, "notes.txt")
	_ = os.WriteFile(text, []byte("these are not packets"), 0o600)
	if code, _, stderr := call("audit", text); code != 1 || !strings.Contains(stderr, "not a pcap") {
		t.Fatalf("%d %s", code, stderr)
	}
	if code, _, stderr := call("audit", filepath.Join(dir, "*.nothing")); code != 1 || !strings.Contains(stderr, "no files match") {
		t.Fatal(stderr)
	}
	if code, _, _ := call("audit", filepath.Join(dir, "missing.pcap")); code != 1 {
		t.Fatal("missing file")
	}
	file, _ := demoFiles(t)
	data, _ := os.ReadFile(file)
	cut := filepath.Join(dir, "cut.pcap")
	_ = os.WriteFile(cut, data[:len(data)/3], 0o600)
	code, out, stderr := call("audit", cut)
	if code != 0 || !strings.Contains(stderr, "stopped early") || !strings.Contains(out, "LEVEL") {
		t.Fatalf("%d %s", code, stderr)
	}
}

func TestNetworkClientsChannels(t *testing.T) {
	file, pol := demoFiles(t)
	code, out, _ := call("network", "-policy", pol, "-bssid", "00:00:5e:00:53:01", file)
	if code != 0 || !strings.Contains(out, "Corp Wi-Fi 00:00:5e:00:53:01") || !strings.Contains(out, "bssid-clone") {
		t.Fatalf("%d\n%s", code, out)
	}
	if code, out, _ := call("network", "-bssid", "00:00:5e:00:53:66", "-format", "json", file); code != 0 || !json.Valid([]byte(out)) {
		t.Fatal("json")
	}
	if code, _, stderr := call("network", "-bssid", "00:00:5e:00:53:fe", file); code != 1 || !strings.Contains(stderr, "run networks") {
		t.Fatal(stderr)
	}
	if code, _, stderr := call("network", "-bssid", "x", file); code != 1 || !strings.Contains(stderr, "not a MAC address") {
		t.Fatal(stderr)
	}
	if code, out, _ := call("networks", "-all", "-format", "markdown", file); code != 0 || !strings.Contains(out, "(flood)") {
		t.Fatal(out)
	}
	if code, out, _ := call("clients", file); code != 0 || !strings.Contains(out, "Cafe Corner") {
		t.Fatal(out)
	}
	if code, out, _ := call("channels", file); code != 0 || !strings.Contains(out, "55.5%") {
		t.Fatal(out)
	}
}

func TestWrongLinkType(t *testing.T) {
	dir := t.TempDir()
	eth := filepath.Join(dir, "eth.pcap")
	var b bytes.Buffer
	w, _ := pcap.NewWriter(&b, pcap.LinkEthernet)
	_ = w.Write(demo.Start, make([]byte, 60))
	_ = os.WriteFile(eth, b.Bytes(), 0o600)
	code, _, stderr := call("channels", eth)
	if code != 0 || !strings.Contains(stderr, "not 802.11") || !strings.Contains(stderr, "no channel information") {
		t.Fatalf("%d %s", code, stderr)
	}
}

func TestLearnAndPolicy(t *testing.T) {
	file, pol := demoFiles(t)
	code, out, stderr := call("learn", file)
	if code != 0 || !strings.Contains(out, `network "Corp Wi-Fi" security wpa2`) || strings.Contains(out, "00:00:5e:00:53:66") || !strings.Contains(stderr, `left out 00:00:5e:00:53:66 "Corp Wi-Fi": evil-twin finding`) {
		t.Fatalf("%d\n%s\n%s", code, out, stderr)
	}
	learned := filepath.Join(t.TempDir(), "learned.policy")
	if code, out, _ := call("learn", "-o", learned, file); code != 0 || !strings.Contains(out, "networks and") {
		t.Fatal(out)
	}
	// A learned policy reads back and finds the attacks.
	if code, out, _ := call("policy", "-check", learned); code != 0 || !strings.Contains(out, "learned.policy: 8 networks, 8 access points.") {
		t.Fatal(out)
	}
	if code, out, _ := call("audit", "-policy", learned, "-code", "evil-twin", file); code != 0 || !strings.Contains(out, "00:00:5e:00:53:66") {
		t.Fatal(out)
	}
	if code, out, _ := call("policy", "-example"); code != 0 || out != demo.Policy {
		t.Fatal(out)
	}
	if code, _, _ := call("policy", "-check", pol); code != 0 {
		t.Fatal("demo policy")
	}
	bad := filepath.Join(t.TempDir(), "bad.policy")
	_ = os.WriteFile(bad, []byte("network a\nnetwork a security wpa9\n"), 0o600)
	if code, _, stderr := call("policy", "-check", bad); code != 1 || !strings.Contains(stderr, "bad.policy:2") {
		t.Fatal(stderr)
	}
	// Nothing to learn from a capture with no access point.
	empty := filepath.Join(t.TempDir(), "empty.pcap")
	data, _ := os.ReadFile(file)
	_ = os.WriteFile(empty, data[:24], 0o600)
	if code, _, stderr := call("learn", empty); code != 1 || !strings.Contains(stderr, "nothing to learn") {
		t.Fatal(stderr)
	}
}

func TestChecks(t *testing.T) {
	if code, out, _ := call("checks"); code != 0 || !strings.Contains(out, "bssid-clone") {
		t.Fatal(out)
	}
	if code, _, _ := call("checks", "-format", "csv"); code != 1 {
		t.Fatal("bad format")
	}
}

func TestDemo(t *testing.T) {
	out := filepath.Join(t.TempDir(), "d.pcap")
	code, stdout, _ := call("demo", "-o", out)
	if code != 0 || !strings.Contains(stdout, "frames to") || strings.Contains(stdout, "policy") {
		t.Fatal(stdout)
	}
	if st, err := os.Stat(out); err != nil || st.Size() < 50_000 {
		t.Fatal(err)
	}
}

func TestServeChecks(t *testing.T) {
	if code, _, stderr := call("serve", "-addr", "0.0.0.0:0"); code != 1 || !strings.Contains(stderr, "loopback") {
		t.Fatal(stderr)
	}
	if code, _, stderr := call("serve", "-addr", "0.0.0.0:0", "-listen-any"); code != 1 || !strings.Contains(stderr, "-token") {
		t.Fatal(stderr)
	}
	if code, _, stderr := call("serve", "-follow"); code != 1 || !strings.Contains(stderr, "-follow needs") {
		t.Fatal(stderr)
	}
	if code, _, stderr := call("serve", "-policy", "x", "-no-policy"); code != 1 || !strings.Contains(stderr, "contradict") {
		t.Fatal(stderr)
	}
	if code, _, _ := call("serve", "-addr", "127.0.0.1:0", filepath.Join(t.TempDir(), "missing.pcap")); code != 1 {
		t.Fatal("missing file")
	}
	if code, _, _ := call("serve", "-addr", "127.0.0.1:0", "-policy", filepath.Join(t.TempDir(), "missing.policy")); code != 1 {
		t.Fatal("missing policy")
	}
}

func TestCheckListenAndURL(t *testing.T) {
	for _, ok := range []string{"127.0.0.1:1", "[::1]:1", "localhost:1"} {
		if err := checkListen(ok, false); err != nil {
			t.Errorf("%s: %v", ok, err)
		}
	}
	if checkListen("nonsense", true) == nil {
		t.Fatal("bad address accepted")
	}
	if got := panelURL("127.0.0.1:8763", "a b"); got != "http://127.0.0.1:8763/?token=a+b" {
		t.Fatal(got)
	}
}
