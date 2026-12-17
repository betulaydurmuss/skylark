package report

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/betulaydurmuss/skylark/internal/air"
	"github.com/betulaydurmuss/skylark/internal/capture"
	"github.com/betulaydurmuss/skylark/internal/demo"
	"github.com/betulaydurmuss/skylark/internal/policy"
)

var demoView capture.View
var demoCap *capture.Capture

func view(t *testing.T) capture.View {
	t.Helper()
	if demoCap == nil {
		p, err := policy.Load(strings.NewReader(demo.Policy), "demo.policy")
		if err != nil {
			t.Fatal(err)
		}
		o := air.DefaultOptions()
		o.Policy = p
		c := capture.New("1", "demo.pcap", "demo.pcap", o)
		var buf bytes.Buffer
		if _, err := demo.WritePcap(&buf); err != nil {
			t.Fatal(err)
		}
		if err := c.ReadFrom(context.Background(), &buf); err != nil {
			t.Fatal(err)
		}
		demoCap, demoView = c, c.View()
	}
	return demoView
}

func TestOptions(t *testing.T) {
	for _, o := range []Options{{Format: "xml"}, {Format: Table, Level: "loud"}, {Format: Table, Code: "nope"}, {Format: Table, Limit: -1}} {
		if o.Check() == nil {
			t.Errorf("%+v accepted", o)
		}
	}
	fs := view(t).Findings
	if got := Pick(fs, Options{Level: air.Bad}); len(got) == 0 || got[len(got)-1].Level != air.Bad {
		t.Fatal(got)
	}
	if got := Pick(fs, Options{Code: "karma"}); len(got) != 1 {
		t.Fatal(got)
	}
	if got := Pick(fs, Options{Limit: 2}); len(got) != 2 {
		t.Fatal(got)
	}
}

func TestAudit(t *testing.T) {
	v := view(t)
	var b bytes.Buffer
	if err := Audit(&b, v, "demo.policy", Options{Format: Table}); err != nil {
		t.Fatal(err)
	}
	out := b.String()
	for _, want := range []string{"demo.pcap  radiotap", "policy demo.policy: under attack", "71 access points (9 network names)", "LEVEL", "evil-twin", "Corp Wi-Fi 00:00:5e:00:53:66", "channel 11 (2.4 GHz)", "60 from beacon floods"} {
		if !strings.Contains(out, want) {
			t.Errorf("table lacks %q:\n%s", want, out)
		}
	}
	b.Reset()
	if err := Audit(&b, v, "", Options{Format: Markdown, Code: "wep"}); err != nil {
		t.Fatal(err)
	}
	md := b.String()
	if !strings.Contains(md, "# Wireless audit: demo.pcap") || !strings.Contains(md, "## Access points") || !strings.Contains(md, "*What to do:*") || strings.Contains(md, "FreeWiFi") || !strings.Contains(md, "no policy") {
		t.Fatal(md)
	}
	b.Reset()
	if err := Audit(&b, v, "", Options{Format: JSON, Level: air.Bad}); err != nil {
		t.Fatal(err)
	}
	var got struct {
		Findings []air.Finding
		Summary  air.Summary
	}
	if err := json.Unmarshal(b.Bytes(), &got); err != nil || len(got.Findings) == 0 || got.Summary.Networks != 71 {
		t.Fatal(err, got.Summary)
	}
	b.Reset()
	if err := Audit(&b, capture.View{}, "", Options{Format: Table}); err != nil || !strings.Contains(b.String(), "No findings.") || !strings.Contains(b.String(), ": clean") {
		t.Fatal(b.String())
	}
	if Audit(&b, v, "", Options{Format: "x"}) == nil {
		t.Fatal("bad format accepted")
	}
}

func TestListings(t *testing.T) {
	v := view(t)
	var b bytes.Buffer
	if err := Networks(&b, v.Networks, false, Table); err != nil || strings.Contains(b.String(), "FreeWiFi") || !strings.Contains(b.String(), "WPA2/WPA3-SAE") {
		t.Fatal(err, b.String())
	}
	b.Reset()
	if err := Networks(&b, v.Networks, true, Markdown); err != nil || !strings.Contains(b.String(), "(flood)") || !strings.Contains(b.String(), "| BSSID |") {
		t.Fatal(err)
	}
	b.Reset()
	if err := Networks(&b, v.Networks, false, JSON); err != nil || !strings.HasPrefix(b.String(), "[") {
		t.Fatal(err)
	}
	b.Reset()
	if err := Clients(&b, demoCap.Clients(), Table); err != nil || !strings.Contains(b.String(), "HomeNet, Airport Free") {
		t.Fatal(err, b.String())
	}
	b.Reset()
	if err := Channels(&b, v.Channels, Table); err != nil || !strings.Contains(b.String(), "2462 MHz") || !strings.Contains(b.String(), "(13.5%)") {
		t.Fatal(err, b.String())
	}
	b.Reset()
	if err := Checks(&b, Table); err != nil || !strings.Contains(b.String(), "deauth-flood") {
		t.Fatal(err)
	}
	b.Reset()
	if err := Checks(&b, Markdown); err != nil || !strings.Contains(b.String(), "## wep (bad)") {
		t.Fatal(err)
	}
	for _, fn := range []func() error{
		func() error { return Networks(&b, nil, false, "x") },
		func() error { return Clients(&b, nil, "x") },
		func() error { return Channels(&b, nil, "x") },
		func() error { return Checks(&b, "x") },
		func() error { return Network(&b, air.Network{}, nil, nil, "x") },
	} {
		if fn() == nil {
			t.Fatal("bad format accepted")
		}
	}
}

func TestNetwork(t *testing.T) {
	v := view(t)
	n, cs, _ := demoCap.Network(demo.MAC(0x66))
	var b bytes.Buffer
	if err := Network(&b, n, cs, v.Findings, Table); err != nil {
		t.Fatal(err)
	}
	out := b.String()
	for _, want := range []string{"Corp Wi-Fi 00:00:5e:00:53:66", "SETTINGS", "Open", "CLIENTS", "00:00:5e:00:53:20", "bad evil-twin"} {
		if !strings.Contains(out, want) {
			t.Errorf("lacks %q:\n%s", want, out)
		}
	}
	k, _, _ := demoCap.Network(demo.MAC(0x04))
	b.Reset()
	if err := Network(&b, k, nil, v.Findings, Markdown); err != nil || !strings.Contains(b.String(), "yes, name revealed") || !strings.Contains(b.String(), "# Lab") {
		t.Fatal(err, b.String())
	}
	b.Reset()
	if err := Network(&b, air.Network{}, nil, nil, JSON); err != nil || !strings.Contains(b.String(), `"clientList": []`) {
		t.Fatal(err, b.String())
	}
	b.Reset()
	_ = Network(&b, air.Network{}, nil, nil, Table)
	if !strings.Contains(b.String(), "Clients") && !strings.Contains(b.String(), "None.") {
		t.Fatal(b.String())
	}
}

type failWriter struct{}

func (failWriter) Write([]byte) (int, error) { return 0, errors.New("closed") }

func TestHelpers(t *testing.T) {
	if Dur(1500*time.Microsecond) != "2ms" || Dur(1234*time.Millisecond) != "1.2s" || Dur(95*time.Second) != "1m35s" {
		t.Fatal(Dur(1500*time.Microsecond), Dur(1234*time.Millisecond))
	}
	if clock(time.Time{}) != "-" || mdEscape("a|b*c\n") != `a\|b\*c ` || plural(1, "x") != "1 x" {
		t.Fatal("helpers")
	}
	if Verdict(air.Summary{Worst: air.Warn}) != "needs attention" {
		t.Fatal("verdict")
	}
	if subject(air.Finding{Subject: "air", Label: "the air", Kind: air.KindAir}) != "the air" || subject(air.Finding{Subject: "x"}) != "x" {
		t.Fatal("subject")
	}
	if Checks(failWriter{}, Table) == nil {
		t.Fatal("write error lost")
	}
}
