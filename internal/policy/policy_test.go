package policy

import (
	"strings"
	"testing"

	"github.com/betulaydurmuss/skylark/internal/dot11"
)

const sample = `# Our networks.
network "Corp Wi-Fi" security wpa2 pmf capable
network Guest security open   # for visitors
network "Lab \"5\"" security wpa3 pmf required hidden

ap 00:00:5e:00:53:01 ssid "Corp Wi-Fi" channel 1 name lobby
ap 00:00:5E:00:53:02 ssid "Corp Wi-Fi" channel 36
`

func TestLoad(t *testing.T) {
	p, err := Load(strings.NewReader(sample), "site.policy")
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Networks) != 3 || len(p.APs) != 2 || p.Source != "site.policy" {
		t.Fatalf("%+v", p)
	}
	corp, ok := p.Network("Corp Wi-Fi")
	if !ok || corp.Security != "wpa2" || corp.PMF != "capable" || corp.Hidden || corp.Line != 2 {
		t.Fatalf("%+v", corp)
	}
	lab, _ := p.Network(`Lab "5"`)
	if !lab.Hidden || lab.PMF != "required" || lab.Security != "wpa3" {
		t.Fatalf("%+v", lab)
	}
	if g, _ := p.Network("Guest"); g.Security != "open" || g.PMF != "none" {
		t.Fatalf("%+v", g)
	}
	a, ok := p.AP(dot11.MAC{0, 0, 0x5e, 0, 0x53, 2})
	if !ok || a.Channel != 36 || a.Label() != "00:00:5e:00:53:02" {
		t.Fatalf("%+v", a)
	}
	if l, _ := p.AP(dot11.MAC{0, 0, 0x5e, 0, 0x53, 1}); l.Label() != "lobby" {
		t.Fatal(l.Label())
	}
	if len(p.APsOf("Corp Wi-Fi")) != 2 || len(p.APsOf("Guest")) != 0 {
		t.Fatal("APsOf")
	}
	if _, ok := p.Network("Other"); ok {
		t.Fatal("unknown network found")
	}
	if PMFRank("required") <= PMFRank("capable") || PMFRank("capable") <= PMFRank("none") {
		t.Fatal("pmf ranks")
	}
}

func TestFormatRoundTrip(t *testing.T) {
	p, _ := Load(strings.NewReader(sample), "a")
	var b strings.Builder
	if err := Format(&b, p, "learned from x.pcap\nreview it"); err != nil {
		t.Fatal(err)
	}
	out := b.String()
	if !strings.HasPrefix(out, "# learned from x.pcap\n# review it\n\n") || !strings.Contains(out, `network "Lab \"5\"" security wpa3 pmf required hidden`) ||
		!strings.Contains(out, "network Guest security open\n") || !strings.Contains(out, `ap 00:00:5e:00:53:01 ssid "Corp Wi-Fi" channel 1 name lobby`) {
		t.Fatal(out)
	}
	q, err := Load(strings.NewReader(out), "b")
	if err != nil || len(q.Networks) != 3 || len(q.APs) != 2 || q.Networks[2].SSID != `Lab "5"` {
		t.Fatal(q, err)
	}
	b.Reset()
	_ = Format(&b, &Policy{Networks: []Network{{SSID: "x", Security: "wpa2", PMF: "none"}}}, "")
	if b.String() != "network x security wpa2\n" {
		t.Fatalf("%q", b.String())
	}
}

func TestLoadErrors(t *testing.T) {
	cases := map[string]string{
		"bogus":                              "a:1: unknown statement",
		`network "open`:                      "not closed",
		"network":                            "needs a name",
		`network ""`:                         "needs a name",
		"network " + strings.Repeat("x", 33): "1 to 32",
		"network a\nnetwork a":               "a:2: network \"a\" is listed twice",
		"network a security wpa4":            "is not one of",
		"network a pmf maybe":                "not none, capable or required",
		"network a colour red":               "unknown setting",
		"network a security":                 "needs a value",
		"ap":                                 "needs a BSSID",
		"ap zz":                              "not a MAC address",
		"ap 01:00:5e:00:00:01 ssid a":        "group address",
		"network a\nap 00:00:5e:00:53:01 ssid a\nap 00:00:5e:00:53:01 ssid a": "listed twice",
		"network a\nap 00:00:5e:00:53:01 ssid a channel 0":                    "1 to 233",
		"network a\nap 00:00:5e:00:53:01 ssid a speed 9":                      "unknown setting",
		"network a\nap 00:00:5e:00:53:01 ssid":                                "needs a value",
		"ap 00:00:5e:00:53:01 channel 1":                                      "needs the ssid",
		"ap 00:00:5e:00:53:01 ssid b":                                         "a:1: ap 00:00:5e:00:53:01 broadcasts \"b\"",
	}
	for in, want := range cases {
		_, err := Load(strings.NewReader(in), "a")
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: %v, want %q", in, err, want)
		}
	}
	if _, err := Load(strings.NewReader(strings.Repeat("x", 70<<10)), "a"); err == nil {
		t.Fatal("overlong line accepted")
	}
}
