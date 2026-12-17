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
