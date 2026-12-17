package demo

import (
	"bytes"
	"slices"
	"strings"
	"testing"

	"github.com/betulaydurmuss/skylark/internal/air"
	"github.com/betulaydurmuss/skylark/internal/dot11"
	"github.com/betulaydurmuss/skylark/internal/pcap"
	"github.com/betulaydurmuss/skylark/internal/policy"
)

func run(t *testing.T, withPolicy bool) *air.Auditor {
	t.Helper()
	o := air.DefaultOptions()
	if withPolicy {
		p, err := policy.Load(strings.NewReader(Policy), "demo")
		if err != nil {
			t.Fatal(err)
		}
		o.Policy = p
	}
	a := air.New(o)
	for _, f := range Frames() {
		fr, err := dot11.Decode(pcap.LinkRadiotap, f.Data, f.Len)
		if err != nil {
			t.Fatalf("frame at %s: %v", f.At, err)
		}
		a.Add(fr, Start.Add(f.At))
	}
	return a
}

func found(a *air.Auditor) map[string][]string {
	out := map[string][]string{}
	for _, f := range a.Findings() {
		out[f.Code] = append(out[f.Code], f.Subject)
	}
	return out
}

func TestEveryAttackIsFound(t *testing.T) {
	a := run(t, true)
	got := found(a)
	want := map[string][]string{
		"deauth-flood":     {MAC(0x20).String()},
		"broadcast-deauth": {MAC(0x03).String()},
		"evil-twin":        {MAC(0x66).String()},
		"bssid-clone":      {MAC(0x01).String()},
		"beacon-flood":     {"air"},
		"auth-flood":       {MAC(0x02).String()},
		"karma":            {MAC(0x77).String()},
		"wep":              {MAC(0x05).String()},
		"tkip":             {MAC(0x11).String()},
		"wps":              {MAC(0x10).String()},
		"channel-overlap":  {MAC(0x10).String()},
		"policy-drift":     {MAC(0x02).String()},
		"channel-busy":     {"2.4:11"},
		"fcs-errors":       {"2.4:11"},
		"malformed":        {MAC(0x88).String()},
		"hidden-ssid":      {MAC(0x04).String()},
		"hidden-revealed":  {MAC(0x04).String()},
		"wpa3-transition":  {MAC(0x12).String()},
	}
	for code, subjects := range want {
		for _, s := range subjects {
			if !slices.Contains(got[code], s) {
				t.Errorf("%s for %s not found; have %v", code, s, got[code])
			}
		}
	}
	for _, code := range []string{"rogue-ap", "open-network"} {
		for _, s := range got[code] {
			if s == MAC(0x03).String() || s == MAC(0x01).String() {
				t.Errorf("%s raised for an office access point", code)
			}
		}
	}
	if len(got["probe-leak"]) < 3 {
		t.Errorf("probe leaks %v", got["probe-leak"])
	}
	if d := a.Findings()[0]; d.Level != air.Bad {
		t.Fatal(d)
	}
	n, _ := a.Network(MAC(0x04))
	if n.SSID != "Lab" || !n.Revealed || n.Policy != "ours" {
		t.Fatalf("%+v", n)
	}
	n, _ = a.Network(MAC(0x02))
	if n.Channel != 40 || n.Width != 80 || n.Band != "5" || n.Clients != 1 {
		t.Fatalf("%+v", n)
	}
	c, _ := a.Client(MAC(0x20))
	if c.BSSID != MAC(0x66) || c.Deauths != 40 || !c.Associated {
		t.Fatalf("%+v", c)
	}
	s := a.Summary()
	if s.FloodNetworks != 60 || s.Networks != 71 || s.Malformed != 5 || s.Seconds < 179 {
		t.Fatalf("%+v", s)
	}
	for _, ch := range a.Channels() {
		if ch.Band == "2.4" && ch.Number == 11 && (ch.Utilization < 50 || ch.Utilization > 80) {
			t.Fatalf("channel 11 at %.1f%%", ch.Utilization)
		}
	}
	d := a.Learn()
	if len(d.Policy.Networks) == 0 || slices.ContainsFunc(d.Policy.APs, func(ap policy.AP) bool { return ap.BSSID == MAC(0x66) }) {
		t.Fatalf("%+v", d.Policy)
	}
}

func TestWithoutPolicy(t *testing.T) {
	got := found(run(t, false))
	for _, code := range []string{"evil-twin", "deauth-flood", "open-network"} {
		if len(got[code]) == 0 {
			t.Errorf("%s not found", code)
		}
	}
	if len(got["policy-drift"])+len(got["rogue-ap"]) != 0 {
		t.Fatal("policy findings without a policy")
	}
}

func TestFramesAreStable(t *testing.T) {
	a, b := Frames(), Frames()
	if len(a) != len(b) || len(a) < 10000 || len(a) > 30000 {
		t.Fatal(len(a), len(b))
	}
	for i := range a {
		if a[i].At != b[i].At || !bytes.Equal(a[i].Data, b[i].Data) || a[i].Len != b[i].Len {
			t.Fatalf("frame %d differs", i)
		}
		if i > 0 && a[i].At < a[i-1].At {
			t.Fatalf("frame %d out of order", i)
		}
		if a[i].At < 0 || a[i].At >= Length {
			t.Fatalf("frame %d at %s", i, a[i].At)
		}
	}
}

func TestHelpers(t *testing.T) {
	if MAC(7).String() != "00:00:5e:00:53:07" || !Random(7).Local() || MAC(7).Local() {
		t.Fatal(MAC(7), Random(7))
	}
}
