package air

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/betulaydurmuss/skylark/internal/dot11"
	"github.com/betulaydurmuss/skylark/internal/pcap"
	"github.com/betulaydurmuss/skylark/internal/policy"
	"github.com/betulaydurmuss/skylark/internal/radiotap"
)

var t0 = time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)

func mac(b byte) dot11.MAC { return dot11.MAC{0x00, 0x00, 0x5e, 0x00, 0x53, b} }

// air feeds frames to an auditor as a radiotap capture would.
type air struct {
	t *testing.T
	a *Auditor
}

func newAir(t *testing.T, mod func(*Options)) *air {
	o := DefaultOptions()
	if mod != nil {
		mod(&o)
	}
	if err := o.Check(); err != nil {
		t.Fatal(err)
	}
	return &air{t, New(o)}
}

func (x *air) send(at time.Duration, freq uint16, signal int8, frame []byte) {
	x.t.Helper()
	b := append(radiotap.Build(radiotap.Header{Flags: radiotap.FlagFCS, Freq: freq, Signal: signal, HasSignal: true, Rate: 2}), dot11.WithFCS(frame)...)
	f, err := dot11.Decode(pcap.LinkRadiotap, b, len(b))
	if err != nil {
		x.t.Fatal(err)
	}
	x.a.Add(f, t0.Add(at))
}

func beacon(bssid dot11.MAC, tsf uint64, els ...[]byte) []byte {
	return dot11.MgmtFrame(dot11.Beacon, dot11.Broadcast, bssid, bssid, 1, dot11.BeaconBody(tsf, 100, dot11.CapESS|dot11.CapPrivacy, els...))
}

func wpa2(pmfc bool) []byte {
	return dot11.RSNElement(dot11.NewRSN([]uint8{4}, []uint8{2}, pmfc, false))
}

// beacons sends a beacon every 102.4 ms for the given time.
func (x *air) beacons(from, span time.Duration, freq uint16, bssid dot11.MAC, els ...[]byte) {
	for at := from; at < from+span; at += 102400 * time.Microsecond {
		x.send(at, freq, -50, beacon(bssid, uint64(at.Microseconds())+1_000_000, els...))
	}
}

func codes(fs []Finding) []string {
	var out []string
	for _, f := range fs {
		out = append(out, f.Code+"@"+f.Subject)
	}
	return out
}

func has(t *testing.T, fs []Finding, code, subject string) Finding {
	t.Helper()
	for _, f := range fs {
		if f.Code == code && f.Subject == subject {
			return f
		}
	}
	t.Fatalf("no %s for %s in %v", code, subject, codes(fs))
	return Finding{}
}

func hasNot(t *testing.T, fs []Finding, code string) {
	t.Helper()
	for _, f := range fs {
		if f.Code == code {
			t.Fatalf("unexpected %s for %s: %s", code, f.Subject, f.Detail)
		}
	}
}

func TestOptionsCheck(t *testing.T) {
	if DefaultOptions().Check() != nil {
		t.Fatal("defaults rejected")
	}
	for i, mod := range []func(*Options){
		func(o *Options) { o.DeauthBurst = 1 },
		func(o *Options) { o.AuthWindow = 0 },
		func(o *Options) { o.BeaconFlood = 1 },
		func(o *Options) { o.KarmaSSIDs = 1 },
		func(o *Options) { o.CloneJumps = 0 },
		func(o *Options) { o.BusyPercent = 101 },
		func(o *Options) { o.MaxClients = 0 },
	} {
		o := DefaultOptions()
		mod(&o)
		if o.Check() == nil {
			t.Errorf("%d accepted", i)
		}
	}
}

func TestNetworkPicture(t *testing.T) {
	x := newAir(t, nil)
	corp, guest := mac(1), mac(3)
	x.beacons(0, 2*time.Second, 2412, corp, dot11.SSIDElement("Corp Wi-Fi"), dot11.RatesElement(0x82, 0x84, 12, 24), dot11.DSElement(1), dot11.CountryElement("DE"), wpa2(true), dot11.HTCapElement(), dot11.HTOpElement(1, 0))
	x.send(0, 2437, -70, dot11.MgmtFrame(dot11.Beacon, dot11.Broadcast, guest, guest, 1, dot11.BeaconBody(5, 100, dot11.CapESS, dot11.SSIDElement("Guest"), dot11.DSElement(6))))
	sta := mac(0x20)
	x.send(time.Second, 2412, -40, dot11.MgmtFrame(dot11.AssocReq, corp, sta, corp, 2, dot11.AssocReqBody(dot11.CapESS, 10, dot11.SSIDElement("Corp Wi-Fi"))))
	x.send(time.Second, 2412, -50, dot11.MgmtFrame(dot11.AssocResp, sta, corp, corp, 3, dot11.AssocRespBody(dot11.CapESS, 0, 1)))
	for i := range 5 {
		x.send(time.Second+time.Duration(i)*time.Millisecond, 2412, -42, dot11.DataFrame(sta, corp, mac(0x99), true, uint16(i), 200))
	}
	x.send(time.Second, 2412, -50, dot11.DataFrame(sta, corp, mac(0x99), false, 9, 1000))
	x.send(time.Second, 2412, -50, dot11.ACK(sta))

	n, ok := x.a.Network(corp)
	if !ok || n.SSID != "Corp Wi-Fi" || n.Channel != 1 || n.Band != "2.4" || n.Security.Label() != "WPA2-PSK" || n.Security.PMF != "capable" ||
		n.Clients != 1 || n.Data != 6 || n.Country != "DE" || !slices.Equal(n.Standards, []string{"b", "g", "n"}) || n.Width != 20 || n.Interval != 100 {
		t.Fatalf("%+v", n)
	}
	if n.Beacons != 20 || n.Signal.N != 20 || n.Signal.Avg != -50 || n.Name() != "Corp Wi-Fi" {
		t.Fatalf("%d %+v", n.Beacons, n.Signal)
	}
	c, ok := x.a.Client(sta)
	if !ok || c.BSSID != corp || !c.Associated || c.SSID != "Corp Wi-Fi" || c.Frames != 7 || c.Signal.Last != -42 || c.Random {
		t.Fatalf("%+v", c)
	}
	if got := x.a.ClientsOf(corp); len(got) != 1 || len(x.a.ClientsOf(guest)) != 0 {
		t.Fatal(got)
	}
	if _, ok := x.a.Client(corp); ok {
		t.Fatal("an access point listed as a client")
	}
	nets := x.a.Networks()
	if len(nets) != 2 || nets[0].BSSID != corp || nets[1].Worst != Warn {
		t.Fatalf("%+v", nets)
	}
	fs := x.a.Findings()
	has(t, fs, "open-network", guest.String())
	hasNot(t, fs, "no-pmf")
	s := x.a.Summary()
	if s.Networks != 2 || s.SSIDs != 2 || s.Clients != 1 || s.Channels != 2 || s.Control != 1 || s.Data != 6 || s.Types["beacon"] != 21 || s.Warn != 1 || s.Worst != Warn {
		t.Fatalf("%+v", s)
	}
	ch := x.a.Channels()
	if len(ch) != 2 || ch[0].Number != 1 || ch[0].Networks != 1 || ch[0].Key() != "2.4:1" || ch[0].Utilization <= 0 || ch[1].Utilization != 0 {
		t.Fatalf("%+v", ch)
	}
}

func TestSecurityFindings(t *testing.T) {
	x := newAir(t, nil)
	x.beacons(0, time.Second, 2412, mac(1), dot11.SSIDElement("wep"))
	x.send(0, 2422, -60, dot11.MgmtFrame(dot11.Beacon, dot11.Broadcast, mac(2), mac(2), 1, dot11.BeaconBody(1, 100, dot11.CapESS|dot11.CapPrivacy,
		dot11.SSIDElement("old"), dot11.DSElement(3), dot11.WPAElement(), dot11.WPSElement(true))))
	x.send(0, 5180, -60, beacon(mac(3), 1, dot11.SSIDElement("mixed"), dot11.RSNElement(dot11.NewRSN([]uint8{4}, []uint8{2, 8}, true, false))))
	x.send(0, 5200, -60, beacon(mac(4), 1, dot11.HiddenSSID(6), wpa2(false)))
	x.send(0, 5240, -60, beacon(mac(5), 1, dot11.SSIDElement("strong"), dot11.RSNElement(dot11.NewRSN([]uint8{4}, []uint8{8}, true, true)), dot11.VHTOpElement(1, 42)))
	fs := x.a.Findings()
	has(t, fs, "wep", mac(1).String())
	has(t, fs, "tkip", mac(2).String())
	has(t, fs, "wps", mac(2).String())
	if f := has(t, fs, "channel-overlap", mac(2).String()); f.Detail != "channel 3 overlaps channels 1 and 6" {
		t.Fatal(f.Detail)
	}
	has(t, fs, "wpa3-transition", mac(3).String())
	has(t, fs, "hidden-ssid", mac(4).String())
	has(t, fs, "no-pmf", mac(4).String())
	for _, f := range fs {
		if f.Subject == mac(5).String() {
			t.Fatalf("strong network has %s", f.Code)
		}
	}
	if n, _ := x.a.Network(mac(5)); n.Width != 80 || n.Band != "5" || n.Channel != 48 {
		t.Fatalf("%+v", n)
	}
	if fs[0].Level != Bad || x.a.Summary().Hidden != 1 {
		t.Fatal(codes(fs))
	}
}

func TestHiddenRevealed(t *testing.T) {
	x := newAir(t, nil)
	ap := mac(4)
	x.send(0, 5200, -60, beacon(ap, 1, dot11.HiddenSSID(6), wpa2(true)))
	x.send(time.Second, 5200, -60, dot11.MgmtFrame(dot11.AssocReq, ap, mac(0x21), ap, 2, dot11.AssocReqBody(dot11.CapESS, 10, dot11.SSIDElement("Vault"))))
	x.send(2*time.Second, 5200, -60, beacon(ap, 2_000_001, dot11.HiddenSSID(6), wpa2(true)))
	n, _ := x.a.Network(ap)
	if n.SSID != "Vault" || !n.Hidden || !n.Revealed || n.Clients != 1 {
		t.Fatalf("%+v", n)
	}
	fs := x.a.Findings()
	has(t, fs, "hidden-revealed", ap.String())
	if f := has(t, fs, "hidden-ssid", ap.String()); !strings.Contains(f.Detail, `"Vault"`) {
		t.Fatal(f.Detail)
	}
	if x.a.Summary().Hidden != 0 {
		t.Fatal("revealed network counted as hidden")
	}

	y := newAir(t, nil)
	y.send(0, 5200, -60, beacon(ap, 1, dot11.SSIDElement(""), wpa2(true)))
	y.send(0, 5200, -60, dot11.MgmtFrame(dot11.ProbeResp, mac(0x21), ap, ap, 2, dot11.BeaconBody(1, 100, dot11.CapESS, dot11.SSIDElement("Vault"))))
	if n, _ := y.a.Network(ap); n.SSID != "Vault" || n.ProbeResps != 1 || n.Security.Label() != "WPA2-PSK" {
		t.Fatalf("%+v", n)
	}
}

func TestDeauthFlood(t *testing.T) {
	x := newAir(t, nil)
	ap, sta := mac(1), mac(0x20)
	x.beacons(0, time.Second, 2412, ap, dot11.SSIDElement("Corp Wi-Fi"), wpa2(false))
	x.send(time.Second, 2412, -40, dot11.DataFrame(sta, ap, mac(0x99), true, 1, 10))
	// One deauthentication is a station leaving; it is not an attack.
	x.send(2*time.Second, 2412, -70, dot11.MgmtFrame(dot11.Deauth, sta, ap, ap, 1, dot11.ReasonBody(3)))
	hasNot(t, x.a.Findings(), "deauth-flood")
	for i := range 30 {
		x.send(10*time.Second+time.Duration(i)*100*time.Millisecond, 2412, -30, dot11.MgmtFrame(dot11.Deauth, sta, ap, ap, uint16(i), dot11.ReasonBody(7)))
	}
	f := has(t, x.a.Findings(), "deauth-flood", sta.String())
	if f.Count != 30 || f.Kind != KindClient || !strings.Contains(f.Detail, "class 3 frame") || !f.Last.Equal(t0.Add(12900*time.Millisecond)) {
		t.Fatalf("%+v", f)
	}
	c, _ := x.a.Client(sta)
	if c.Deauths != 31 || c.Associated || c.Worst != Bad {
		t.Fatalf("%+v", c)
	}
	// Protected deauthentications are not counted.
	for range 20 {
		x.send(20*time.Second, 2412, -30, dot11.ProtectedMgmt(dot11.Deauth, mac(0x22), ap, ap, 1, 18))
	}
	if s := x.a.Summary(); s.ProtectedDeauths != 20 {
		t.Fatal(s.ProtectedDeauths)
	}
	// A flood aimed at the access point names the network.
	for range 10 {
		x.send(30*time.Second, 2412, -30, dot11.MgmtFrame(dot11.Disassoc, ap, sta, ap, 1, dot11.ReasonBody(8)))
	}
	if f := has(t, x.a.Findings(), "deauth-flood", ap.String()); f.Kind != KindNetwork || f.Label != "Corp Wi-Fi" || !strings.Contains(f.Detail, "disassociation") {
		t.Fatalf("%+v", f)
	}
	tl := x.a.Timeline(4)
	total := 0
	for _, b := range tl {
		total += b.Deauth
	}
	if len(tl) != 4 || total != 41 || tl[0].Beacons != 10 || len(x.a.Timeline(0)) != 0 {
		t.Fatalf("%+v", tl)
	}
}

func TestBroadcastDeauth(t *testing.T) {
	x := newAir(t, nil)
	ap := mac(1)
	x.send(0, 2412, -50, beacon(ap, 1, dot11.SSIDElement("Corp Wi-Fi"), wpa2(false)))
	x.send(time.Second, 2412, -30, dot11.MgmtFrame(dot11.Deauth, dot11.Broadcast, ap, ap, 1, dot11.ReasonBody(7)))
	x.send(time.Second, 2412, -30, dot11.MgmtFrame(dot11.Disassoc, dot11.Broadcast, ap, ap, 2, dot11.ReasonBody(7)))
	if f := has(t, x.a.Findings(), "broadcast-deauth", ap.String()); f.Count != 2 || f.Label != "Corp Wi-Fi" {
		t.Fatalf("%+v", f)
	}
}

func TestEvilTwinWithoutPolicy(t *testing.T) {
	x := newAir(t, nil)
	x.beacons(0, time.Second, 2412, mac(1), dot11.SSIDElement("Corp Wi-Fi"), wpa2(true))
	x.send(time.Second, 2437, -35, dot11.MgmtFrame(dot11.Beacon, dot11.Broadcast, mac(0x66), mac(0x66), 1, dot11.BeaconBody(1, 100, dot11.CapESS, dot11.SSIDElement("Corp Wi-Fi"))))
	fs := x.a.Findings()
	f := has(t, fs, "evil-twin", mac(0x66).String())
	if !strings.Contains(f.Detail, "as Open") || !strings.Contains(f.Detail, mac(1).String()) {
		t.Fatal(f.Detail)
	}
	if fs[0].Code != "evil-twin" {
		t.Fatal(codes(fs))
	}
}

func testPolicy(t *testing.T, text string) *policy.Policy {
	p, err := policy.Load(strings.NewReader(text), "test")
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestPolicy(t *testing.T) {
	p := testPolicy(t, `network "Corp Wi-Fi" security wpa2 pmf capable
network Guest security open
network Lab security wpa3 pmf required
ap 00:00:5e:00:53:01 ssid "Corp Wi-Fi" channel 1
ap 00:00:5e:00:53:02 ssid "Corp Wi-Fi" channel 36
`)
	x := newAir(t, func(o *Options) { o.Policy = p })
	x.send(0, 2437, -50, beacon(mac(1), 1, dot11.SSIDElement("Corp Wi-Fi"), dot11.DSElement(6), wpa2(true)))                                                         // moved channel
	x.send(0, 5180, -50, beacon(mac(2), 1, dot11.SSIDElement("Corp Wi-Fi"), wpa2(false)))                                                                            // lost PMF
	x.send(0, 2412, -50, beacon(mac(7), 1, dot11.SSIDElement("Corp Wi-Fi"), wpa2(true)))                                                                             // not listed
	x.send(0, 2412, -50, dot11.MgmtFrame(dot11.Beacon, dot11.Broadcast, mac(8), mac(8), 1, dot11.BeaconBody(1, 100, dot11.CapESS, dot11.SSIDElement("Corp Wi-Fi")))) // open twin
	x.send(0, 2437, -50, dot11.MgmtFrame(dot11.Beacon, dot11.Broadcast, mac(3), mac(3), 1, dot11.BeaconBody(1, 100, dot11.CapESS, dot11.SSIDElement("Guest"))))
	x.send(0, 5200, -50, beacon(mac(9), 1, dot11.SSIDElement("Lab"), wpa2(true)))
	x.send(0, 5220, -50, beacon(mac(10), 1, dot11.HiddenSSID(3), dot11.RSNElement(dot11.NewRSN([]uint8{4}, []uint8{8}, true, true))))
	fs := x.a.Findings()
	if f := has(t, fs, "policy-drift", mac(1).String()); f.Detail != "channel is 6, the policy says 1" {
		t.Fatal(f.Detail)
	}
	if f := has(t, fs, "policy-drift", mac(2).String()); !strings.Contains(f.Detail, "protection is none, the policy says capable") {
		t.Fatal(f.Detail)
	}
	has(t, fs, "rogue-ap", mac(7).String())
	has(t, fs, "evil-twin", mac(8).String())
	has(t, fs, "evil-twin", mac(9).String())
	for _, f := range fs {
		if f.Subject == mac(3).String() {
			t.Fatalf("an open network the policy calls open has %s", f.Code)
		}
	}
	if n, _ := x.a.Network(mac(7)); n.Policy != "rogue" {
		t.Fatal(n.Policy)
	}
	if n, _ := x.a.Network(mac(3)); n.Policy != "ours" {
		t.Fatal(n.Policy)
	}
	if n, _ := x.a.Network(mac(10)); n.Policy != "" {
		t.Fatal(n.Policy)
	}

	// A listed access point that is weaker drifts rather than being a twin;
	// one that hides a shown name drifts too.
	y := newAir(t, func(o *Options) { o.Policy = p })
	y.send(0, 2412, -50, dot11.MgmtFrame(dot11.Beacon, dot11.Broadcast, mac(1), mac(1), 1, dot11.BeaconBody(1, 100, dot11.CapESS, dot11.SSIDElement("Corp Wi-Fi"), dot11.DSElement(1))))
	y.send(time.Second, 2412, -50, dot11.MgmtFrame(dot11.ProbeResp, mac(0x20), mac(3), mac(3), 1, dot11.BeaconBody(1, 100, dot11.CapESS, dot11.SSIDElement("Guest"))))
	y.send(2*time.Second, 2412, -50, dot11.MgmtFrame(dot11.Beacon, dot11.Broadcast, mac(3), mac(3), 1, dot11.BeaconBody(1, 100, dot11.CapESS, dot11.HiddenSSID(5))))
	fs = y.a.Findings()
	if f := has(t, fs, "policy-drift", mac(1).String()); !strings.Contains(f.Detail, "security is open, the policy says wpa2") {
		t.Fatal(f.Detail)
	}
	if f := has(t, fs, "policy-drift", mac(3).String()); f.Detail != "the name is hidden, the policy says shown" {
		t.Fatal(f.Detail)
	}
}

func TestClone(t *testing.T) {
	x := newAir(t, nil)
	ap := mac(1)
	// Two radios: one with its own timer, one far ahead, on two channels.
	for i := range 10 {
		at := time.Duration(i) * 100 * time.Millisecond
		tsf, ch := uint64(at.Microseconds()), uint8(1)
		if i%2 == 1 {
			tsf, ch = tsf+9_000_000_000, 6
		}
		x.send(at, 2412, -50, beacon(ap, tsf, dot11.SSIDElement("Corp Wi-Fi"), dot11.DSElement(ch), wpa2(true)))
	}
	if f := has(t, x.a.Findings(), "bssid-clone", ap.String()); !strings.Contains(f.Detail, "jumped 9 times and its channel changed 9 times") {
		t.Fatal(f.Detail)
	}
	// One restart is not a clone.
	y := newAir(t, nil)
	y.beacons(0, time.Second, 2412, ap, dot11.SSIDElement("Corp Wi-Fi"))
	y.send(5*time.Second, 2412, -50, beacon(ap, 10, dot11.SSIDElement("Corp Wi-Fi")))
	y.beacons(6*time.Second, time.Second, 2412, ap, dot11.SSIDElement("Corp Wi-Fi"))
	hasNot(t, y.a.Findings(), "bssid-clone")
}

func TestBeaconFlood(t *testing.T) {
	x := newAir(t, nil)
	x.beacons(0, 2*time.Second, 2412, mac(1), dot11.SSIDElement("Corp Wi-Fi"), wpa2(true))
	// Networks in the first ten seconds are the baseline.
	for i := range 50 {
		b := dot11.MAC{0x02, 0, 0x5e, 0, 0x10, byte(i)}
		x.send(time.Second, 2412, -80, dot11.MgmtFrame(dot11.Beacon, dot11.Broadcast, b, b, 1, dot11.BeaconBody(1, 100, dot11.CapESS, dot11.SSIDElement("early"))))
	}
	hasNot(t, x.a.Findings(), "beacon-flood")
	for i := range 60 {
		b := dot11.MAC{0x02, 0, 0x5e, 0, 0x20, byte(i)}
		x.send(20*time.Second+time.Duration(i)*50*time.Millisecond, 2412, -80, dot11.MgmtFrame(dot11.Beacon, dot11.Broadcast, b, b, 1, dot11.BeaconBody(1, 100, dot11.CapESS, dot11.SSIDElement("free-"+string(rune('a'+i%26))))))
	}
	fs := x.a.Findings()
	f := has(t, fs, "beacon-flood", "air")
	if f.Count != 60 || x.a.Summary().FloodNetworks != 60 {
		t.Fatalf("%+v", f)
	}
	// Flood networks raise no findings of their own.
	for _, f := range fs {
		if strings.HasPrefix(f.Subject, "02:00:5e:00:20") {
			t.Fatalf("flood network has %s", f.Code)
		}
	}
	if s := x.a.Summary(); s.SSIDs != 2 {
		t.Fatal(s.SSIDs)
	}
}

func TestAuthFloodAndKarma(t *testing.T) {
	x := newAir(t, nil)
	ap := mac(1)
	x.send(0, 2412, -50, beacon(ap, 1, dot11.SSIDElement("Corp Wi-Fi"), wpa2(true)))
	for i := range 25 {
		sta := dot11.MAC{0x02, 0, 0x5e, 0, 0x30, byte(i)}
		x.send(time.Second+time.Duration(i)*10*time.Millisecond, 2412, -40, dot11.MgmtFrame(dot11.Auth, ap, sta, ap, 1, dot11.AuthBody(0, 1, 0)))
		x.send(time.Second, 2412, -40, dot11.MgmtFrame(dot11.Auth, sta, ap, ap, 1, dot11.AuthBody(0, 2, 0)))
	}
	if f := has(t, x.a.Findings(), "auth-flood", ap.String()); f.Label != "Corp Wi-Fi" || f.Count != 25 || f.Detail != "up to 25 different stations authenticated within 10s" {
		t.Fatalf("%+v", f)
	}
	if len(x.a.Clients()) != 0 {
		t.Fatal("authentication frames made clients")
	}

	k := mac(0x77)
	for i, name := range []string{"HomeNet", "Airport Free", "Cafe", "Cafe"} {
		x.send(time.Duration(i)*time.Second, 2437, -40, dot11.MgmtFrame(dot11.ProbeResp, mac(0x20), k, k, 1, dot11.BeaconBody(1, 100, dot11.CapESS, dot11.SSIDElement(name))))
	}
	f := has(t, x.a.Findings(), "karma", k.String())
	if !strings.Contains(f.Detail, `"HomeNet", "Airport Free", "Cafe"`) {
		t.Fatal(f.Detail)
	}
	if n, _ := x.a.Network(k); n.SSID != "HomeNet" || len(n.Answered) != 3 {
		t.Fatalf("%+v", n)
	}
}

func TestProbeLeakAndMalformed(t *testing.T) {
	x := newAir(t, nil)
	sta := dot11.MAC{0x02, 0, 0x5e, 0, 0x53, 0x40}
	for _, name := range []string{"", "HomeNet", "Hotel Lobby", "HomeNet"} {
		x.send(0, 2412, -60, dot11.MgmtFrame(dot11.ProbeReq, dot11.Broadcast, sta, dot11.Broadcast, 1, dot11.SSIDElement(name)))
	}
	f := has(t, x.a.Findings(), "probe-leak", sta.String())
	if f.Count != 2 || f.Detail != `asked for 2 networks by name: "HomeNet", "Hotel Lobby"` {
		t.Fatalf("%+v", f)
	}
	c, _ := x.a.Client(sta)
	if !c.Random || c.Frames != 4 || len(c.Probes) != 2 {
		t.Fatalf("%+v", c)
	}
	bad := mac(0x50)
	x.send(time.Second, 2412, -60, dot11.MgmtFrame(dot11.Auth, mac(1), bad, mac(1), 1, []byte{0}))
	x.send(time.Second, 2412, -60, dot11.MgmtFrame(dot11.ProbeReq, dot11.Broadcast, bad, dot11.Broadcast, 1, []byte{0, 9, 'x'}))
	if f := has(t, x.a.Findings(), "malformed", bad.String()); f.Count != 2 || !strings.Contains(f.Detail, "runs past") {
		t.Fatalf("%+v", f)
	}
	if x.a.Summary().Malformed != 2 {
		t.Fatal("malformed count")
	}
}

func TestChannels(t *testing.T) {
	x := newAir(t, nil)
	// Big frames at 1 Mb/s fill the channel; a third of them are damaged.
	for i := range 120 {
		b := append(radiotap.Build(radiotap.Header{Flags: radiotap.FlagFCS, Freq: 2462, Signal: -60, HasSignal: true, Rate: 2}), dot11.WithFCS(dot11.DataFrame(mac(0x20), mac(1), mac(0x99), true, 1, 1400))...)
		if i%3 == 0 {
			b[len(b)-1] ^= 0xff
		}
		f, _ := dot11.Decode(pcap.LinkRadiotap, b, len(b))
		x.a.Add(f, t0.Add(time.Duration(i)*10*time.Millisecond))
	}
	fs := x.a.Findings()
	busy := has(t, fs, "channel-busy", "2.4:11")
	noisy := has(t, fs, "fcs-errors", "2.4:11")
	if busy.Kind != KindChannel || busy.Label != "channel 11 (2.4 GHz)" || noisy.Detail != "40 of 120 frames (33.3%) failed their check sequence" {
		t.Fatalf("%+v %+v", busy, noisy)
	}
	ch := x.a.Channels()[0]
	if ch.Utilization <= 100 || ch.BadFCS != 40 || ch.Worst != Warn || x.a.Summary().BadFCS != 40 {
		t.Fatalf("%+v", ch)
	}
	// Damaged frames are not trusted: the 80 good ones made the client.
	if c, _ := x.a.Client(mac(0x20)); c.Frames != 80 {
		t.Fatal(c.Frames)
	}
}

func TestLimits(t *testing.T) {
	x := newAir(t, func(o *Options) { o.MaxNetworks, o.MaxClients, o.MaxFindings = 2, 1, 1 })
	for i := range 4 {
		x.send(0, 2412, -50, dot11.MgmtFrame(dot11.Beacon, dot11.Broadcast, mac(byte(i)+1), mac(byte(i)+1), 1, dot11.BeaconBody(1, 100, dot11.CapESS, dot11.SSIDElement("n"))))
		x.send(0, 2412, -50, dot11.MgmtFrame(dot11.ProbeReq, dot11.Broadcast, mac(byte(i)+0x20), dot11.Broadcast, 1, dot11.SSIDElement("x")))
	}
	s := x.a.Summary()
	if s.Networks != 2 || s.DroppedNetworks != 2 || s.Clients != 1 || s.DroppedClients != 3 || s.DroppedFindings != 0 {
		t.Fatalf("%+v", s)
	}
	x.send(0, 2412, -50, dot11.MgmtFrame(dot11.ProbeReq, dot11.Broadcast, mac(0x20), dot11.Broadcast, 1, dot11.SSIDElement("y")))
	x.send(0, 2412, -50, dot11.MgmtFrame(dot11.Deauth, dot11.Broadcast, mac(1), mac(1), 1, dot11.ReasonBody(1)))
	if s := x.a.Summary(); s.DroppedFindings != 1 {
		t.Fatalf("%+v", s)
	}
}

func TestLearn(t *testing.T) {
	x := newAir(t, nil)
	x.send(0, 2412, -50, beacon(mac(1), 1, dot11.SSIDElement("Corp Wi-Fi"), dot11.DSElement(1), wpa2(true)))
	x.send(0, 5180, -50, beacon(mac(2), 1, dot11.SSIDElement("Corp Wi-Fi"), dot11.DSElement(36), wpa2(false)))
	x.send(0, 2437, -50, dot11.MgmtFrame(dot11.Beacon, dot11.Broadcast, mac(8), mac(8), 1, dot11.BeaconBody(1, 100, dot11.CapESS, dot11.SSIDElement("Corp Wi-Fi"))))
	x.send(0, 2437, -50, dot11.MgmtFrame(dot11.Beacon, dot11.Broadcast, mac(3), mac(3), 1, dot11.BeaconBody(1, 100, dot11.CapESS, dot11.SSIDElement("Guest"), dot11.DSElement(6))))
	x.send(0, 5200, -60, beacon(mac(4), 1, dot11.HiddenSSID(6), wpa2(true)))
	for i, name := range []string{"a", "b", "c"} {
		x.send(time.Duration(i)*time.Second, 2437, -40, dot11.MgmtFrame(dot11.ProbeResp, mac(0x20), mac(0x77), mac(0x77), 1, dot11.BeaconBody(1, 100, dot11.CapESS, dot11.SSIDElement(name))))
	}
	d := x.a.Learn()
	var b strings.Builder
	if err := policy.Format(&b, d.Policy, ""); err != nil {
		t.Fatal(err)
	}
	want := `network "Corp Wi-Fi" security wpa2
network Guest security open

ap 00:00:5e:00:53:01 ssid "Corp Wi-Fi" channel 1
ap 00:00:5e:00:53:02 ssid "Corp Wi-Fi" channel 36
ap 00:00:5e:00:53:03 ssid Guest channel 6
`
	if b.String() != want {
		t.Fatalf("got\n%s\nwant\n%s", b.String(), want)
	}
	var skipped []string
	for _, s := range d.Skipped {
		skipped = append(skipped, s.BSSID.String()[15:]+" "+s.Reason)
	}
	if !slices.Equal(skipped, []string{"04 its name was never seen", "08 evil-twin finding", "77 karma finding"}) {
		t.Fatal(skipped)
	}
	// The learned policy, loaded back, silences the network's findings.
	p, err := policy.Load(strings.NewReader(b.String()), "learned")
	if err != nil {
		t.Fatal(err)
	}
	y := newAir(t, func(o *Options) { o.Policy = p })
	y.send(0, 2437, -50, dot11.MgmtFrame(dot11.Beacon, dot11.Broadcast, mac(3), mac(3), 1, dot11.BeaconBody(1, 100, dot11.CapESS, dot11.SSIDElement("Guest"), dot11.DSElement(6))))
	if fs := y.a.Findings(); len(fs) != 0 {
		t.Fatal(codes(fs))
	}
}

func TestWeakerSiblingSkippedByLearn(t *testing.T) {
	x := newAir(t, func(o *Options) {
		o.Policy = testPolicy(t, "network Corp security wpa2\nap 00:00:5e:00:53:01 ssid Corp")
	})
	x.send(0, 2412, -50, beacon(mac(1), 1, dot11.SSIDElement("Corp"), wpa2(true)))
	x.send(0, 2412, -50, beacon(mac(2), 1, dot11.SSIDElement("Corp"), wpa2(true)))
	d := x.a.Learn()
	if len(d.Skipped) != 1 || d.Skipped[0].Reason != "rogue-ap finding" || len(d.Policy.APs) != 1 || d.Policy.Networks[0].PMF != "capable" {
		t.Fatalf("%+v", d)
	}
}
