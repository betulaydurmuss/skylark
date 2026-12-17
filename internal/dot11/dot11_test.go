package dot11

import (
	"errors"
	"slices"
	"testing"

	"github.com/betulaydurmuss/skylark/internal/pcap"
	"github.com/betulaydurmuss/skylark/internal/radiotap"
)

var (
	ap  = MAC{0x00, 0x00, 0x5e, 0x00, 0x53, 0x01}
	sta = MAC{0x00, 0x00, 0x5e, 0x00, 0x53, 0x20}
	out = MAC{0x00, 0x00, 0x5e, 0x00, 0x53, 0x99}
)

func TestMAC(t *testing.T) {
	m, err := ParseMAC("02-00-5E-00-53-0a")
	if err != nil || m.String() != "02:00:5e:00:53:0a" || !m.Local() || m.Group() || m.IsZero() {
		t.Fatal(m, err)
	}
	if !Broadcast.Group() || !(MAC{}).IsZero() {
		t.Fatal("broadcast")
	}
	var back MAC
	b, _ := m.MarshalText()
	if back.UnmarshalText(b) != nil || back != m {
		t.Fatal(back)
	}
	for _, bad := range []string{"", "00:00:5e:00:53", "00:00:5e:00:53:zz", "000:00:5e:00:53:01"} {
		if _, err := ParseMAC(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	if back.UnmarshalText([]byte("x")) == nil {
		t.Fatal("bad text accepted")
	}
}

func TestHeaders(t *testing.T) {
	f, err := Parse(MgmtFrame(Beacon, Broadcast, ap, ap, 300, BeaconBody(1, 100, CapESS)))
	if err != nil || f.Name() != "beacon" || f.Addr1 != Broadcast || f.Addr2 != ap || f.Seq != 300 || f.Addrs != 3 {
		t.Fatalf("%+v %v", f, err)
	}
	if b, ok := f.BSSID(); !ok || b != ap || f.Source() != ap {
		t.Fatal("bssid")
	}
	up, _ := Parse(DataFrame(sta, ap, out, true, 1, 100))
	down, _ := Parse(DataFrame(sta, ap, out, false, 2, 100))
	if b, _ := up.BSSID(); b != ap || up.Source() != sta || !up.Protected() || len(up.Body) != 100 || up.Name() != "data" {
		t.Fatalf("%+v", up)
	}
	if b, _ := down.BSSID(); b != ap || down.Addr1 != sta {
		t.Fatalf("%+v", down)
	}
	wds := header(TypeData, 0, FlagToDS|FlagFromDS, ap, sta, out, 3)
	wds = append(wds, out[:]...)
	w, err := Parse(append(wds, 1, 2, 3))
	if err != nil || w.Addrs != 4 || w.Addr4 != out || len(w.Body) != 3 {
		t.Fatalf("%+v %v", w, err)
	}
	if _, ok := w.BSSID(); ok {
		t.Fatal("a four-address frame has no single BSSID")
	}
	ack, _ := Parse(ACK(sta))
	rts, _ := Parse(RTS(ap, sta, 44))
	if ack.Name() != "control" || ack.Addrs != 1 || rts.Addrs != 2 || rts.Addr2 != sta || rts.Duration != 44 {
		t.Fatalf("%+v %+v", ack, rts)
	}
	if _, ok := ack.BSSID(); ok {
		t.Fatal("control frames have no BSSID")
	}
	for name, b := range map[string][]byte{
		"tiny":    {0x80, 0},
		"mgmt":    MgmtFrame(Beacon, Broadcast, ap, ap, 1, nil)[:20],
		"rts":     RTS(ap, sta, 0)[:12],
		"wds":     wds[:26],
		"ht ctrl": header(TypeMgmt, Beacon, FlagOrder, Broadcast, ap, ap, 1),
	} {
		if _, err := Parse(b); !errors.Is(err, ErrShort) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := Parse([]byte{0x81, 0, 0, 0, 1, 2, 3, 4, 5, 6}); err == nil {
		t.Fatal("version 1 accepted")
	}
	if e, _ := Parse([]byte{0x0c, 0, 0, 0, 1, 2, 3, 4, 5, 6, 7}); e.Name() != "extension" || len(e.Body) != 1 {
		t.Fatalf("%+v", e)
	}
	if (Frame{Type: TypeMgmt, Subtype: 15}).Name() != "mgmt-15" {
		t.Fatal("unknown subtype name")
	}
}

func TestDecode(t *testing.T) {
	frame := WithFCS(MgmtFrame(Deauth, sta, ap, ap, 9, ReasonBody(7)))
	radio := radiotap.Build(radiotap.Header{Flags: radiotap.FlagFCS, Freq: 2412, Signal: -60, HasSignal: true, Rate: 2})
	b := slices.Concat(radio, frame)
	f, err := Decode(pcap.LinkRadiotap, b, len(b))
	if err != nil || f.BadFCS || f.Name() != "deauth" || !f.HasRadio || f.Radio.Signal != -60 || f.Len != len(frame) || len(f.Body) != 2 {
		t.Fatalf("%+v %v", f, err)
	}
	// A flipped bit breaks the check sequence.
	b[len(radio)+20] ^= 1
	if f, _ := Decode(pcap.LinkRadiotap, b, len(b)); !f.BadFCS {
		t.Fatal("damage not seen")
	}
	// A cut frame cannot be checked, so it is not called damaged.
	if f, _ := Decode(pcap.LinkRadiotap, b[:len(b)-1], len(b)); f.BadFCS {
		t.Fatal("cut frame called damaged")
	}
	noFCS := append(radiotap.Build(radiotap.Header{Freq: 5180}), MgmtFrame(Deauth, sta, ap, ap, 9, ReasonBody(7))...)
	if f, err := Decode(pcap.LinkRadiotap, noFCS, len(noFCS)); err != nil || f.Len != 26+4 {
		t.Fatalf("%+v %v", f, err)
	}
	if f, err := Decode(pcap.LinkIEEE80211, frame[:26], 26); err != nil || f.HasRadio || f.Len != 30 {
		t.Fatalf("%+v %v", f, err)
	}
	if _, err := Decode(pcap.LinkEthernet, frame, len(frame)); !errors.Is(err, ErrLink) {
		t.Fatal(err)
	}
	if _, err := Decode(pcap.LinkRadiotap, []byte{0, 0, 9}, 3); err == nil {
		t.Fatal("bad radiotap accepted")
	}
	short := append(radiotap.Build(radiotap.Header{Flags: radiotap.FlagFCS}), 1, 2)
	if _, err := Decode(pcap.LinkRadiotap, short, len(short)); !errors.Is(err, ErrShort) {
		t.Fatal(err)
	}
}

func mgmt(t *testing.T, b []byte) Mgmt {
	t.Helper()
	f, err := Parse(b)
	if err != nil {
		t.Fatal(err)
	}
	m, err := ParseMgmt(f)
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func TestManagementBodies(t *testing.T) {
	rsn := NewRSN([]uint8{4}, []uint8{2}, true, false)
	m := mgmt(t, MgmtFrame(Beacon, Broadcast, ap, ap, 1, BeaconBody(123456, 100, CapESS|CapPrivacy,
		SSIDElement("Corp Wi-Fi"), RatesElement(0x82, 0x84, 0x8b, 0x96, 12, 18, 24, 36), DSElement(6), CountryElement("DE"),
		RSNElement(rsn), HTCapElement(), HTOpElement(6, 1), WPSElement(true))))
	e := m.Elements
	if m.TSF != 123456 || m.Interval != 100 || e.SSID != "Corp Wi-Fi" || e.Hidden || e.Channel != 6 || e.Country != "DE" || !e.WPS || !e.WPSConfigured || e.Bad {
		t.Fatalf("%+v %+v", m, e)
	}
	if e.Width() != 40 || !slices.Equal(e.Standards("2.4"), []string{"b", "g", "n"}) || !slices.Equal(e.Rates[:3], []uint8{2, 4, 11}) {
		t.Fatal(e.Width(), e.Standards("2.4"), e.Rates)
	}
	if s := SecurityOf(m.Cap, e); s.Label() != "WPA2-PSK" || s.PMF != "capable" || !slices.Equal(s.Ciphers, []string{"CCMP"}) || s.HasTKIP() {
		t.Fatalf("%+v", s)
	}

	assoc := mgmt(t, MgmtFrame(AssocReq, ap, sta, ap, 2, AssocReqBody(CapESS, 10, SSIDElement("Corp Wi-Fi"))))
	if assoc.Listen != 10 || assoc.Elements.SSID != "Corp Wi-Fi" {
		t.Fatalf("%+v", assoc)
	}
	re := append(AssocReqBody(CapESS, 10), out[:]...)
	re = append(re, SSIDElement("x")...)
	if r := mgmt(t, MgmtFrame(ReassocReq, ap, sta, ap, 3, re)); r.CurrentAP != out || r.Elements.SSID != "x" {
		t.Fatalf("%+v", r)
	}
	if r := mgmt(t, MgmtFrame(AssocResp, sta, ap, ap, 4, AssocRespBody(CapESS, 0, 5))); r.AID != 5 || r.Status != 0 {
		t.Fatalf("%+v", r)
	}
	if a := mgmt(t, MgmtFrame(Auth, ap, sta, ap, 5, AuthBody(3, 1, 0))); a.AuthAlg != 3 || a.AuthSeq != 1 {
		t.Fatalf("%+v", a)
	}
	if d := mgmt(t, MgmtFrame(Deauth, sta, ap, ap, 6, ReasonBody(7))); d.Reason != 7 || Reason(7) != "class 3 frame from an unassociated station" || Reason(99) != "reason 99" {
		t.Fatalf("%+v", d)
	}
	if a := mgmt(t, MgmtFrame(Action, ap, sta, ap, 7, []byte{3, 1})); a.Category != 3 {
		t.Fatalf("%+v", a)
	}
	if p := mgmt(t, MgmtFrame(ProbeReq, Broadcast, sta, Broadcast, 8, append(SSIDElement(""), RatesElement(2)...))); !p.Elements.HasSSID || !p.Elements.Hidden {
		t.Fatalf("%+v", p)
	}
	// Protected bodies are not read.
	f, _ := Parse(ProtectedMgmt(Deauth, sta, ap, ap, 9, 18))
	if p, err := ParseMgmt(f); err != nil || p.Reason != 0 {
		t.Fatal(p, err)
	}
	for _, st := range []uint8{Beacon, AssocReq, ReassocReq, AssocResp, Auth, Deauth, Action} {
		f, _ := Parse(MgmtFrame(st, ap, sta, ap, 1, nil))
		if _, err := ParseMgmt(f); !errors.Is(err, ErrShort) {
			t.Errorf("subtype %d: %v", st, err)
		}
	}
	data, _ := Parse(DataFrame(sta, ap, out, true, 1, 1))
	if _, err := ParseMgmt(data); err == nil {
		t.Fatal("data read as management")
	}
}

func TestElements(t *testing.T) {
	e := ParseElements(append(HiddenSSID(8), VHTOpElement(1, 42)...))
	if !e.Hidden || e.SSID != "" || !e.VHT || e.Width() != 80 || !slices.Equal(e.Standards("5"), []string{"a", "ac"}) {
		t.Fatalf("%+v", e)
	}
	if e := ParseElements(append(VHTOpElement(2, 50), HECapElement()...)); e.Width() != 160 || !e.HE {
		t.Fatalf("%+v", e)
	}
	if e := ParseElements([]byte{0, 5, 'a'}); !e.Bad {
		t.Fatal("overrun not seen")
	}
	if e := ParseElements([]byte{0, 1, 'a', 7}); !e.Bad || e.SSID != "a" {
		t.Fatal("trailing byte not seen")
	}
	if e := ParseElements(Element(IERSN, []byte{1, 0, 0, 0x0f, 0xac, 4, 5, 0})); !e.Bad || e.RSN != nil {
		t.Fatal("bad RSN accepted")
	}
	if e := ParseElements(append(SSIDElement("first"), SSIDElement("second")...)); e.SSID != "first" {
		t.Fatal(e.SSID)
	}
	// A minimal RSN element defaults to CCMP.
	if e := ParseElements(Element(IERSN, []byte{1, 0})); e.RSN == nil || e.RSN.Group.Cipher() != "CCMP" {
		t.Fatalf("%+v", e.RSN)
	}
	if e := ParseElements(WPSElement(false)); !e.WPS || e.WPSConfigured {
		t.Fatalf("%+v", e)
	}
	if s := (Suite{[3]byte{1, 2, 3}, 7}); s.Cipher() != "01-02-03:7" || s.AKM() != "01-02-03:7" {
		t.Fatal(s.Cipher())
	}
}

func TestSecurity(t *testing.T) {
	sec := func(cap uint16, els ...[]byte) Security {
		var b []byte
		for _, e := range els {
			b = append(b, e...)
		}
		return SecurityOf(cap, ParseElements(b))
	}
	cases := []struct {
		s     Security
		label string
		pmf   string
	}{
		{sec(CapESS), "Open", "none"},
		{sec(CapESS | CapPrivacy), "WEP", "none"},
		{sec(CapESS|CapPrivacy, WPAElement()), "WPA-PSK", "none"},
		{sec(CapPrivacy, RSNElement(NewRSN([]uint8{4}, []uint8{1}, false, false))), "WPA2-EAP", "none"},
		{sec(CapPrivacy, RSNElement(NewRSN([]uint8{4}, []uint8{8}, true, true))), "WPA3-SAE", "required"},
		{sec(CapPrivacy, RSNElement(NewRSN([]uint8{4}, []uint8{2, 8}, true, false))), "WPA2/WPA3-SAE", "capable"},
		{sec(CapPrivacy, RSNElement(NewRSN([]uint8{4}, []uint8{18}, true, true))), "OWE", "required"},
		{sec(CapPrivacy, RSNElement(NewRSN([]uint8{4}, []uint8{5}, true, true))), "WPA3-EAP", "required"},
		{sec(CapPrivacy, RSNElement(NewRSN([]uint8{9}, []uint8{12}, true, false))), "WPA3-EAP", "capable"},
	}
	for i, c := range cases {
		if c.s.Label() != c.label || c.s.PMF != c.pmf {
			t.Errorf("%d: %s %s, want %s %s", i, c.s.Label(), c.s.PMF, c.label, c.pmf)
		}
	}
	mixed := sec(CapPrivacy, RSNElement(NewRSN([]uint8{2, 4}, []uint8{2}, false, false)), WPAElement())
	if mixed.Label() != "WPA2-PSK" || !mixed.HasTKIP() || !slices.Equal(mixed.Ciphers, []string{"TKIP", "CCMP"}) {
		t.Fatalf("%+v", mixed)
	}
	if cases[0].s.Rank() >= cases[1].s.Rank() || cases[3].s.Rank() >= cases[5].s.Rank() || cases[5].s.Rank() >= cases[4].s.Rank() {
		t.Fatal("ranks")
	}
}
