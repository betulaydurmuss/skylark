// Package demo writes a made-up monitor-mode capture for trying skylark
// without a capture of one's own: three minutes of an office's air with
// its two "Corp Wi-Fi" access points, a guest network, a hidden lab
// network, a WEP printer, the neighbours' networks and their clients,
// and an intruder working through the usual wireless attacks: a
// deauthentication flood, an open evil twin that the victim then joins, a
// broadcast deauthentication, a karma access point, a beacon flood, a
// cloned BSSID, an authentication flood and malformed frames. Policy is
// the policy the office means to follow. Every MAC address is from the
// documentation range 00:00:5e:00:53:00/24, or that range with the
// locally administered bit set.
package demo

import (
	"context"
	"fmt"
	"io"
	"math/rand/v2"
	"sort"
	"time"

	"github.com/betulaydurmuss/skylark/internal/dot11"
	"github.com/betulaydurmuss/skylark/internal/pcap"
	"github.com/betulaydurmuss/skylark/internal/radiotap"
)

// Start is when the demo capture begins.
var Start = time.Date(2026, 11, 10, 9, 0, 0, 0, time.UTC)

// Length is how long the demo capture runs.
const Length = 180 * time.Second

// Policy is the policy of the demo office.
const Policy = `# The office air of the demo capture.
network "Corp Wi-Fi" security wpa2 pmf capable
network Guest security open
network Lab security wpa3 pmf required hidden

ap 00:00:5e:00:53:01 ssid "Corp Wi-Fi" channel 1 name lobby
ap 00:00:5e:00:53:02 ssid "Corp Wi-Fi" channel 36 name floor-2
ap 00:00:5e:00:53:03 ssid Guest channel 6 name lobby-guest
ap 00:00:5e:00:53:04 ssid Lab channel 44 name lab
`

// Frame is one captured frame, At after Start. Data may hold fewer bytes
// than Len, as with a snap length.
type Frame struct {
	At   time.Duration
	Data []byte
	Len  int
}

// MAC returns the documentation MAC address 00:00:5e:00:53:n.
func MAC(n byte) dot11.MAC { return dot11.MAC{0x00, 0x00, 0x5e, 0x00, 0x53, n} }

// Random returns MAC(n) with the locally administered bit set, as phones
// use while they look for networks.
func Random(n byte) dot11.MAC { return dot11.MAC{0x02, 0x00, 0x5e, 0x00, 0x53, n} }

type ap struct {
	mac    dot11.MAC
	freq   uint16
	signal int8
	tsf    uint64
	cap    uint16
	els    [][]byte
}

type gen struct {
	rng    *rand.Rand
	frames []Frame
	seq    uint16
}

func sec(f float64) time.Duration { return time.Duration(f * float64(time.Second)) }

func (g *gen) next() uint16 {
	g.seq = (g.seq + 1) & 0x0fff
	return g.seq
}

func (g *gen) noise(base int8) int8 { return base + int8(g.rng.IntN(7)) - 3 } //nolint:gosec // 0 to 6

// radio is the radiotap header the capturing card wrote: 1 Mb/s for
// 2.4 GHz management frames, 6 Mb/s for 5 GHz ones.
func radio(freq uint16, signal int8) radiotap.Header {
	rate := uint8(2)
	if freq > 5000 {
		rate = 12
	}
	return radiotap.Header{Flags: radiotap.FlagFCS, Freq: freq, Signal: signal, HasSignal: true, Rate: rate, Antenna: 1}
}

func (g *gen) emit(at time.Duration, h radiotap.Header, frame []byte) {
	g.cut(at, h, frame, len(frame)+4)
}

// cut keeps only the first keep bytes after the radio header, as a
// capture with a snap length does.
func (g *gen) cut(at time.Duration, h radiotap.Header, frame []byte, keep int) {
	if at < 0 || at >= Length {
		return
	}
	b := append(radiotap.Build(h), dot11.WithFCS(frame)...)
	whole := len(b)
	rh := len(b) - len(frame) - 4
	b = b[:min(whole, rh+keep)]
	g.frames = append(g.frames, Frame{At: at, Data: b, Len: whole})
}

func (g *gen) beacon(at time.Duration, a ap) {
	tsf := a.tsf + uint64(at.Microseconds()) //nolint:gosec // never negative
	body := dot11.BeaconBody(tsf, 100, a.cap, a.els...)
	g.emit(at, radio(a.freq, g.noise(a.signal)), dot11.MgmtFrame(dot11.Beacon, dot11.Broadcast, a.mac, a.mac, g.next(), body))
}

// every is how often the demo keeps a beacon: the capturing card hops
// between channels and hears only some of them.
const every = 4 * 102400 * time.Microsecond

func (g *gen) beacons(a ap, from, to time.Duration) {
	for at := from; at < to; at += every {
		g.beacon(at+time.Duration(g.rng.IntN(2000))*time.Microsecond, a)
	}
}

// data sends a data frame between a station and its access point,
// keeping only its header and a little of the encrypted body.
func (g *gen) data(at time.Duration, sta dot11.MAC, a ap, up bool, size int, signal int8) {
	frame := dot11.DataFrame(sta, a.mac, MAC(0x99), up, g.next(), size)
	g.cut(at, radio(a.freq, g.noise(signal)), frame, 40)
	if !up {
		g.emit(at+sec(0.0003), radio(a.freq, g.noise(signal)), dot11.ACK(a.mac))
	}
}

// join is a station associating with an access point.
func (g *gen) join(at time.Duration, sta dot11.MAC, a ap, ssid string, signal int8) {
	h := radio(a.freq, signal)
	g.emit(at, h, dot11.MgmtFrame(dot11.Auth, a.mac, sta, a.mac, g.next(), dot11.AuthBody(0, 1, 0)))
	g.emit(at+sec(0.002), radio(a.freq, a.signal), dot11.MgmtFrame(dot11.Auth, sta, a.mac, a.mac, g.next(), dot11.AuthBody(0, 2, 0)))
	g.emit(at+sec(0.004), h, dot11.MgmtFrame(dot11.AssocReq, a.mac, sta, a.mac, g.next(),
		dot11.AssocReqBody(dot11.CapESS, 10, dot11.SSIDElement(ssid), dot11.RatesElement(0x82, 0x84, 12, 24))))
	g.emit(at+sec(0.006), radio(a.freq, a.signal), dot11.MgmtFrame(dot11.AssocResp, sta, a.mac, a.mac, g.next(), dot11.AssocRespBody(dot11.CapESS, 0, 1)))
}

// talk sends traffic between a station and its access point.
func (g *gen) talk(sta dot11.MAC, a ap, from, to time.Duration, gap float64, signal int8) {
	for at := from; at < to; at += sec(gap * (0.5 + g.rng.Float64())) {
		g.data(at, sta, a, g.rng.IntN(3) == 0, 100+g.rng.IntN(1400), signal)
	}
}

func rsn(akms []uint8, pmfc, pmfr bool) []byte {
	return dot11.RSNElement(dot11.NewRSN([]uint8{4}, akms, pmfc, pmfr))
}

var (
	rates24 = dot11.RatesElement(0x82, 0x84, 0x8b, 0x96, 12, 18, 24, 36)
	rates5  = dot11.RatesElement(0x8c, 0x12, 0x98, 0x24, 0xb0, 0x48, 0x60, 0x6c)
	ratesB  = dot11.RatesElement(0x82, 0x84, 0x8b, 0x96)
	priv    = uint16(dot11.CapESS | dot11.CapPrivacy)
)

// The office and its neighbours.
var (
	lobby = ap{MAC(0x01), 2412, -48, 81_000_000_000, priv, [][]byte{dot11.SSIDElement("Corp Wi-Fi"), rates24, dot11.DSElement(1),
		dot11.CountryElement("DE"), rsn([]uint8{2}, true, false), dot11.HTCapElement(), dot11.HTOpElement(1, 0)}}
	// floor2 was moved from channel 36 to 40 without the policy knowing.
	floor2 = ap{MAC(0x02), 5200, -58, 82_000_000_000, priv, [][]byte{dot11.SSIDElement("Corp Wi-Fi"), rates5, dot11.DSElement(40),
		dot11.CountryElement("DE"), rsn([]uint8{2}, true, false), dot11.HTCapElement(), dot11.HTOpElement(40, 3), dot11.VHTOpElement(1, 42)}}
	guest = ap{MAC(0x03), 2437, -52, 83_000_000_000, dot11.CapESS, [][]byte{dot11.SSIDElement("Guest"), rates24, dot11.DSElement(6),
		dot11.CountryElement("DE"), dot11.HTCapElement(), dot11.HTOpElement(6, 0)}}
	lab = ap{MAC(0x04), 5220, -66, 84_000_000_000, priv, [][]byte{dot11.HiddenSSID(3), rates5, dot11.DSElement(44),
		rsn([]uint8{8}, true, true), dot11.HTCapElement(), dot11.HTOpElement(44, 0), dot11.VHTOpElement(1, 42), dot11.HECapElement()}}
	printer = ap{MAC(0x05), 2437, -61, 5_000_000, priv, [][]byte{dot11.SSIDElement("PRINT-3F"), ratesB, dot11.DSElement(6)}}
	bakery  = ap{MAC(0x10), 2422, -71, 910_000_000_000, priv, [][]byte{dot11.SSIDElement("Bakery"), rates24, dot11.DSElement(3),
		rsn([]uint8{2}, false, false), dot11.HTCapElement(), dot11.HTOpElement(3, 0), dot11.WPSElement(true)}}
	flat   = ap{MAC(0x11), 2462, -77, 911_000_000_000, priv, [][]byte{dot11.SSIDElement("Flat 4B"), rates24, dot11.DSElement(11), dot11.WPAElement()}}
	studio = ap{MAC(0x12), 5745, -74, 912_000_000_000, priv, [][]byte{dot11.SSIDElement("Studio Net"), rates5, dot11.DSElement(149),
		rsn([]uint8{2, 8}, true, false), dot11.HTCapElement(), dot11.HTOpElement(149, 1), dot11.VHTOpElement(1, 155)}}
	camlink = ap{MAC(0x13), 2462, -69, 913_000_000_000, priv, [][]byte{dot11.SSIDElement("CamLink"), ratesB, dot11.DSElement(11),
		rsn([]uint8{2}, false, false)}}
)

// The intruder's radios.
var (
	twin = ap{MAC(0x66), 2437, -36, 66_000, dot11.CapESS, [][]byte{dot11.SSIDElement("Corp Wi-Fi"), rates24, dot11.DSElement(6)}}
	// clone sends lobby's BSSID from another radio on channel 11.
	clone = ap{MAC(0x01), 2462, -41, 7_777_000_000, priv, [][]byte{dot11.SSIDElement("Corp Wi-Fi"), rates24, dot11.DSElement(11),
		dot11.CountryElement("DE"), rsn([]uint8{2}, true, false), dot11.HTCapElement(), dot11.HTOpElement(11, 0)}}
	karma = MAC(0x77)
	fuzz  = MAC(0x88)
)

// Frames returns the demo capture's frames in time order. The same
// frames come back on every call.
func Frames() []Frame {
	g := &gen{rng: rand.New(rand.NewPCG(4, 17))} //nolint:gosec // a repeatable demo, not a secret
	for _, a := range []ap{lobby, floor2, guest, lab, printer, bakery, flat, studio, camlink} {
		g.beacons(a, sec(g.rng.Float64()*0.4), Length)
	}

	// Phones look for networks without naming them.
	for i, at := range []float64{0.5, 3, 9, 21, 33} {
		g.emit(sec(at), radio(2412, -55), dot11.MgmtFrame(dot11.ProbeReq, dot11.Broadcast, Random(0x30+byte(i)), dot11.Broadcast, g.next(),
			append(dot11.SSIDElement(""), rates24...)))
	}

	// The office's own clients.
	laptop, phone, visitor, bench, desk, camera := MAC(0x20), MAC(0x21), MAC(0x22), MAC(0x23), MAC(0x25), MAC(0x26)
	g.join(sec(2), laptop, lobby, "Corp Wi-Fi", -45)
	g.talk(laptop, lobby, sec(2.1), sec(40), 0.4, -45)
	g.join(sec(5), phone, floor2, "Corp Wi-Fi", -60)
	g.talk(phone, floor2, sec(5.1), Length, 0.6, -60)
	g.join(sec(8), visitor, guest, "Guest", -57)
	g.talk(visitor, guest, sec(8.1), Length, 0.8, -57)
	// The lab client names the hidden network as it joins.
	g.join(sec(30), bench, lab, "Lab", -63)
	g.talk(bench, lab, sec(30.1), Length, 0.7, -63)
	g.talk(desk, printer, sec(1), Length, 2, -59)
	g.camera(camera)

	g.attacks(laptop)
	sort.SliceStable(g.frames, func(i, j int) bool { return g.frames[i].At < g.frames[j].At })
	return g.frames
}

// camera is an old 802.11b camera streaming to CamLink at 1 Mb/s, which
// fills channel 11. Its frames often arrive damaged.
func (g *gen) camera(cam dot11.MAC) {
	g.join(sec(1), cam, camlink, "CamLink", -70)
	for at := sec(1.1); at < Length; at += sec(1.0/45) + time.Duration(g.rng.IntN(500))*time.Microsecond {
		h := radio(camlink.freq, g.noise(-70))
		if g.rng.IntN(100) < 15 {
			h.Flags |= radiotap.FlagBadFCS
		}
		g.cut(at, h, dot11.DataFrame(cam, camlink.mac, MAC(0x98), true, g.next(), 1500), 40)
	}
}

func (g *gen) attacks(victim dot11.MAC) {
	// 40 s: a deauthentication flood knocks the laptop off lobby, sent in
	// lobby's name.
	for i := range 40 {
		g.emit(sec(40+0.1*float64(i)), radio(2412, g.noise(-38)), dot11.MgmtFrame(dot11.Deauth, victim, lobby.mac, lobby.mac, g.next(), dot11.ReasonBody(7)))
	}
	// 44 s: an open twin of Corp Wi-Fi appears on channel 6, and the
	// laptop, looking for its network by name, joins it.
	g.beacons(twin, sec(44), sec(150))
	g.emit(sec(45), radio(2437, -44), dot11.MgmtFrame(dot11.ProbeReq, dot11.Broadcast, victim, dot11.Broadcast, g.next(), append(dot11.SSIDElement("Corp Wi-Fi"), rates24...)))
	g.emit(sec(45.002), radio(2437, -36), dot11.MgmtFrame(dot11.ProbeResp, victim, twin.mac, twin.mac, g.next(), dot11.BeaconBody(66_000+45_000_000, 100, twin.cap, twin.els...)))
	g.join(sec(45.1), victim, twin, "Corp Wi-Fi", -44)
	g.talk(victim, twin, sec(45.2), sec(150), 0.4, -44)

	// 60 s: every guest is disconnected at once, in the guest network's name.
	for i := range 6 {
		g.emit(sec(60+0.2*float64(i)), radio(2437, g.noise(-37)), dot11.MgmtFrame(dot11.Deauth, dot11.Broadcast, guest.mac, guest.mac, g.next(), dot11.ReasonBody(7)))
	}

	// Phones ask for networks they remember; from 75 s a karma access
	// point answers each of them, and one phone joins it.
	asks := []struct {
		phone dot11.MAC
		ssid  string
	}{
		{Random(0x40), "HomeNet"}, {Random(0x40), "Airport Free"}, {Random(0x41), "Hotel Lobby"},
		{Random(0x41), "HomeNet"}, {Random(0x42), "Cafe Corner"},
	}
	for round := range 8 {
		for i, a := range asks {
			at := sec(20 + 14*float64(round) + 1.5*float64(i))
			g.emit(at, radio(2437, g.noise(-62)), dot11.MgmtFrame(dot11.ProbeReq, dot11.Broadcast, a.phone, dot11.Broadcast, g.next(),
				append(dot11.SSIDElement(a.ssid), rates24...)))
			if at >= sec(75) && at < sec(115) {
				g.emit(at+sec(0.003), radio(2437, g.noise(-40)), dot11.MgmtFrame(dot11.ProbeResp, a.phone, karma, karma, g.next(),
					dot11.BeaconBody(uint64(at.Microseconds()), 100, dot11.CapESS, dot11.SSIDElement(a.ssid), rates24, dot11.DSElement(6)))) //nolint:gosec // positive
			}
		}
	}
	g.join(sec(96.5), Random(0x42), ap{karma, 2437, -40, 0, dot11.CapESS, nil}, "Cafe Corner", -60)

	// 100 s: sixty made-up networks beacon on channel 1 for a few seconds.
	for i := range 60 {
		b := MAC(0xa0 + byte(i))
		fake := ap{b, 2412, -45, uint64(b[5]) * 1_000_000, dot11.CapESS, [][]byte{dot11.SSIDElement(fmt.Sprintf("FreeWiFi-%02X", i*7%256)), ratesB, dot11.DSElement(1)}}
		start := sec(100 + 0.07*float64(i))
		for k := range 3 {
			g.beacon(start+sec(0.5*float64(k)), fake)
		}
	}

	// 120 s: a second radio sends lobby's BSSID on channel 11 for twenty
	// seconds, its beacons falling between lobby's own.
	g.beacons(clone, sec(120.2), sec(140))

	// 140 s: thirty stations that do not exist authenticate to floor-2.
	for i := range 30 {
		at := sec(140 + 0.1*float64(i))
		sta := Random(0xe0 + byte(i))
		g.emit(at, radio(floor2.freq, g.noise(-42)), dot11.MgmtFrame(dot11.Auth, floor2.mac, sta, floor2.mac, g.next(), dot11.AuthBody(0, 1, 0)))
		g.emit(at+sec(0.002), radio(floor2.freq, floor2.signal), dot11.MgmtFrame(dot11.Auth, sta, floor2.mac, floor2.mac, g.next(), dot11.AuthBody(0, 2, 0)))
	}

	// 160 s: a fuzzer sends probe requests whose elements run past their
	// end, and an authentication frame cut short.
	for i := range 4 {
		g.emit(sec(160+0.5*float64(i)), radio(2412, -50), dot11.MgmtFrame(dot11.ProbeReq, dot11.Broadcast, fuzz, dot11.Broadcast, g.next(), []byte{0, 32, 'A', 'A', 'A', 'A'}))
	}
	g.emit(sec(162.5), radio(2412, -50), dot11.MgmtFrame(dot11.Auth, lobby.mac, fuzz, lobby.mac, g.next(), []byte{0, 0}))
}

// WritePcap writes the demo capture as a classic pcap file with radiotap
// headers and returns the number of frames.
func WritePcap(w io.Writer) (int, error) {
	pw, err := pcap.NewWriter(w, pcap.LinkRadiotap)
	if err != nil {
		return 0, err
	}
	frames := Frames()
	for _, f := range frames {
		if err := pw.WriteCut(Start.Add(f.At), f.Data, f.Len); err != nil {
			return 0, err
		}
	}
	return len(frames), nil
}

// Replay hands the demo frames to fn in step with a clock running speed
// times faster than real time, returning after the last frame or when ctx
// is done. It is the live source for the panel's demo mode.
func Replay(ctx context.Context, speed float64, fn func(pcap.Packet)) {
	if speed <= 0 {
		speed = 1
	}
	begin := time.Now()
	for _, f := range Frames() {
		due := begin.Add(time.Duration(float64(f.At) / speed))
		if wait := time.Until(due); wait > 0 {
			t := time.NewTimer(wait)
			select {
			case <-ctx.Done():
				t.Stop()
				return
			case <-t.C:
			}
		} else if ctx.Err() != nil {
			return
		}
		fn(pcap.Packet{Time: Start.Add(f.At), Data: f.Data, OrigLen: f.Len, Link: pcap.LinkRadiotap})
	}
}
