package radiotap

import (
	"encoding/binary"
	"errors"
	"testing"
)

func TestRoundTrip(t *testing.T) {
	in := Header{
		TSFT: 123456789, HasTSFT: true, Flags: FlagFCS | FlagShortPreamble, Rate: 12, Freq: 2437, ChanFlags: 0x00a0,
		Signal: -52, HasSignal: true, Noise: -95, HasNoise: true, Antenna: 1,
	}
	b := Build(in)
	h, err := Parse(append(b, 0x80, 0x00))
	if err != nil {
		t.Fatal(err)
	}
	in.Length = len(b)
	if h != in {
		t.Fatalf("got %+v\nwant %+v", h, in)
	}
	if !h.FCS() || h.BadFCS() || h.RateMbps() != 6 {
		t.Fatal(h.FCS(), h.BadFCS(), h.RateMbps())
	}
	// TSFT is aligned to eight bytes after the present word.
	if b[8] != 0x15 || b[16] != FlagFCS|FlagShortPreamble {
		t.Fatalf("% x", b)
	}
}

func TestMCSAndVHT(t *testing.T) {
	h, err := Parse(Build(Header{Freq: 5180, HasMCS: true, MCSIndex: 15, MCSWidth: 40}))
	if err != nil || !h.HasMCS || h.MCSIndex != 15 || h.MCSWidth != 40 {
		t.Fatal(h, err)
	}
	// MCS 15 is two streams of MCS 7: 2 x 65 x 2.077.
	if r := h.RateMbps(); r < 269 || r > 271 {
		t.Fatal(r)
	}
	h, err = Parse(Build(Header{Freq: 5180, HasVHT: true, VHTMCS: 9, VHTNSS: 2, VHTWidth: 80}))
	if err != nil || h.VHTWidth != 80 || h.VHTMCS != 9 || h.VHTNSS != 2 {
		t.Fatal(h, err)
	}
	if r := h.RateMbps(); r < 780 || r > 781 {
		t.Fatal(r)
	}
	if (Header{}).RateMbps() != 0 {
		t.Fatal("rate without a rate field")
	}
}

// TestNamespaces builds a header the way multi-antenna cards write it: a
// second radiotap namespace with per-antenna signals and a vendor
// namespace whose data is skipped.
func TestNamespaces(t *testing.T) {
	words := []uint32{
		1<<Flags | 1<<Rate | 1<<Channel | 1<<Signal | 1<<nsRadiotap | 1<<ext,
		1<<Signal | 1<<Antenna | 1<<nsVendor | 1<<ext,
		1 << 0,
	}
	b := make([]byte, 16, 36)
	for i, w := range words {
		binary.LittleEndian.PutUint32(b[4+4*i:], w)
	}
	b = append(b, FlagBadFCS, 2)             // flags, rate at 16 and 17
	b = append(b, 0x6c, 0x09, 0xa0, 0x00)    // channel 2412 at 18
	b = append(b, 0xd8)                      // signal -40 at 22
	b = append(b, 0xd6, 2)                   // antenna 2: signal -42 at 23, antenna at 24
	b = append(b, 0)                         // pad to 26
	b = append(b, 0x00, 0x11, 0x22, 0, 4, 0) // vendor namespace: OUI, sub, skip 4
	b = append(b, 9, 9, 9, 9)                // vendor data
	binary.LittleEndian.PutUint16(b[2:], uint16(len(b)))
	h, err := Parse(b)
	if err != nil {
		t.Fatal(err)
	}
	if h.Signal != -40 || h.Freq != 2412 || h.Rate != 2 || h.Antenna != 2 || !h.BadFCS() || h.Partial || h.Length != 36 {
		t.Fatalf("%+v", h)
	}
}

func TestPartialAndErrors(t *testing.T) {
	// A field past the known ones stops the parse but keeps what came first.
	b := Build(Header{Rate: 2})
	binary.LittleEndian.PutUint32(b[4:], binary.LittleEndian.Uint32(b[4:])|1<<28)
	h, err := Parse(b)
	if err != nil || !h.Partial || h.Rate != 2 {
		t.Fatal(h, err)
	}
	for name, c := range map[string][]byte{
		"short":     {0, 0, 8},
		"long":      {0, 0, 40, 0, 0, 0, 0, 0},
		"no end":    {0, 0, 8, 0, 0, 0, 0, 0x80},
		"field cut": {0, 0, 8, 0, 1, 0, 0, 0},
	} {
		if _, err := Parse(c); !errors.Is(err, ErrShort) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := Parse([]byte{1, 0, 8, 0, 0, 0, 0, 0}); !errors.Is(err, ErrVersion) {
		t.Fatal(err)
	}
}

func TestChannels(t *testing.T) {
	cases := []struct {
		freq uint16
		ch   int
		band string
	}{{2412, 1, "2.4"}, {2437, 6, "2.4"}, {2472, 13, "2.4"}, {2484, 14, "2.4"}, {5180, 36, "5"}, {5825, 165, "5"}, {5955, 1, "6"}, {6115, 33, "6"}, {900, 0, ""}}
	for _, c := range cases {
		ch, band := ChannelOf(c.freq)
		if ch != c.ch || band != c.band {
			t.Errorf("%d: %d %s", c.freq, ch, band)
		}
		if c.ch != 0 && FreqOf(ch, band) != c.freq {
			t.Errorf("back %d: %d", c.freq, FreqOf(ch, band))
		}
	}
}
