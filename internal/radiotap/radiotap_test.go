package radiotap

import (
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
