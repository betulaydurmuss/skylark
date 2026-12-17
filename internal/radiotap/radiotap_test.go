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
