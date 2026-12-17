// Package radiotap reads the radiotap header that monitor-mode captures put
// in front of every 802.11 frame: when it was heard, on which frequency,
// how loud, at what rate, and whether the frame check sequence was kept.
package radiotap

import (
	"encoding/binary"
	"errors"
	"fmt"
)

// Errors.
var (
	ErrShort   = errors.New("radiotap header cut short")
	ErrVersion = errors.New("radiotap version is not 0")
)

// Present bits of the radiotap namespace.
const (
	TSFT     = 0
	Flags    = 1
	Rate     = 2
	Channel  = 3
	FHSS     = 4
	Signal   = 5
	Noise    = 6
	Antenna  = 11
	XChannel = 18
	MCS      = 19
	VHT      = 21

	nsRadiotap = 29
	nsVendor   = 30
	ext        = 31
)

// Flag bits.
const (
	FlagShortPreamble = 0x02
	FlagFCS           = 0x10 // the frame ends with its 4-byte check sequence
	FlagBadFCS        = 0x40
)

// field gives the alignment and size of each field of the radiotap
// namespace, by present bit. A field skylark does not know ends the
// parse, since its size is unknown.
var field = [...]struct{ align, size int }{
	{8, 8},  // 0 TSFT
	{1, 1},  // 1 flags
	{1, 1},  // 2 rate
	{2, 4},  // 3 channel
	{1, 2},  // 4 FHSS
	{1, 1},  // 5 antenna signal, dBm
	{1, 1},  // 6 antenna noise, dBm
	{2, 2},  // 7 lock quality
	{2, 2},  // 8 TX attenuation
	{2, 2},  // 9 dB TX attenuation
	{1, 1},  // 10 dBm TX power
	{1, 1},  // 11 antenna
	{1, 1},  // 12 dB antenna signal
	{1, 1},  // 13 dB antenna noise
	{2, 2},  // 14 RX flags
	{2, 2},  // 15 TX flags
	{1, 1},  // 16 RTS retries
	{1, 1},  // 17 data retries
	{4, 8},  // 18 extended channel
	{1, 3},  // 19 MCS
	{4, 8},  // 20 A-MPDU status
	{2, 12}, // 21 VHT
	{8, 12}, // 22 timestamp
	{2, 12}, // 23 HE
	{2, 12}, // 24 HE-MU
	{2, 6},  // 25 HE-MU other user
	{1, 1},  // 26 zero-length PSDU
	{2, 4},  // 27 L-SIG
}

// Header is what a radiotap header said about one frame.
type Header struct {
	// Length is the size of the header; the 802.11 frame starts there.
	Length  int
	TSFT    uint64
	HasTSFT bool
	Flags   uint8
	// Rate is the legacy data rate in units of 500 kb/s, or 0.
	Rate uint8
	Freq uint16
	// ChanFlags are the channel flags of the channel field.
	ChanFlags uint16
	Signal    int8
	HasSignal bool
	Noise     int8
	HasNoise  bool
	Antenna   uint8
	// MCSIndex is set for HT frames; MCSWidth is 20 or 40.
	MCSIndex uint8
	MCSWidth int
	HasMCS   bool
	// VHT gives the MCS, spatial streams and width of a VHT frame.
	VHTMCS   uint8
	VHTNSS   uint8
	VHTWidth int
	HasVHT   bool
	// Partial is set when a field skylark does not know stopped the
	// parse; the fields before it are still good.
	Partial bool
}

// FCS reports whether the frame after the header ends with its check
// sequence.
func (h Header) FCS() bool { return h.Flags&FlagFCS != 0 }

// BadFCS reports whether the capturing card marked the frame as damaged.
func (h Header) BadFCS() bool { return h.Flags&FlagBadFCS != 0 }

// Parse reads the radiotap header at the start of b.
func Parse(b []byte) (Header, error) {
	var h Header
	if len(b) < 8 {
		return h, ErrShort
	}
	if b[0] != 0 {
		return h, ErrVersion
	}
	n := int(binary.LittleEndian.Uint16(b[2:4]))
	if n < 8 || n > len(b) {
		return h, fmt.Errorf("%w: header says %d bytes, frame has %d", ErrShort, n, len(b))
	}
	h.Length = n
	b = b[:n]
	var words []uint32
	for off := 4; ; off += 4 {
		if off+4 > n {
			return h, ErrShort
		}
		w := binary.LittleEndian.Uint32(b[off:])
		words = append(words, w)
		if w&(1<<ext) == 0 {
			break
		}
	}
	off := 4 + 4*len(words)
	vendor := false
	skip := 0
	base := 0
	seenSignal := false
	for _, w := range words {
		if vendor && skip > 0 {
			// The data of a vendor namespace is skipped as a whole.
			off += skip
			skip = 0
		}
		for bit := 0; bit < nsRadiotap; bit++ {
			if w&(1<<bit) == 0 || vendor {
				continue
			}
			i := base + bit
			if i >= len(field) {
				h.Partial = true
				return h, nil
			}
			f := field[i]
			off = (off + f.align - 1) / f.align * f.align
			if off+f.size > n {
				return h, ErrShort
			}
			var v [12]byte
			copy(v[:], b[off:off+f.size])
			h.read(i, v, &seenSignal)
			off += f.size
		}
		switch {
		case w&(1<<nsRadiotap) != 0:
			vendor, base = false, 0
		case w&(1<<nsVendor) != 0:
			off = (off + 1) / 2 * 2
			if off+6 > n {
				return h, ErrShort
			}
			skip = int(binary.LittleEndian.Uint16(b[off+4:]))
			off += 6
			vendor, base = true, 0
		default:
			base += 32
		}
	}
	return h, nil
}

// read stores field i; v holds its bytes, zero-padded.
func (h *Header) read(i int, v [12]byte, seenSignal *bool) {
	c0, c1, c2, c3, c4 := v[0], v[1], v[2], v[3], v[4] //nolint:gosec // v is a 12-byte array
	switch i {
	case TSFT:
		h.TSFT, h.HasTSFT = binary.LittleEndian.Uint64(v[:]), true
	case Flags:
		h.Flags = v[0]
	case Rate:
		h.Rate = v[0]
	case Channel:
		h.Freq = binary.LittleEndian.Uint16(v[:])
		h.ChanFlags = binary.LittleEndian.Uint16(v[2:])
	case Signal:
		// Later namespaces repeat the signal per antenna; the first is
		// the combined one.
		if !*seenSignal {
			h.Signal, h.HasSignal = int8(v[0]), true //nolint:gosec // dBm is signed
			*seenSignal = true
		}
	case Noise:
		if !h.HasNoise {
			h.Noise, h.HasNoise = int8(v[0]), true //nolint:gosec // dBm is signed
		}
	case Antenna:
		h.Antenna = v[0]
	case XChannel:
		if h.Freq == 0 {
			h.Freq = binary.LittleEndian.Uint16(v[4:])
		}
	case MCS:
		h.HasMCS = true
		h.MCSIndex = c2
		h.MCSWidth = 20
		if c0&0x01 != 0 && c1&0x03 == 1 {
			h.MCSWidth = 40
		}
	case VHT:
		h.HasVHT = true
		h.VHTWidth = vhtWidth(c3)
		h.VHTMCS = c4 >> 4
		h.VHTNSS = c4 & 0x0f
	}
}

func vhtWidth(bw uint8) int {
	switch {
	case bw == 0:
		return 20
	case bw <= 3:
		return 40
	case bw <= 10:
		return 80
	}
	return 160
}

// HT and VHT rates for one spatial stream at 20 MHz with the long guard
// interval, in Mb/s, by MCS.
var mcs20 = [...]float64{6.5, 13, 19.5, 26, 39, 52, 58.5, 65, 78, 86.7}

// widthFactor scales a 20 MHz rate to a wider channel.
func widthFactor(w int) float64 {
	switch w {
	case 40:
		return 2.077
	case 80:
		return 4.5
	case 160:
		return 9
	}
	return 1
}

// RateMbps is the data rate the frame was sent at, or 0 when the header
// does not say.
func (h Header) RateMbps() float64 {
	switch {
	case h.Rate > 0:
		return float64(h.Rate) / 2
	case h.HasVHT && h.VHTNSS > 0 && int(h.VHTMCS) < len(mcs20):
		return mcs20[h.VHTMCS] * float64(h.VHTNSS) * widthFactor(h.VHTWidth)
	case h.HasMCS:
		streams := float64(h.MCSIndex/8 + 1)
		return mcs20[h.MCSIndex%8] * streams * widthFactor(h.MCSWidth)
	}
	return 0
}

// ChannelOf turns a frequency in MHz into an 802.11 channel number and its
// band: "2.4", "5" or "6" GHz. It returns 0 for a frequency outside them.
func ChannelOf(freq uint16) (int, string) {
	f := int(freq)
	switch {
	case f == 2484:
		return 14, "2.4"
	case f >= 2412 && f <= 2472:
		return (f - 2407) / 5, "2.4"
	case f >= 5955 && f <= 7115:
		return (f - 5950) / 5, "6"
	case f >= 5160 && f <= 5885:
		return (f - 5000) / 5, "5"
	}
	return 0, ""
}

// FreqOf is the centre frequency of a channel in a band.
func FreqOf(channel int, band string) uint16 {
	var f int
	switch band {
	case "2.4":
		if channel == 14 {
			return 2484
		}
		f = 2407 + 5*channel
	case "5":
		f = 5000 + 5*channel
	case "6":
		f = 5950 + 5*channel
	}
	return uint16(f) //nolint:gosec // a few thousand
}
