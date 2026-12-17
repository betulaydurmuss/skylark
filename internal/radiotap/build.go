package radiotap

import "encoding/binary"

// Build writes a radiotap header carrying the fields h has: TSFT, flags,
// rate, channel, signal, noise, antenna, MCS and VHT. Tests and the demo
// put it in front of the frames they make.
func Build(h Header) []byte {
	var present uint32
	set := func(bit int, on bool) {
		if on {
			present |= 1 << bit
		}
	}
	set(TSFT, h.HasTSFT)
	set(Flags, h.Flags != 0)
	set(Rate, h.Rate != 0)
	set(Channel, h.Freq != 0)
	set(Signal, h.HasSignal)
	set(Noise, h.HasNoise)
	set(Antenna, h.Antenna != 0)
	set(MCS, h.HasMCS)
	set(VHT, h.HasVHT)

	b := []byte{0, 0, 0, 0, 0, 0, 0, 0}
	binary.LittleEndian.PutUint32(b[4:], present)
	for i := 0; i < len(field); i++ {
		if present&(1<<i) == 0 {
			continue
		}
		f := field[i]
		for len(b)%f.align != 0 {
			b = append(b, 0)
		}
		v := make([]byte, f.size)
		switch i {
		case TSFT:
			binary.LittleEndian.PutUint64(v, h.TSFT)
		case Flags:
			v[0] = h.Flags
		case Rate:
			v[0] = h.Rate
		case Channel:
			binary.LittleEndian.PutUint16(v, h.Freq)
			binary.LittleEndian.PutUint16(v[2:], h.ChanFlags)
		case Signal:
			v[0] = byte(h.Signal)
		case Noise:
			v[0] = byte(h.Noise)
		case Antenna:
			v[0] = h.Antenna
		case MCS:
			v[0] = 0x01 | 0x02 // bandwidth and MCS index known
			if h.MCSWidth == 40 {
				v[1] = 1
			}
			v[2] = h.MCSIndex
		case VHT:
			binary.LittleEndian.PutUint16(v, 0x0040) // bandwidth known
			v[3] = map[int]uint8{20: 0, 40: 1, 80: 4, 160: 11}[h.VHTWidth]
			v[4] = h.VHTMCS<<4 | h.VHTNSS
		}
		b = append(b, v...)
	}
	binary.LittleEndian.PutUint16(b[2:], uint16(len(b))) //nolint:gosec // a few dozen bytes
	return b
}
