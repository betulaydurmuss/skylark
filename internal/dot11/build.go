package dot11

import (
	"encoding/binary"
	"hash/crc32"
)

// header writes the common header of a management or data frame.
func header(typ, subtype, flags uint8, a1, a2, a3 MAC, seq uint16) []byte {
	b := make([]byte, 24)
	binary.LittleEndian.PutUint16(b, uint16(typ)<<2|uint16(subtype)<<4|uint16(flags)<<8)
	copy(b[4:], a1[:])
	copy(b[10:], a2[:])
	copy(b[16:], a3[:])
	binary.LittleEndian.PutUint16(b[22:], seq<<4)
	return b
}

// MgmtFrame builds a management frame from a destination, a source and a
// BSSID.
func MgmtFrame(subtype uint8, da, sa, bssid MAC, seq uint16, body []byte) []byte {
	return append(header(TypeMgmt, subtype, 0, da, sa, bssid, seq), body...)
}

// ProtectedMgmt builds a management frame whose body is encrypted, as
// deauthentication is under management frame protection.
func ProtectedMgmt(subtype uint8, da, sa, bssid MAC, seq uint16, size int) []byte {
	return append(header(TypeMgmt, subtype, FlagProtected, da, sa, bssid, seq), make([]byte, size)...)
}

// DataFrame builds a data frame of the given size. toAP selects the
// direction: a station sending to its access point, or the reverse.
func DataFrame(station, bssid, peer MAC, toAP bool, seq uint16, size int) []byte {
	var b []byte
	if toAP {
		b = header(TypeData, 8, FlagToDS|FlagProtected, bssid, station, peer, seq)
	} else {
		b = header(TypeData, 8, FlagFromDS|FlagProtected, station, bssid, peer, seq)
	}
	b = append(b, 0, 0) // QoS control
	return append(b, make([]byte, size)...)
}

// ACK builds an acknowledgement to ra.
func ACK(ra MAC) []byte {
	b := []byte{0xd4, 0, 0, 0}
	return append(b, ra[:]...)
}

// RTS builds a request to send from ta to ra.
func RTS(ra, ta MAC, duration uint16) []byte {
	b := []byte{0xb4, 0, 0, 0}
	binary.LittleEndian.PutUint16(b[2:], duration)
	b = append(b, ra[:]...)
	return append(b, ta[:]...)
}

// WithFCS appends the frame check sequence.
func WithFCS(b []byte) []byte {
	return binary.LittleEndian.AppendUint32(b, crc32.ChecksumIEEE(b))
}

// BeaconBody builds the body of a beacon or probe response.
func BeaconBody(tsf uint64, interval, cap uint16, elements ...[]byte) []byte {
	b := binary.LittleEndian.AppendUint64(nil, tsf)
	b = binary.LittleEndian.AppendUint16(b, interval)
	b = binary.LittleEndian.AppendUint16(b, cap)
	return appendAll(b, elements)
}

// AssocReqBody builds the body of an association request.
func AssocReqBody(cap, listen uint16, elements ...[]byte) []byte {
	b := binary.LittleEndian.AppendUint16(nil, cap)
	b = binary.LittleEndian.AppendUint16(b, listen)
	return appendAll(b, elements)
}

// AssocRespBody builds the body of an association response.
func AssocRespBody(cap, status, aid uint16, elements ...[]byte) []byte {
	b := binary.LittleEndian.AppendUint16(nil, cap)
	b = binary.LittleEndian.AppendUint16(b, status)
	b = binary.LittleEndian.AppendUint16(b, aid|0xc000)
	return appendAll(b, elements)
}

// AuthBody builds the body of an authentication frame.
func AuthBody(alg, seq, status uint16) []byte {
	b := binary.LittleEndian.AppendUint16(nil, alg)
	b = binary.LittleEndian.AppendUint16(b, seq)
	return binary.LittleEndian.AppendUint16(b, status)
}

// ReasonBody builds the body of a deauthentication or disassociation.
func ReasonBody(reason uint16) []byte {
	return binary.LittleEndian.AppendUint16(nil, reason)
}

func appendAll(b []byte, parts [][]byte) []byte {
	for _, p := range parts {
		b = append(b, p...)
	}
	return b
}

// Element builds one information element.
func Element(id uint8, v []byte) []byte {
	return append([]byte{id, uint8(len(v))}, v...) //nolint:gosec // elements are at most 255 bytes
}

// SSIDElement names a network; an empty name hides it.
func SSIDElement(ssid string) []byte { return Element(IESSID, []byte(ssid)) }

// HiddenSSID is the SSID element of a network that hides a name of n
// bytes by sending zeros.
func HiddenSSID(n int) []byte { return Element(IESSID, make([]byte, n)) }

// RatesElement lists supported rates in 500 kb/s units; basic rates are
// marked with the high bit by the caller.
func RatesElement(rates ...uint8) []byte { return Element(IERates, rates) }

// DSElement gives the channel.
func DSElement(channel uint8) []byte { return Element(IEDS, []byte{channel}) }

// CountryElement gives the regulatory country.
func CountryElement(cc string) []byte { return Element(IECountry, append([]byte(cc), ' ', 1, 13, 20)) }

// HTCapElement says the station or access point does 802.11n.
func HTCapElement() []byte { return Element(IEHTCap, make([]byte, 26)) }

// HTOpElement gives the primary channel and where a 40 MHz secondary
// channel lies: 1 above, 3 below, 0 none.
func HTOpElement(primary, secondary uint8) []byte {
	v := make([]byte, 22)
	v[0] = primary
	if secondary != 0 {
		v[1] = secondary | 0x04
	}
	return Element(IEHTOp, v)
}

// VHTOpElement gives the VHT channel width: 1 for 80 MHz, 2 for 160.
func VHTOpElement(width, center uint8) []byte {
	return Element(IEVHTOp, []byte{width, center, 0, 0xfc, 0xff})
}

// HECapElement says the access point does 802.11ax.
func HECapElement() []byte { return Element(IEExt, append([]byte{extHECap}, make([]byte, 21)...)) }

// NewRSN describes a security setup with IEEE suites: pairwise ciphers,
// key management suites and capabilities.
func NewRSN(pairwise, akms []uint8, mfpc, mfpr bool) RSN {
	r := RSN{Version: 1, Group: Suite{ieeeOUI, pairwise[len(pairwise)-1]}}
	for _, p := range pairwise {
		r.Pairwise = append(r.Pairwise, Suite{ieeeOUI, p})
	}
	for _, a := range akms {
		r.AKMs = append(r.AKMs, Suite{ieeeOUI, a})
	}
	if mfpc {
		r.Caps |= capMFPC
	}
	if mfpr {
		r.Caps |= capMFPR
	}
	r.MFPC, r.MFPR = mfpc, mfpr
	return r
}

func (r RSN) body() []byte {
	b := binary.LittleEndian.AppendUint16(nil, r.Version)
	b = append(b, r.Group.OUI[:]...)
	b = append(b, r.Group.Type)
	for _, list := range [][]Suite{r.Pairwise, r.AKMs} {
		b = binary.LittleEndian.AppendUint16(b, uint16(len(list))) //nolint:gosec // a few suites
		for _, s := range list {
			b = append(b, s.OUI[:]...)
			b = append(b, s.Type)
		}
	}
	return binary.LittleEndian.AppendUint16(b, r.Caps)
}

// RSNElement encodes an RSN element.
func RSNElement(r RSN) []byte { return Element(IERSN, r.body()) }

// WPAElement encodes a pre-standard WPA element offering TKIP and PSK.
func WPAElement() []byte {
	r := RSN{Version: 1, Group: Suite{msOUI, 2}, Pairwise: []Suite{{msOUI, 2}}, AKMs: []Suite{{msOUI, 2}}}
	b := r.body()
	return Element(IEVendor, append([]byte{0x00, 0x50, 0xf2, 1}, b[:len(b)-2]...))
}

// WPSElement encodes a Wi-Fi Protected Setup element; configured sets the
// state an access point is in once it has a key to hand out.
func WPSElement(configured bool) []byte {
	state := byte(1)
	if configured {
		state = 2
	}
	v := []byte{0x00, 0x50, 0xf2, 4, 0x10, 0x4a, 0, 1, 0x10, 0x10, 0x44, 0, 1, state}
	return Element(IEVendor, v)
}
