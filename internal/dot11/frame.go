// Package dot11 decodes 802.11 frames: the header every frame carries,
// the fixed fields of management frames and the information elements
// that describe a network, its security and its radio.
package dot11

import (
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"
	"strings"

	"github.com/betulaydurmuss/skylark/internal/pcap"
	"github.com/betulaydurmuss/skylark/internal/radiotap"
)

// Errors.
var (
	ErrShort = errors.New("802.11 frame cut short")
	ErrLink  = errors.New("not an 802.11 capture")
)

// MAC is a 48-bit hardware address.
type MAC [6]byte

// Broadcast is the address every station receives.
var Broadcast = MAC{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}

func (m MAC) String() string {
	var b strings.Builder
	for i, x := range m {
		if i > 0 {
			b.WriteByte(':')
		}
		fmt.Fprintf(&b, "%02x", x)
	}
	return b.String()
}

// IsZero reports whether the address is all zeros.
func (m MAC) IsZero() bool { return m == MAC{} }

// Group reports whether the address is a group (multicast or broadcast)
// address.
func (m MAC) Group() bool { return m[0]&0x01 != 0 }

// Local reports whether the address is locally administered, as the
// random addresses phones use while they look for networks are.
func (m MAC) Local() bool { return m[0]&0x02 != 0 }

// MarshalText writes the address as text.
func (m MAC) MarshalText() ([]byte, error) { return []byte(m.String()), nil }

// UnmarshalText reads an address written as text.
func (m *MAC) UnmarshalText(b []byte) error {
	v, err := ParseMAC(string(b))
	if err != nil {
		return err
	}
	*m = v
	return nil
}

// ParseMAC reads six hex bytes separated by colons or dashes.
func ParseMAC(s string) (MAC, error) {
	var m MAC
	parts := strings.FieldsFunc(s, func(r rune) bool { return r == ':' || r == '-' })
	if len(parts) != 6 {
		return m, fmt.Errorf("%q is not a MAC address", s)
	}
	for i, p := range parts {
		var v uint8
		if len(p) != 2 {
			return m, fmt.Errorf("%q is not a MAC address", s)
		}
		if _, err := fmt.Sscanf(p, "%02x", &v); err != nil {
			return m, fmt.Errorf("%q is not a MAC address", s)
		}
		m[i] = v
	}
	return m, nil
}

// Frame types.
const (
	TypeMgmt    = 0
	TypeControl = 1
	TypeData    = 2
	TypeExt     = 3
)

// Management subtypes.
const (
	AssocReq    = 0
	AssocResp   = 1
	ReassocReq  = 2
	ReassocResp = 3
	ProbeReq    = 4
	ProbeResp   = 5
	Beacon      = 8
	ATIM        = 9
	Disassoc    = 10
	Auth        = 11
	Deauth      = 12
	Action      = 13
)

var mgmtNames = map[uint8]string{
	AssocReq: "assoc-req", AssocResp: "assoc-resp", ReassocReq: "reassoc-req", ReassocResp: "reassoc-resp",
	ProbeReq: "probe-req", ProbeResp: "probe-resp", Beacon: "beacon", ATIM: "atim",
	Disassoc: "disassoc", Auth: "auth", Deauth: "deauth", Action: "action", 14: "action-noack",
}

// Frame control flags.
const (
	FlagToDS      = 0x01
	FlagFromDS    = 0x02
	FlagMoreFrag  = 0x04
	FlagRetry     = 0x08
	FlagPowerMgmt = 0x10
	FlagMoreData  = 0x20
	FlagProtected = 0x40
	FlagOrder     = 0x80
)

// Frame is one decoded 802.11 frame.
type Frame struct {
	Type    uint8
	Subtype uint8
	Flags   uint8
	// Duration is the NAV value in microseconds.
	Duration uint16
	// Addr1 is the receiver, Addr2 the transmitter; Addr3 and Addr4 depend
	// on the frame. Control frames may carry only Addr1.
	Addr1, Addr2, Addr3, Addr4 MAC
	Addrs                      int
	Seq                        uint16
	Frag                       uint8
	// Body is what follows the header, without the check sequence.
	Body []byte
	// Len is the frame's length on the air, with the check sequence.
	Len int
	// BadFCS is set when the check sequence was kept and does not match,
	// or the capturing card said the frame was damaged.
	BadFCS bool
	Radio  radiotap.Header
	// HasRadio is set for captures with a radiotap header.
	HasRadio bool
}

// Name is a short name for the frame's type and subtype.
func (f Frame) Name() string {
	switch f.Type {
	case TypeMgmt:
		if n, ok := mgmtNames[f.Subtype]; ok {
			return n
		}
		return fmt.Sprintf("mgmt-%d", f.Subtype)
	case TypeControl:
		return "control"
	case TypeData:
		return "data"
	}
	return "extension"
}

// Protected reports whether the body is encrypted.
func (f Frame) Protected() bool { return f.Flags&FlagProtected != 0 }

// BSSID is the network the frame belongs to, when its addresses say.
func (f Frame) BSSID() (MAC, bool) {
	switch f.Type {
	case TypeMgmt:
		return f.Addr3, true
	case TypeData:
		switch f.Flags & (FlagToDS | FlagFromDS) {
		case 0:
			return f.Addr3, true
		case FlagToDS:
			return f.Addr1, true
		case FlagFromDS:
			return f.Addr2, true
		}
	}
	return MAC{}, false
}

// Source is the station that sent the frame on this hop.
func (f Frame) Source() MAC { return f.Addr2 }

// Decode reads one captured frame of the given link type. For radiotap
// captures it reads the radio header first and checks and strips the
// check sequence when the header says it was kept.
func Decode(link pcap.LinkType, b []byte, origLen int) (Frame, error) {
	var f Frame
	switch link {
	case pcap.LinkRadiotap:
		h, err := radiotap.Parse(b)
		if err != nil {
			return f, err
		}
		f.Radio, f.HasRadio = h, true
		b = b[h.Length:]
		f.Len = origLen - h.Length
		f.BadFCS = h.BadFCS()
		if h.FCS() {
			if len(b) < 4 {
				return f, ErrShort
			}
			// A cut frame cannot be checked.
			if origLen-h.Length == len(b) && !f.BadFCS {
				want := binary.LittleEndian.Uint32(b[len(b)-4:])
				f.BadFCS = crc32.ChecksumIEEE(b[:len(b)-4]) != want
			}
			b = b[:len(b)-4]
		} else {
			f.Len += 4
		}
	case pcap.LinkIEEE80211:
		f.Len = origLen + 4
	default:
		return f, fmt.Errorf("%w: link type %s", ErrLink, link)
	}
	return f, f.header(b)
}

// Parse reads a bare 802.11 frame without a check sequence.
func Parse(b []byte) (Frame, error) {
	f := Frame{Len: len(b) + 4}
	return f, f.header(b)
}

func (f *Frame) header(b []byte) error {
	if len(b) < 10 {
		return ErrShort
	}
	if v := b[0] & 0x3; v != 0 {
		return fmt.Errorf("802.11 protocol version %d", v)
	}
	f.Type = b[0] >> 2 & 0x3
	f.Subtype = b[0] >> 4
	f.Flags = b[1]
	f.Duration = binary.LittleEndian.Uint16(b[2:])
	copy(f.Addr1[:], b[4:10])
	f.Addrs = 1
	n := 10
	switch f.Type {
	case TypeControl:
		// RTS, PS-Poll, block ack and CF-End carry a transmitter address;
		// CTS and ACK do not.
		if f.Subtype != 12 && f.Subtype != 13 {
			if len(b) < 16 {
				return ErrShort
			}
			copy(f.Addr2[:], b[10:16])
			f.Addrs, n = 2, 16
		}
		f.Body = b[n:]
		return nil
	case TypeExt:
		f.Body = b[n:]
		return nil
	}
	if len(b) < 24 {
		return ErrShort
	}
	copy(f.Addr2[:], b[10:16])
	copy(f.Addr3[:], b[16:22])
	sc := binary.LittleEndian.Uint16(b[22:])
	f.Seq, f.Frag = sc>>4, b[22]&0xf
	f.Addrs, n = 3, 24
	if f.Type == TypeData {
		if f.Flags&(FlagToDS|FlagFromDS) == FlagToDS|FlagFromDS {
			if len(b) < 30 {
				return ErrShort
			}
			copy(f.Addr4[:], b[24:30])
			f.Addrs, n = 4, 30
		}
		if f.Subtype&0x8 != 0 {
			n += 2
			if f.Flags&FlagOrder != 0 {
				n += 4
			}
		}
	} else if f.Flags&FlagOrder != 0 {
		n += 4
	}
	if len(b) < n {
		return ErrShort
	}
	f.Body = b[n:]
	return nil
}
