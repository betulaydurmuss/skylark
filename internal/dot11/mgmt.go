package dot11

import (
	"encoding/binary"
	"fmt"
	"slices"
	"strings"
)

// Mgmt holds the fixed fields and elements of a management frame.
type Mgmt struct {
	// TSF is the access point's timer in microseconds (beacons and probe
	// responses).
	TSF uint64
	// Interval is the beacon interval in time units of 1024 µs.
	Interval uint16
	Cap      uint16
	Listen   uint16
	// CurrentAP is the access point a reassociating station comes from.
	CurrentAP MAC
	Status    uint16
	AID       uint16
	// AuthAlg and AuthSeq describe an authentication frame: algorithm 0
	// is open system, 3 is SAE; sequence 1 is the station's request.
	AuthAlg uint16
	AuthSeq uint16
	// Reason is why a station was deauthenticated or disassociated.
	Reason   uint16
	Category uint8
	Elements Elements
}

// Capability bits.
const (
	CapESS     = 0x0001
	CapIBSS    = 0x0002
	CapPrivacy = 0x0010
)

// ParseMgmt reads the body of a management frame. A protected body, as
// with management frame protection, has no readable fields.
func ParseMgmt(f Frame) (Mgmt, error) {
	var m Mgmt
	if f.Type != TypeMgmt {
		return m, fmt.Errorf("%s is not a management frame", f.Name())
	}
	if f.Protected() {
		return m, nil
	}
	b := f.Body
	need := func(n int) error {
		if len(b) < n {
			return fmt.Errorf("%w: %s body of %d bytes", ErrShort, f.Name(), len(b))
		}
		return nil
	}
	le := binary.LittleEndian
	var ies []byte
	switch f.Subtype {
	case Beacon, ProbeResp:
		if err := need(12); err != nil {
			return m, err
		}
		m.TSF, m.Interval, m.Cap = le.Uint64(b), le.Uint16(b[8:]), le.Uint16(b[10:])
		ies = b[12:]
	case ProbeReq:
		ies = b
	case AssocReq:
		if err := need(4); err != nil {
			return m, err
		}
		m.Cap, m.Listen = le.Uint16(b), le.Uint16(b[2:])
		ies = b[4:]
	case ReassocReq:
		if err := need(10); err != nil {
			return m, err
		}
		m.Cap, m.Listen = le.Uint16(b), le.Uint16(b[2:])
		copy(m.CurrentAP[:], b[4:10])
		ies = b[10:]
	case AssocResp, ReassocResp:
		if err := need(6); err != nil {
			return m, err
		}
		m.Cap, m.Status, m.AID = le.Uint16(b), le.Uint16(b[2:]), le.Uint16(b[4:])&0x3fff
		ies = b[6:]
	case Auth:
		if err := need(6); err != nil {
			return m, err
		}
		m.AuthAlg, m.AuthSeq, m.Status = le.Uint16(b), le.Uint16(b[2:]), le.Uint16(b[4:])
	case Deauth, Disassoc:
		if err := need(2); err != nil {
			return m, err
		}
		m.Reason = le.Uint16(b)
	case Action, 14:
		if err := need(1); err != nil {
			return m, err
		}
		m.Category = b[0]
	}
	m.Elements = ParseElements(ies)
	return m, nil
}

// Element IDs.
const (
	IESSID     = 0
	IERates    = 1
	IEDS       = 3
	IETIM      = 5
	IECountry  = 7
	IEHTCap    = 45
	IERSN      = 48
	IEExtRates = 50
	IEHTOp     = 61
	IEVHTCap   = 191
	IEVHTOp    = 192
	IEVendor   = 221
	IEExt      = 255

	extHECap = 35
	extHEOp  = 36
)

// Elements are the information elements of a management frame.
type Elements struct {
	SSID    string `json:"ssid"`
	HasSSID bool   `json:"hasSsid"`
	// Hidden is set when the SSID element is empty or all zeros, as access
	// points that hide their name send it.
	Hidden bool `json:"hidden,omitempty"`
	// Rates are in units of 500 kb/s, without the basic-rate bit.
	Rates   []uint8 `json:"rates,omitempty"`
	Channel uint8   `json:"channel,omitempty"`
	Country string  `json:"country,omitempty"`
	RSN     *RSN    `json:"rsn,omitempty"`
	// WPA is the pre-standard WPA element in a vendor element.
	WPA *RSN `json:"wpa,omitempty"`
	WPS bool `json:"wps,omitempty"`
	// WPSConfigured is set when the WPS state says the access point is
	// configured, so a PIN or button would hand out its key.
	WPSConfigured bool `json:"wpsConfigured,omitempty"`
	HT            bool `json:"ht,omitempty"`
	// HTSecondary is 1 when the secondary channel is above the primary, 3
	// when below, 0 for a 20 MHz channel.
	HTSecondary uint8 `json:"htSecondary,omitempty"`
	VHT         bool  `json:"vht,omitempty"`
	// VHTWidth is 1 for 80 MHz, 2 or 3 for 160 MHz, 0 when the HT width
	// applies.
	VHTWidth uint8 `json:"vhtWidth,omitempty"`
	HE       bool  `json:"he,omitempty"`
	// Bad is set when an element ran past the end of the frame.
	Bad bool `json:"bad,omitempty"`
}

// ParseElements reads a list of information elements.
func ParseElements(b []byte) Elements {
	var e Elements
	for len(b) >= 2 {
		id, n := b[0], int(b[1])
		if 2+n > len(b) {
			e.Bad = true
			return e
		}
		v := b[2 : 2+n]
		switch id {
		case IESSID:
			if !e.HasSSID {
				e.HasSSID = true
				e.Hidden = len(v) == 0 || allZero(v)
				if !e.Hidden {
					e.SSID = string(v)
				}
			}
		case IERates, IEExtRates:
			for _, r := range v {
				e.Rates = append(e.Rates, r&0x7f)
			}
		case IEDS:
			if n >= 1 {
				e.Channel = v[0]
			}
		case IECountry:
			if n >= 2 {
				e.Country = strings.TrimRight(string(v[:2]), " \x00")
			}
		case IEHTCap:
			e.HT = true
		case IEHTOp:
			e.HT = true
			if n >= 2 {
				if e.Channel == 0 {
					e.Channel = v[0]
				}
				if v[1]&0x04 != 0 {
					e.HTSecondary = v[1] & 0x03
				}
			}
		case IEVHTCap:
			e.VHT = true
		case IEVHTOp:
			e.VHT = true
			if n >= 1 {
				e.VHTWidth = v[0]
			}
		case IERSN:
			if r, err := parseRSN(v); err == nil {
				e.RSN = &r
			} else {
				e.Bad = true
			}
		case IEVendor:
			e.vendor(v)
		case IEExt:
			if n >= 1 && (v[0] == extHECap || v[0] == extHEOp) {
				e.HE = true
			}
		}
		b = b[2+n:]
	}
	if len(b) != 0 {
		e.Bad = true
	}
	return e
}

func allZero(b []byte) bool {
	for _, x := range b {
		if x != 0 {
			return false
		}
	}
	return true
}

var msOUI = [3]byte{0x00, 0x50, 0xf2}

func (e *Elements) vendor(v []byte) {
	if len(v) < 4 || [3]byte(v[:3]) != msOUI {
		return
	}
	switch v[3] {
	case 1:
		// WPA: the same layout as RSN after the OUI and type, with the
		// Microsoft OUI in its suites.
		if r, err := parseRSN(v[4:]); err == nil {
			e.WPA = &r
		} else {
			e.Bad = true
		}
	case 4:
		e.WPS = true
		// WPS attributes: type, length, value, big-endian.
		for a := v[4:]; len(a) >= 4; {
			t, n := binary.BigEndian.Uint16(a), int(binary.BigEndian.Uint16(a[2:]))
			if 4+n > len(a) {
				break
			}
			if t == 0x1044 && n == 1 { // Wi-Fi Protected Setup state
				e.WPSConfigured = a[4] == 2
			}
			a = a[4+n:]
		}
	}
}

// Suite is a cipher or key management suite: an OUI and a type.
type Suite struct {
	OUI  [3]byte
	Type uint8
}

var ieeeOUI = [3]byte{0x00, 0x0f, 0xac}

var cipherNames = map[uint8]string{1: "WEP-40", 2: "TKIP", 4: "CCMP", 5: "WEP-104", 6: "BIP", 8: "GCMP", 9: "GCMP-256", 10: "CCMP-256", 11: "BIP-GMAC", 12: "BIP-GMAC-256", 13: "BIP-CMAC-256"}

var akmNames = map[uint8]string{1: "802.1X", 2: "PSK", 3: "FT-802.1X", 4: "FT-PSK", 5: "802.1X-SHA256", 6: "PSK-SHA256", 8: "SAE", 9: "FT-SAE", 11: "802.1X-SuiteB", 12: "802.1X-SuiteB-192", 13: "FT-802.1X-SHA384", 18: "OWE", 24: "SAE-EXT", 25: "FT-SAE-EXT"}

// standard reports whether the suite is one of the IEEE's or, for WPA,
// Microsoft's.
func (s Suite) standard() bool { return s.OUI == ieeeOUI || s.OUI == msOUI }

// Cipher names the suite as a cipher.
func (s Suite) Cipher() string {
	if n, ok := cipherNames[s.Type]; ok && s.standard() {
		return n
	}
	return fmt.Sprintf("%02x-%02x-%02x:%d", s.OUI[0], s.OUI[1], s.OUI[2], s.Type)
}

// AKM names the suite as key management.
func (s Suite) AKM() string {
	if n, ok := akmNames[s.Type]; ok && s.standard() {
		return n
	}
	return fmt.Sprintf("%02x-%02x-%02x:%d", s.OUI[0], s.OUI[1], s.OUI[2], s.Type)
}

// RSN is a robust security network element, or a WPA element.
type RSN struct {
	Version  uint16  `json:"version"`
	Group    Suite   `json:"-"`
	Pairwise []Suite `json:"-"`
	AKMs     []Suite `json:"-"`
	Caps     uint16  `json:"caps"`
	// MFPR and MFPC say whether management frame protection is required
	// or merely capable.
	MFPR bool `json:"mfpr"`
	MFPC bool `json:"mfpc"`
}

// RSN capability bits.
const (
	capMFPR = 0x0040
	capMFPC = 0x0080
)

func parseRSN(b []byte) (RSN, error) {
	var r RSN
	if len(b) < 2 {
		return r, ErrShort
	}
	r.Version = binary.LittleEndian.Uint16(b)
	b = b[2:]
	// Every later field is optional; what is absent takes its default.
	r.Group = Suite{ieeeOUI, 4}
	if len(b) >= 4 {
		r.Group = Suite{[3]byte(b[:3]), b[3]}
		b = b[4:]
	}
	list := func() ([]Suite, error) {
		if len(b) < 2 {
			return nil, nil
		}
		n := int(binary.LittleEndian.Uint16(b))
		b = b[2:]
		if len(b) < 4*n {
			return nil, ErrShort
		}
		out := make([]Suite, n)
		for i := range out {
			out[i] = Suite{[3]byte(b[4*i : 4*i+3]), b[4*i+3]}
		}
		b = b[4*n:]
		return out, nil
	}
	var err error
	if r.Pairwise, err = list(); err != nil {
		return r, err
	}
	if r.AKMs, err = list(); err != nil {
		return r, err
	}
	if len(b) >= 2 {
		r.Caps = binary.LittleEndian.Uint16(b)
		r.MFPR, r.MFPC = r.Caps&capMFPR != 0, r.Caps&capMFPC != 0
	}
	return r, nil
}

// Security levels, weakest first.
const (
	SecOpen  = "open"
	SecWEP   = "wep"
	SecWPA   = "wpa"
	SecOWE   = "owe"
	SecWPA2  = "wpa2"
	SecMixed = "wpa2-wpa3"
	SecWPA3  = "wpa3"
)

var secRank = map[string]int{SecOpen: 0, SecWEP: 1, SecWPA: 2, SecOWE: 3, SecWPA2: 4, SecMixed: 5, SecWPA3: 6}

// Security is how a network protects itself, read from its beacon.
type Security struct {
	// Level is one of open, wep, wpa, owe, wpa2, wpa2-wpa3 and wpa3.
	Level string `json:"level"`
	// Auth is psk, sae, eap or owe; empty for open and WEP networks.
	Auth    string   `json:"auth,omitempty"`
	Ciphers []string `json:"ciphers,omitempty"`
	AKMs    []string `json:"akms,omitempty"`
	// PMF is required, capable or none: whether management frames such
	// as deauthentication are protected.
	PMF string `json:"pmf"`
}

// Label is the usual name of the security, such as WPA2-PSK.
func (s Security) Label() string {
	switch s.Level {
	case SecOpen:
		return "Open"
	case SecWEP:
		return "WEP"
	case SecOWE:
		return "OWE"
	case SecMixed:
		return "WPA2/WPA3-" + strings.ToUpper(s.Auth)
	}
	return strings.ToUpper(s.Level) + "-" + strings.ToUpper(s.Auth)
}

// Rank orders security levels: a higher rank is stronger.
func (s Security) Rank() int { return secRank[s.Level] }

// HasTKIP reports whether the network still offers TKIP.
func (s Security) HasTKIP() bool { return slices.Contains(s.Ciphers, "TKIP") }

// SecurityOf works out a network's security from its capability field
// and elements.
func SecurityOf(cap uint16, e Elements) Security {
	s := Security{PMF: "none"}
	r := e.RSN
	if r == nil && e.WPA == nil {
		s.Level = SecOpen
		if cap&CapPrivacy != 0 {
			s.Level = SecWEP
		}
		return s
	}
	if r == nil {
		r = e.WPA
		s.Level = SecWPA
	}
	add := func(list *[]string, v string) {
		if !slices.Contains(*list, v) {
			*list = append(*list, v)
		}
	}
	for _, c := range r.Pairwise {
		add(&s.Ciphers, c.Cipher())
	}
	if e.RSN != nil && e.WPA != nil {
		for _, c := range e.WPA.Pairwise {
			add(&s.Ciphers, c.Cipher())
		}
	}
	var psk, sae, eap, owe bool
	for _, a := range r.AKMs {
		add(&s.AKMs, a.AKM())
		switch a.Type {
		case 2, 4, 6:
			psk = true
		case 8, 9, 24, 25:
			sae = true
		case 1, 3, 5, 11, 12, 13:
			eap = true
		case 18:
			owe = true
		}
	}
	switch {
	case r.MFPR:
		s.PMF = "required"
	case r.MFPC:
		s.PMF = "capable"
	}
	if s.Level == SecWPA {
		s.Auth = map[bool]string{true: "eap", false: "psk"}[eap && !psk]
		return s
	}
	switch {
	case owe:
		s.Level, s.Auth = SecOWE, "owe"
	case sae && psk:
		s.Level, s.Auth = SecMixed, "sae"
	case sae:
		s.Level, s.Auth = SecWPA3, "sae"
	case eap && (r.MFPR || slices.ContainsFunc(r.AKMs, func(a Suite) bool { return a.Type >= 11 && a.Type <= 13 })):
		s.Level, s.Auth = SecWPA3, "eap"
	case eap:
		s.Level, s.Auth = SecWPA2, "eap"
	default:
		s.Level, s.Auth = SecWPA2, "psk"
	}
	return s
}

// Width is the channel width in MHz the elements describe.
func (e Elements) Width() int {
	switch {
	case e.VHT && e.VHTWidth >= 2:
		return 160
	case e.VHT && e.VHTWidth == 1:
		return 80
	case e.HT && e.HTSecondary != 0:
		return 40
	}
	return 20
}

// Standards lists the 802.11 amendments the elements show, oldest first:
// b, g or a from the rates, then n, ac and ax.
func (e Elements) Standards(band string) []string {
	var out []string
	if band == "2.4" {
		ofdm := slices.ContainsFunc(e.Rates, func(r uint8) bool { return r >= 12 && r != 22 })
		dsss := slices.ContainsFunc(e.Rates, func(r uint8) bool { return r == 2 || r == 4 || r == 11 || r == 22 })
		if dsss {
			out = append(out, "b")
		}
		if ofdm {
			out = append(out, "g")
		}
	} else if band != "" {
		out = append(out, "a")
	}
	if e.HT {
		out = append(out, "n")
	}
	if e.VHT {
		out = append(out, "ac")
	}
	if e.HE {
		out = append(out, "ax")
	}
	return out
}

// Reasons gives the meaning of common deauthentication and
// disassociation reason codes.
var Reasons = map[uint16]string{
	1:  "unspecified",
	2:  "previous authentication no longer valid",
	3:  "station is leaving",
	4:  "inactivity",
	5:  "access point is full",
	6:  "class 2 frame from an unauthenticated station",
	7:  "class 3 frame from an unassociated station",
	8:  "station is leaving the network",
	15: "four-way handshake timeout",
	23: "802.1X authentication failed",
}

// Reason describes a reason code.
func Reason(code uint16) string {
	if r, ok := Reasons[code]; ok {
		return r
	}
	return fmt.Sprintf("reason %d", code)
}
