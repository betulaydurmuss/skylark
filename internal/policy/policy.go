// Package policy reads the file that says which wireless networks are
// ours: their names, how they must be secured and which access points
// may broadcast them.
//
//	# Our networks.
//	network "Corp Wi-Fi" security wpa2 pmf capable
//	network Guest security open
//
//	# The access points allowed to broadcast them.
//	ap 00:00:5e:00:53:01 ssid "Corp Wi-Fi" channel 1 name lobby
//	ap 00:00:5e:00:53:02 ssid "Corp Wi-Fi" channel 36
//
// A network with no ap lines may be broadcast by any access point; its
// security is still checked.
package policy

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"

	"github.com/betulaydurmuss/skylark/internal/dot11"
)

// Network is one of our networks.
type Network struct {
	SSID string `json:"ssid"`
	// Security is the level the network must use: open, owe, wep, wpa,
	// wpa2, wpa2-wpa3 or wpa3.
	Security string `json:"security"`
	// PMF is the least management frame protection it must offer: none,
	// capable or required.
	PMF string `json:"pmf"`
	// Hidden says the network does not broadcast its name.
	Hidden bool `json:"hidden,omitempty"`
	Line   int  `json:"line"`
}

// AP is an access point allowed to broadcast one of our networks.
type AP struct {
	BSSID   dot11.MAC `json:"bssid"`
	SSID    string    `json:"ssid"`
	Channel int       `json:"channel,omitempty"`
	Name    string    `json:"name,omitempty"`
	Line    int       `json:"line"`
}

// Label names the access point for findings.
func (a AP) Label() string {
	if a.Name != "" {
		return a.Name
	}
	return a.BSSID.String()
}

// Policy is a loaded policy file.
type Policy struct {
	Source   string    `json:"source"`
	Networks []Network `json:"networks"`
	APs      []AP      `json:"aps"`
}

var levels = []string{dot11.SecOpen, dot11.SecWEP, dot11.SecWPA, dot11.SecOWE, dot11.SecWPA2, dot11.SecMixed, dot11.SecWPA3}

var pmfRank = map[string]int{"none": 0, "capable": 1, "required": 2}

// PMFRank orders protection levels: none, capable, required.
func PMFRank(pmf string) int { return pmfRank[pmf] }

// Load reads a policy. Errors name the source and line.
func Load(r io.Reader, source string) (*Policy, error) {
	p := &Policy{Source: source, Networks: []Network{}, APs: []AP{}}
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 4096), 64<<10)
	n := 0
	for sc.Scan() {
		n++
		f, err := fields(sc.Text())
		if err != nil {
			return nil, fmt.Errorf("%s:%d: %w", source, n, err)
		}
		if len(f) == 0 {
			continue
		}
		if err := p.statement(f, n); err != nil {
			return nil, fmt.Errorf("%s:%d: %w", source, n, err)
		}
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("%s: %w", source, err)
	}
	for _, a := range p.APs {
		if _, ok := p.Network(a.SSID); !ok {
			return nil, fmt.Errorf("%s:%d: ap %s broadcasts %q, which no network line names", source, a.Line, a.BSSID, a.SSID)
		}
	}
	return p, nil
}

// fields splits a line into words, keeping quoted strings whole and
// dropping a comment.
func fields(line string) ([]string, error) {
	var out []string
	for i := 0; i < len(line); {
		switch line[i] {
		case ' ', '\t':
			i++
		case '#':
			return out, nil
		case '"':
			var b strings.Builder
			i++
			for {
				if i >= len(line) {
					return nil, errors.New("a quoted name is not closed")
				}
				if line[i] == '\\' && i+1 < len(line) {
					b.WriteByte(line[i+1])
					i += 2
					continue
				}
				if line[i] == '"' {
					i++
					break
				}
				b.WriteByte(line[i])
				i++
			}
			out = append(out, b.String())
		default:
			j := i
			for j < len(line) && line[j] != ' ' && line[j] != '\t' && line[j] != '#' {
				j++
			}
			out = append(out, line[i:j])
			i = j
		}
	}
	return out, nil
}

func (p *Policy) statement(f []string, line int) error {
	switch f[0] {
	case "network":
		return p.network(f[1:], line)
	case "ap":
		return p.ap(f[1:], line)
	}
	return fmt.Errorf("unknown statement %q", f[0])
}

func (p *Policy) network(f []string, line int) error {
	if len(f) == 0 || f[0] == "" || len(f[0]) > 32 {
		return errors.New("network needs a name of 1 to 32 bytes")
	}
	n := Network{SSID: f[0], Security: dot11.SecWPA2, PMF: "none", Line: line}
	if _, dup := p.Network(n.SSID); dup {
		return fmt.Errorf("network %q is listed twice", n.SSID)
	}
	for f = f[1:]; len(f) > 0; {
		k := f[0]
		if k == "hidden" {
			n.Hidden = true
			f = f[1:]
			continue
		}
		if len(f) < 2 {
			return fmt.Errorf("network %q: %s needs a value", n.SSID, k)
		}
		v := f[1]
		switch k {
		case "security":
			if !slices.Contains(levels, v) {
				return fmt.Errorf("network %q: security %q is not one of %s", n.SSID, v, strings.Join(levels, ", "))
			}
			n.Security = v
		case "pmf":
			if _, ok := pmfRank[v]; !ok {
				return fmt.Errorf("network %q: pmf %q is not none, capable or required", n.SSID, v)
			}
			n.PMF = v
		default:
			return fmt.Errorf("network %q: unknown setting %q", n.SSID, k)
		}
		f = f[2:]
	}
	p.Networks = append(p.Networks, n)
	return nil
}

func (p *Policy) ap(f []string, line int) error {
	if len(f) == 0 {
		return errors.New("ap needs a BSSID")
	}
	m, err := dot11.ParseMAC(f[0])
	if err != nil {
		return err
	}
	if m.Group() {
		return fmt.Errorf("ap %s: a BSSID is never a group address", m)
	}
	if _, dup := p.AP(m); dup {
		return fmt.Errorf("ap %s is listed twice", m)
	}
	a := AP{BSSID: m, Line: line}
	for f = f[1:]; len(f) > 0; f = f[2:] {
		if len(f) < 2 {
			return fmt.Errorf("ap %s: %s needs a value", m, f[0])
		}
		k, v := f[0], f[1]
		switch k {
		case "ssid":
			a.SSID = v
		case "channel":
			c, err := strconv.Atoi(v)
			if err != nil || c < 1 || c > 233 {
				return fmt.Errorf("ap %s: channel %q must be 1 to 233", m, v)
			}
			a.Channel = c
		case "name":
			a.Name = v
		default:
			return fmt.Errorf("ap %s: unknown setting %q", m, k)
		}
	}
	if a.SSID == "" {
		return fmt.Errorf("ap %s needs the ssid it broadcasts", m)
	}
	p.APs = append(p.APs, a)
	return nil
}

// Network returns the network with the given name.
func (p *Policy) Network(ssid string) (Network, bool) {
	for _, n := range p.Networks {
		if n.SSID == ssid {
			return n, true
		}
	}
	return Network{}, false
}

// AP returns the access point with the given BSSID.
func (p *Policy) AP(bssid dot11.MAC) (AP, bool) {
	for _, a := range p.APs {
		if a.BSSID == bssid {
			return a, true
		}
	}
	return AP{}, false
}

// APsOf lists the access points allowed to broadcast a network; none
// means any may.
func (p *Policy) APsOf(ssid string) []AP {
	var out []AP
	for _, a := range p.APs {
		if a.SSID == ssid {
			out = append(out, a)
		}
	}
	return out
}

// quote writes a name bare when it is one plain word, else quoted.
func quote(s string) string {
	if s != "" && !strings.ContainsAny(s, " \t\"#\\") {
		return s
	}
	return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(s) + `"`
}

// Format writes a policy in the form Load reads, with an optional comment
// at the top.
func Format(w io.Writer, p *Policy, comment string) error {
	var b strings.Builder
	if comment != "" {
		for _, l := range strings.Split(comment, "\n") {
			fmt.Fprintf(&b, "# %s\n", l)
		}
		b.WriteString("\n")
	}
	for _, n := range p.Networks {
		fmt.Fprintf(&b, "network %s security %s", quote(n.SSID), n.Security)
		if n.PMF != "none" {
			fmt.Fprintf(&b, " pmf %s", n.PMF)
		}
		if n.Hidden {
			b.WriteString(" hidden")
		}
		b.WriteString("\n")
	}
	if len(p.Networks) > 0 && len(p.APs) > 0 {
		b.WriteString("\n")
	}
	for _, a := range p.APs {
		fmt.Fprintf(&b, "ap %s ssid %s", a.BSSID, quote(a.SSID))
		if a.Channel != 0 {
			fmt.Fprintf(&b, " channel %d", a.Channel)
		}
		if a.Name != "" {
			fmt.Fprintf(&b, " name %s", quote(a.Name))
		}
		b.WriteString("\n")
	}
	_, err := io.WriteString(w, b.String())
	return err
}
