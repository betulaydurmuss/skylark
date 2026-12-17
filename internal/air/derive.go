package air

import (
	"fmt"
	"slices"
	"strings"

	"github.com/betulaydurmuss/skylark/internal/dot11"
	"github.com/betulaydurmuss/skylark/internal/policy"
)

var secRank = map[string]int{
	dot11.SecOpen: 0, dot11.SecWEP: 1, dot11.SecWPA: 2, dot11.SecOWE: 3,
	dot11.SecWPA2: 4, dot11.SecMixed: 5, dot11.SecWPA3: 6,
}

// policyState says how the policy sees an access point: ours, rogue or
// not named at all.
func (a *Auditor) policyState(n *Network) string {
	p := a.opts.Policy
	if p == nil || n.SSID == "" {
		return ""
	}
	if _, ok := p.Network(n.SSID); !ok {
		return ""
	}
	aps := p.APsOf(n.SSID)
	if len(aps) == 0 || slices.ContainsFunc(aps, func(ap policy.AP) bool { return ap.BSSID == n.BSSID }) {
		return "ours"
	}
	return "rogue"
}

// derive works out the findings that follow from what the networks and
// channels look like as a whole, rather than from single frames.
func (a *Auditor) derive() []Finding {
	var out []Finding
	strongest := map[string]*Network{}
	for _, n := range a.nets {
		if n.Flood || n.SSID == "" {
			continue
		}
		if s := strongest[n.SSID]; s == nil || secRank[n.Security.Level] > secRank[s.Security.Level] {
			strongest[n.SSID] = n
		}
	}
	for _, n := range a.nets {
		if n.Flood {
			continue
		}
		out = append(out, a.deriveNetwork(n, strongest)...)
	}
	for _, c := range a.channels {
		out = append(out, a.deriveChannel(c)...)
	}
	return out
}

func (a *Auditor) deriveNetwork(n *Network, strongest map[string]*Network) []Finding {
	var out []Finding
	add := func(code, detail string) {
		c := CheckFor(code)
		out = append(out, Finding{
			Code: code, Level: c.Level, Title: c.Title, Kind: KindNetwork,
			Subject: n.BSSID.String(), Label: n.Name(), Detail: detail,
			Count: n.Beacons + n.ProbeResps, First: n.First, Last: n.Last,
		})
	}
	sec := n.Security
	var want policy.Network
	ours := false
	if p := a.opts.Policy; p != nil && n.SSID != "" {
		want, ours = p.Network(n.SSID)
	}
	switch sec.Level {
	case dot11.SecWEP:
		add("wep", "the network uses WEP")
	case dot11.SecOpen:
		if !ours || want.Security != dot11.SecOpen {
			add("open-network", "the network has no encryption")
		}
	}
	if sec.Level == dot11.SecWPA || sec.HasTKIP() {
		add("tkip", "offers "+strings.Join(sec.Ciphers, " and ")+" with "+sec.Label())
	}
	if (sec.Level == dot11.SecWPA2 || sec.Level == dot11.SecMixed) && sec.PMF == "none" {
		add("no-pmf", sec.Label()+" without management frame protection")
	}
	if n.WPS {
		add("wps", "the access point offers WPS")
	}
	if sec.Level == dot11.SecMixed {
		add("wpa3-transition", "accepts WPA2-PSK and WPA3-SAE")
	}
	if n.Hidden {
		d := "the beacons leave the name out"
		if n.Revealed {
			d += fmt.Sprintf("; it is %q", n.SSID)
		}
		add("hidden-ssid", d)
	}
	if n.Band == "2.4" && n.Channel != 0 && !slices.Contains([]int{1, 6, 11, 14}, n.Channel) {
		add("channel-overlap", fmt.Sprintf("channel %d overlaps channels %s", n.Channel, overlaps(n.Channel)))
	}
	switch {
	case ours:
		a.versusPolicy(n, want, add)
	case n.SSID != "":
		if s := strongest[n.SSID]; s != nil && secRank[sec.Level] < secRank[s.Security.Level] {
			add("evil-twin", fmt.Sprintf("broadcasts %q as %s; %s broadcasts it as %s", n.SSID, sec.Label(), s.BSSID, s.Security.Label()))
		}
	}
	return out
}

// overlaps names the non-overlapping channels a 2.4 GHz channel
// interferes with.
func overlaps(ch int) string {
	var hit []string
	for _, c := range []int{1, 6, 11} {
		if ch-c < 5 && c-ch < 5 {
			hit = append(hit, fmt.Sprint(c))
		}
	}
	return strings.Join(hit, " and ")
}

// versusPolicy compares an access point with the network the policy
// names, and with the policy's list of access points.
func (a *Auditor) versusPolicy(n *Network, want policy.Network, add func(code, detail string)) {
	p := a.opts.Policy
	sec := n.Security
	weaker := secRank[sec.Level] < secRank[want.Security]
	listed, isListed := p.AP(n.BSSID)
	if isListed && listed.SSID != n.SSID {
		isListed = false
	}
	if len(p.APsOf(n.SSID)) > 0 && !isListed {
		if weaker {
			add("evil-twin", fmt.Sprintf("broadcasts %q as %s; the policy requires %s and does not list this access point", n.SSID, sec.Label(), want.Security))
		} else {
			add("rogue-ap", fmt.Sprintf("broadcasts %q, but the policy does not list this access point", n.SSID))
		}
		return
	}
	if weaker && !isListed {
		add("evil-twin", fmt.Sprintf("broadcasts %q as %s; the policy requires %s", n.SSID, sec.Label(), want.Security))
		return
	}
	var drift []string
	if sec.Level != want.Security {
		drift = append(drift, fmt.Sprintf("security is %s, the policy says %s", sec.Level, want.Security))
	}
	if policy.PMFRank(sec.PMF) < policy.PMFRank(want.PMF) {
		drift = append(drift, fmt.Sprintf("management frame protection is %s, the policy says %s", sec.PMF, want.PMF))
	}
	if n.Hidden != want.Hidden {
		drift = append(drift, map[bool]string{true: "the name is hidden, the policy says shown", false: "the name is shown, the policy says hidden"}[n.Hidden])
	}
	if isListed && listed.Channel != 0 && n.Channel != 0 && listed.Channel != n.Channel {
		drift = append(drift, fmt.Sprintf("channel is %d, the policy says %d", n.Channel, listed.Channel))
	}
	if len(drift) > 0 {
		add("policy-drift", strings.Join(drift, "; "))
	}
}

func (a *Auditor) deriveChannel(c *Channel) []Finding {
	if c.Frames < 50 {
		return nil
	}
	v := a.snapChannel(c)
	var out []Finding
	add := func(code, detail string) {
		k := CheckFor(code)
		out = append(out, Finding{
			Code: code, Level: k.Level, Title: k.Title, Kind: KindChannel, Subject: v.Key(),
			Label: fmt.Sprintf("channel %d (%s GHz)", v.Number, v.Band), Detail: detail,
			Count: v.Frames, First: c.first, Last: c.last,
		})
	}
	if v.Utilization > a.opts.BusyPercent {
		add("channel-busy", fmt.Sprintf("frames took %.1f%% of the air over %s", v.Utilization, v.Span.Round(1e8)))
	}
	if pct := float64(c.BadFCS) * 100 / float64(c.Frames); pct > a.opts.FCSPercent {
		add("fcs-errors", fmt.Sprintf("%d of %d frames (%.1f%%) failed their check sequence", c.BadFCS, c.Frames, pct))
	}
	return out
}
