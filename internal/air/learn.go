package air

import (
	"cmp"
	"slices"

	"github.com/betulaydurmuss/skylark/internal/dot11"
	"github.com/betulaydurmuss/skylark/internal/policy"
)

// Skip is an access point Learn left out, and why.
type Skip struct {
	BSSID  dot11.MAC `json:"bssid"`
	SSID   string    `json:"ssid"`
	Reason string    `json:"reason"`
}

// Draft is a policy learned from a capture.
type Draft struct {
	Policy  *policy.Policy `json:"policy"`
	Skipped []Skip         `json:"skipped"`
}

// culprits are the findings that mark an access point as an impostor
// rather than one of the network's own.
var culprits = map[string]bool{"evil-twin": true, "rogue-ap": true, "bssid-clone": true, "karma": true}

// Learn drafts a policy from the networks heard: each name with the
// security of its strongest access points, and those access points.
// Access points that look like impostors, weaker copies and flood
// networks are left out and listed. The draft names every network heard,
// neighbours' included: it is meant to be read and cut down.
func (a *Auditor) Learn() Draft {
	d := Draft{Policy: &policy.Policy{Source: "learned", Networks: []policy.Network{}, APs: []policy.AP{}}, Skipped: []Skip{}}
	bad := map[string]string{}
	for _, f := range a.Findings() {
		if culprits[f.Code] && bad[f.Subject] == "" {
			bad[f.Subject] = f.Code + " finding"
		}
	}
	bySSID := map[string][]*Network{}
	for _, n := range a.nets {
		switch {
		case n.Flood:
			d.Skipped = append(d.Skipped, Skip{n.BSSID, n.SSID, "appeared during a beacon flood"})
		case n.SSID == "":
			d.Skipped = append(d.Skipped, Skip{n.BSSID, "", "its name was never seen"})
		case bad[n.BSSID.String()] != "":
			d.Skipped = append(d.Skipped, Skip{n.BSSID, n.SSID, bad[n.BSSID.String()]})
		default:
			bySSID[n.SSID] = append(bySSID[n.SSID], n)
		}
	}
	for ssid, nets := range bySSID {
		top := 0
		for _, n := range nets {
			top = max(top, secRank[n.Security.Level])
		}
		pn := policy.Network{SSID: ssid, PMF: "required", Hidden: true}
		for _, n := range nets {
			if secRank[n.Security.Level] < top {
				d.Skipped = append(d.Skipped, Skip{n.BSSID, ssid, "weaker than the other access points of the network"})
				continue
			}
			pn.Security = n.Security.Level
			if policy.PMFRank(n.Security.PMF) < policy.PMFRank(pn.PMF) {
				pn.PMF = n.Security.PMF
			}
			pn.Hidden = pn.Hidden && n.Hidden
			d.Policy.APs = append(d.Policy.APs, policy.AP{BSSID: n.BSSID, SSID: ssid, Channel: n.Channel})
		}
		d.Policy.Networks = append(d.Policy.Networks, pn)
	}
	slices.SortFunc(d.Policy.Networks, func(x, y policy.Network) int { return cmp.Compare(x.SSID, y.SSID) })
	slices.SortFunc(d.Policy.APs, func(x, y policy.AP) int {
		return cmp.Or(cmp.Compare(x.SSID, y.SSID), cmp.Compare(x.BSSID.String(), y.BSSID.String()))
	})
	slices.SortFunc(d.Skipped, func(x, y Skip) int {
		return cmp.Or(cmp.Compare(x.SSID, y.SSID), cmp.Compare(x.BSSID.String(), y.BSSID.String()))
	})
	return d
}
