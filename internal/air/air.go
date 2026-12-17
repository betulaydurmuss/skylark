// Package air builds a picture of the wireless air from 802.11 frames:
// the networks and access points that beacon, the stations that probe and
// join them, how busy each channel is, and the attacks and weak settings
// the frames give away.
package air

import (
	"cmp"
	"errors"
	"fmt"
	"math"
	"slices"
	"strings"
	"time"

	"github.com/betulaydurmuss/skylark/internal/dot11"
	"github.com/betulaydurmuss/skylark/internal/policy"
	"github.com/betulaydurmuss/skylark/internal/radiotap"
)

// Options tune the auditor.
type Options struct {
	// Policy names our networks and their access points; nil compares
	// networks only with each other.
	Policy *policy.Policy
	// DeauthBurst deauthentication or disassociation frames to one
	// station within DeauthWindow make a flood.
	DeauthBurst  int
	DeauthWindow time.Duration
	// AuthFlood different stations authenticating to one access point
	// within AuthWindow make a flood.
	AuthFlood  int
	AuthWindow time.Duration
	// BeaconFlood new access points within BeaconWindow make a flood.
	// Access points heard in the first BeaconWarmup of a capture are the
	// baseline and never count.
	BeaconFlood  int
	BeaconWindow time.Duration
	BeaconWarmup time.Duration
	// KarmaSSIDs different names answered by one BSSID make it a karma
	// access point.
	KarmaSSIDs int
	// CloneJumps timer jumps or channel switches in the beacons of one
	// BSSID make it a clone.
	CloneJumps int
	// BusyPercent is the share of air time above which a channel is busy;
	// FCSPercent the share of damaged frames above which it is noisy.
	BusyPercent float64
	FCSPercent  float64
	// MaxNetworks, MaxClients and MaxFindings bound memory; what comes
	// after is counted, not kept.
	MaxNetworks int
	MaxClients  int
	MaxFindings int
}

// DefaultOptions returns the defaults.
func DefaultOptions() Options {
	return Options{
		DeauthBurst: 10, DeauthWindow: 5 * time.Second,
		AuthFlood: 20, AuthWindow: 10 * time.Second,
		BeaconFlood: 40, BeaconWindow: 5 * time.Second, BeaconWarmup: 10 * time.Second,
		KarmaSSIDs: 3, CloneJumps: 3,
		BusyPercent: 50, FCSPercent: 10,
		MaxNetworks: 2048, MaxClients: 4096, MaxFindings: 2048,
	}
}

// Check reports options that cannot work.
func (o Options) Check() error {
	switch {
	case o.DeauthBurst < 2 || o.DeauthWindow <= 0:
		return errors.New("the deauthentication burst must be at least 2 frames in a positive window")
	case o.AuthFlood < 2 || o.AuthWindow <= 0:
		return errors.New("the authentication flood must be at least 2 stations in a positive window")
	case o.BeaconFlood < 2 || o.BeaconWindow <= 0 || o.BeaconWarmup < 0:
		return errors.New("the beacon flood must be at least 2 access points in a positive window")
	case o.KarmaSSIDs < 2:
		return errors.New("karma needs at least 2 names")
	case o.CloneJumps < 1:
		return errors.New("clone jumps must be at least 1")
	case o.BusyPercent <= 0 || o.BusyPercent > 100 || o.FCSPercent <= 0 || o.FCSPercent > 100:
		return errors.New("percentages must be above 0 and at most 100")
	case o.MaxNetworks < 1 || o.MaxClients < 1 || o.MaxFindings < 1:
		return errors.New("limits must be at least 1")
	}
	return nil
}

// Signal sums the signal strengths heard from one transmitter, in dBm.
type Signal struct {
	Last int8    `json:"last"`
	Min  int8    `json:"min"`
	Max  int8    `json:"max"`
	Avg  float64 `json:"avg"`
	N    int     `json:"n"`
	sum  int64
}

func (s *Signal) add(f dot11.Frame) {
	if !f.HasRadio || !f.Radio.HasSignal {
		return
	}
	v := f.Radio.Signal
	if s.N == 0 || v < s.Min {
		s.Min = v
	}
	if s.N == 0 || v > s.Max {
		s.Max = v
	}
	s.Last = v
	s.N++
	s.sum += int64(v)
	s.Avg = math.Round(float64(s.sum)/float64(s.N)*10) / 10
}

// Network is one BSSID: an access point radio broadcasting one network.
type Network struct {
	BSSID dot11.MAC `json:"bssid"`
	SSID  string    `json:"ssid"`
	// Hidden is set when the beacons leave the name out; Revealed when
	// the name was learned anyway.
	Hidden    bool           `json:"hidden,omitempty"`
	Revealed  bool           `json:"revealed,omitempty"`
	Security  dot11.Security `json:"security"`
	Channel   int            `json:"channel"`
	Band      string         `json:"band"`
	Width     int            `json:"width"`
	Standards []string       `json:"standards"`
	Country   string         `json:"country,omitempty"`
	WPS       bool           `json:"wps,omitempty"`
	// Interval is the beacon interval in time units of 1024 µs.
	Interval   uint16 `json:"interval"`
	Beacons    int    `json:"beacons"`
	ProbeResps int    `json:"probeResps"`
	Data       int    `json:"data"`
	Signal     Signal `json:"signal"`
	Clients    int    `json:"clients"`
	// Answered lists the names the BSSID answered probe requests with.
	Answered []string  `json:"answered,omitempty"`
	First    time.Time `json:"first"`
	Last     time.Time `json:"last"`
	// Policy is ours when the policy names the network and allows the
	// access point, rogue when it names the network but not the access
	// point, and empty otherwise.
	Policy string `json:"policy,omitempty"`
	// Flood is set for access points that appeared during a beacon flood.
	Flood bool   `json:"flood,omitempty"`
	Worst string `json:"worst,omitempty"`

	tsf      uint64
	tsfAt    time.Time
	jumps    int
	lastCh   uint8
	switches int
	clients  map[dot11.MAC]bool
}

// Name is the network's name, or "(hidden)".
func (n Network) Name() string {
	if n.SSID == "" {
		return "(hidden)"
	}
	return n.SSID
}

// Client is a station that is not an access point.
type Client struct {
	MAC dot11.MAC `json:"mac"`
	// Random is set for locally administered addresses, which phones use
	// to avoid being tracked.
	Random bool `json:"random,omitempty"`
	// BSSID is the access point the station was last seen with.
	BSSID      dot11.MAC `json:"bssid"`
	SSID       string    `json:"ssid,omitempty"`
	Associated bool      `json:"associated,omitempty"`
	// Probes are the names the station asked for.
	Probes  []string  `json:"probes,omitempty"`
	Signal  Signal    `json:"signal"`
	Frames  int       `json:"frames"`
	Bytes   int       `json:"bytes"`
	Deauths int       `json:"deauths"`
	First   time.Time `json:"first"`
	Last    time.Time `json:"last"`
	Worst   string    `json:"worst,omitempty"`
}

// Channel is what was heard on one channel.
type Channel struct {
	Number int    `json:"number"`
	Band   string `json:"band"`
	Freq   uint16 `json:"freq"`
	Frames int    `json:"frames"`
	BadFCS int    `json:"badFcs"`
	// Airtime is the time frames took on the air; Span the time between
	// the first and last frame heard on the channel.
	Airtime time.Duration `json:"airtime"`
	Span    time.Duration `json:"span"`
	// Utilization is Airtime as a percentage of Span.
	Utilization float64 `json:"utilization"`
	Networks    int     `json:"networks"`
	Signal      Signal  `json:"signal"`
	Worst       string  `json:"worst,omitempty"`
	first, last time.Time
}

// Key names the channel as band:number, such as 2.4:6.
func (c Channel) Key() string { return fmt.Sprintf("%s:%d", c.Band, c.Number) }

// Finding is one thing worth knowing about the air.
type Finding struct {
	Code  string `json:"code"`
	Level string `json:"level"`
	Title string `json:"title"`
	// Kind is network, client, channel or air; Subject is a BSSID, a MAC
	// address, a channel key or "air"; Label is a name for it.
	Kind    string    `json:"kind"`
	Subject string    `json:"subject"`
	Label   string    `json:"label"`
	Detail  string    `json:"detail"`
	Count   int       `json:"count"`
	First   time.Time `json:"first"`
	Last    time.Time `json:"last"`
}

// Summary counts what an auditor saw.
type Summary struct {
	Frames           int            `json:"frames"`
	Mgmt             int            `json:"mgmt"`
	Control          int            `json:"control"`
	Data             int            `json:"data"`
	BadFCS           int            `json:"badFcs"`
	Malformed        int            `json:"malformed"`
	ProtectedDeauths int            `json:"protectedDeauths"`
	Networks         int            `json:"networks"`
	SSIDs            int            `json:"ssids"`
	Hidden           int            `json:"hidden"`
	FloodNetworks    int            `json:"floodNetworks"`
	Clients          int            `json:"clients"`
	Channels         int            `json:"channels"`
	DroppedNetworks  int            `json:"droppedNetworks"`
	DroppedClients   int            `json:"droppedClients"`
	DroppedFindings  int            `json:"droppedFindings"`
	Bad              int            `json:"bad"`
	Warn             int            `json:"warn"`
	Info             int            `json:"info"`
	Worst            string         `json:"worst,omitempty"`
	Start            time.Time      `json:"start"`
	End              time.Time      `json:"end"`
	Seconds          float64        `json:"seconds"`
	Types            map[string]int `json:"types"`
}

type stamp struct {
	t   time.Time
	mac dot11.MAC
}

// Auditor collects frames. It is not safe for concurrent use.
type Auditor struct {
	opts     Options
	nets     map[dot11.MAC]*Network
	clients  map[dot11.MAC]*Client
	channels map[string]*Channel
	events   map[string]*Finding
	order    []string
	sum      Summary
	// Sliding windows for the flood checks.
	deauths  map[dot11.MAC][]time.Time
	auths    map[dot11.MAC][]stamp
	peak     map[dot11.MAC]int
	arrivals []stamp
	seconds  map[int64]*[3]int
	version  int
	cacheAt  int
	cache    []Finding
}

// New returns an auditor. The options must pass Check.
func New(o Options) *Auditor {
	return &Auditor{
		opts: o, nets: map[dot11.MAC]*Network{}, clients: map[dot11.MAC]*Client{},
		channels: map[string]*Channel{}, events: map[string]*Finding{},
		deauths: map[dot11.MAC][]time.Time{}, auths: map[dot11.MAC][]stamp{}, peak: map[dot11.MAC]int{},
		seconds: map[int64]*[3]int{}, sum: Summary{Types: map[string]int{}}, cacheAt: -1,
	}
}

// Options returns the auditor's options.
func (a *Auditor) Options() Options { return a.opts }

// Timeline counters.
const (
	tlDeauth = iota
	tlAuth
	tlBeacon
)

// Add takes one decoded frame heard at ts.
func (a *Auditor) Add(f dot11.Frame, ts time.Time) {
	a.version++
	s := &a.sum
	s.Frames++
	if s.Start.IsZero() || ts.Before(s.Start) {
		s.Start = ts
	}
	if ts.After(s.End) {
		s.End = ts
	}
	s.Types[f.Name()]++
	switch f.Type {
	case dot11.TypeMgmt:
		s.Mgmt++
	case dot11.TypeControl:
		s.Control++
	case dot11.TypeData:
		s.Data++
	}
	a.channelAdd(f, ts)
	if f.BadFCS {
		// A damaged frame is counted but its contents are not trusted.
		s.BadFCS++
		return
	}
	switch f.Type {
	case dot11.TypeMgmt:
		a.mgmt(f, ts)
	case dot11.TypeData:
		a.data(f, ts)
	}
}

func (a *Auditor) tick(ts time.Time, i int) {
	sec := ts.Unix()
	c := a.seconds[sec]
	if c == nil {
		c = &[3]int{}
		a.seconds[sec] = c
	}
	c[i]++
}

func bandOf(f dot11.Frame) (int, string) {
	if !f.HasRadio || f.Radio.Freq == 0 {
		return 0, ""
	}
	return radiotap.ChannelOf(f.Radio.Freq)
}

// airtime estimates how long a frame took on the air: its preamble and
// its bits at the rate it was sent, or the lowest rate of the band.
func airtime(f dot11.Frame, band string) time.Duration {
	rate := f.Radio.RateMbps()
	if rate == 0 {
		rate = 1
		if band != "2.4" {
			rate = 6
		}
	}
	pre := 20.0
	if band == "2.4" && (rate == 1 || rate == 2 || rate == 5.5 || rate == 11) {
		pre = 192
	}
	us := pre + float64(f.Len*8)/rate
	return time.Duration(us * float64(time.Microsecond))
}

func (a *Auditor) channelAdd(f dot11.Frame, ts time.Time) {
	num, band := bandOf(f)
	if num == 0 {
		return
	}
	key := fmt.Sprintf("%s:%d", band, num)
	c := a.channels[key]
	if c == nil {
		c = &Channel{Number: num, Band: band, Freq: f.Radio.Freq, first: ts}
		a.channels[key] = c
	}
	c.Frames++
	if f.BadFCS {
		c.BadFCS++
	}
	c.Airtime += airtime(f, band)
	if ts.Before(c.first) {
		c.first = ts
	}
	if ts.After(c.last) {
		c.last = ts
	}
	c.Signal.add(f)
}

func (a *Auditor) mgmt(f dot11.Frame, ts time.Time) {
	m, err := dot11.ParseMgmt(f)
	if err != nil {
		a.malformed(f, ts, err.Error())
		return
	}
	if m.Elements.Bad {
		a.malformed(f, ts, "an element runs past the end of the "+f.Name())
	}
	switch f.Subtype {
	case dot11.Beacon, dot11.ProbeResp:
		a.beacon(f, m, ts)
	case dot11.ProbeReq:
		a.probe(f, m, ts)
	case dot11.AssocReq, dot11.ReassocReq:
		a.assoc(f, m, ts)
	case dot11.AssocResp, dot11.ReassocResp:
		if m.Status == 0 {
			if c := a.client(f.Addr1, ts); c != nil {
				a.join(c, f.Addr2)
			}
		}
	case dot11.Auth:
		a.auth(f, m, ts)
	case dot11.Deauth, dot11.Disassoc:
		a.deauth(f, m, ts)
	}
}

// network returns the network of a BSSID, making it when there is room.
func (a *Auditor) network(bssid dot11.MAC, ts time.Time) *Network {
	if n := a.nets[bssid]; n != nil {
		return n
	}
	if bssid.Group() || bssid.IsZero() {
		return nil
	}
	if len(a.nets) >= a.opts.MaxNetworks {
		a.sum.DroppedNetworks++
		return nil
	}
	n := &Network{BSSID: bssid, First: ts, Standards: []string{}, clients: map[dot11.MAC]bool{}}
	a.nets[bssid] = n
	// A client seen first under this address was an access point.
	delete(a.clients, bssid)
	a.arrive(n, ts)
	return n
}

// arrive tracks new access points for the beacon flood check.
func (a *Auditor) arrive(n *Network, ts time.Time) {
	o := a.opts
	if ts.Sub(a.sum.Start) < o.BeaconWarmup {
		return
	}
	a.arrivals = append(a.arrivals, stamp{ts, n.BSSID})
	cut := 0
	for cut < len(a.arrivals) && ts.Sub(a.arrivals[cut].t) > o.BeaconWindow {
		cut++
	}
	a.arrivals = a.arrivals[cut:]
	if len(a.arrivals) < o.BeaconFlood {
		return
	}
	marked := 0
	for _, s := range a.arrivals {
		if m := a.nets[s.mac]; m != nil && !m.Flood {
			m.Flood = true
			marked++
		}
	}
	a.sum.FloodNetworks += marked
	a.raise("beacon-flood", KindAir, "air", "the air",
		fmt.Sprintf("%d new access points within %s; %d appeared during floods in all", len(a.arrivals), o.BeaconWindow, a.sum.FloodNetworks), ts, marked)
}

func (a *Auditor) beacon(f dot11.Frame, m dot11.Mgmt, ts time.Time) {
	n := a.network(f.Addr3, ts)
	if n == nil {
		return
	}
	n.Last = ts
	e := m.Elements
	if f.Subtype == dot11.Beacon {
		n.Beacons++
		a.tick(ts, tlBeacon)
		n.Signal.add(f)
		hidden := !e.HasSSID || e.Hidden
		switch {
		case !hidden:
			n.SSID, n.Hidden = e.SSID, false
		case n.SSID != "":
			// The name is already known, from a probe response or an
			// earlier beacon.
			if !n.Revealed {
				a.reveal(n, n.SSID, "an earlier frame", ts)
			}
			n.Hidden = true
		default:
			n.Hidden = true
		}
		a.clone(n, m, ts)
	} else {
		n.ProbeResps++
		if n.Beacons == 0 {
			n.Signal.add(f)
		}
		if e.SSID != "" {
			a.answered(n, e.SSID, ts)
			switch {
			case n.Hidden && !n.Revealed:
				a.reveal(n, e.SSID, "a probe response", ts)
			case n.SSID == "" && n.Beacons == 0:
				n.SSID = e.SSID
			}
		}
		if n.Beacons > 0 {
			// Beacons describe the access point; a response only fills in
			// for one that does not beacon.
			return
		}
	}
	n.Security = dot11.SecurityOf(m.Cap, e)
	n.Interval = m.Interval
	n.WPS = e.WPS
	n.Country = e.Country
	n.Width = e.Width()
	ch, band := int(e.Channel), ""
	if rch, rband := bandOf(f); rband != "" {
		band = rband
		if ch == 0 {
			ch = rch
		}
	}
	if band == "" {
		band = "2.4"
		if ch > 14 {
			band = "5"
		}
	}
	n.Channel, n.Band = ch, band
	n.Standards = e.Standards(band)
}

// clone counts the signs of two radios beaconing as one BSSID: a timer
// that jumps instead of running on, and a channel that flips back and
// forth.
func (a *Auditor) clone(n *Network, m dot11.Mgmt, ts time.Time) {
	jumped := false
	if !n.tsfAt.IsZero() {
		want := int64(n.tsf) + ts.Sub(n.tsfAt).Microseconds() //nolint:gosec // a timer in µs fits
		diff := int64(m.TSF) - want                           //nolint:gosec // a timer in µs fits
		if diff > 500_000 || diff < -500_000 {
			n.jumps++
			jumped = true
		}
	}
	n.tsf, n.tsfAt = m.TSF, ts
	ch := m.Elements.Channel
	if ch != 0 && n.lastCh != 0 && ch != n.lastCh {
		n.switches++
		jumped = true
	}
	if ch != 0 {
		n.lastCh = ch
	}
	if jumped && (n.jumps >= a.opts.CloneJumps || n.switches >= a.opts.CloneJumps) {
		a.raise("bssid-clone", KindNetwork, n.BSSID.String(), n.Name(),
			fmt.Sprintf("its beacon timer jumped %s and its channel changed %s", plural(n.jumps, "time"), plural(n.switches, "time")), ts, 1)
	}
}

// answered notes a name a BSSID answered a probe request with. Once it
// has answered as KarmaSSIDs networks, every answer counts towards the
// karma finding.
func (a *Auditor) answered(n *Network, ssid string, ts time.Time) {
	detail := ""
	if !slices.Contains(n.Answered, ssid) && len(n.Answered) < 64 {
		n.Answered = append(n.Answered, ssid)
		detail = fmt.Sprintf("answered probe requests as %d networks: %s", len(n.Answered), list(n.Answered, 6))
	}
	if len(n.Answered) >= a.opts.KarmaSSIDs {
		a.raise("karma", KindNetwork, n.BSSID.String(), n.Name(), detail, ts, 1)
	}
}

func (a *Auditor) reveal(n *Network, ssid, how string, ts time.Time) {
	n.SSID, n.Revealed = ssid, true
	a.raise("hidden-revealed", KindNetwork, n.BSSID.String(), ssid, fmt.Sprintf("the name %q was seen in %s", ssid, how), ts, 1)
}

// client returns the client of an address, making it when there is room.
func (a *Auditor) client(mac dot11.MAC, ts time.Time) *Client {
	if mac.Group() || mac.IsZero() || a.nets[mac] != nil {
		return nil
	}
	c := a.clients[mac]
	if c == nil {
		if len(a.clients) >= a.opts.MaxClients {
			a.sum.DroppedClients++
			return nil
		}
		c = &Client{MAC: mac, Random: mac.Local(), First: ts}
		a.clients[mac] = c
	}
	if ts.After(c.Last) {
		c.Last = ts
	}
	return c
}

func (a *Auditor) join(c *Client, bssid dot11.MAC) {
	c.BSSID, c.Associated = bssid, true
	if n := a.nets[bssid]; n != nil {
		n.clients[c.MAC] = true
	}
}

func (a *Auditor) probe(f dot11.Frame, m dot11.Mgmt, ts time.Time) {
	c := a.client(f.Addr2, ts)
	if c == nil {
		return
	}
	c.Frames++
	c.Signal.add(f)
	e := m.Elements
	if e.SSID == "" || slices.Contains(c.Probes, e.SSID) || len(c.Probes) >= 32 {
		return
	}
	c.Probes = append(c.Probes, e.SSID)
	a.raise("probe-leak", KindClient, c.MAC.String(), c.MAC.String(),
		fmt.Sprintf("asked for %s by name: %s", plural(len(c.Probes), "network"), list(c.Probes, 6)), ts, 1)
}

func (a *Auditor) assoc(f dot11.Frame, m dot11.Mgmt, ts time.Time) {
	c := a.client(f.Addr2, ts)
	if c == nil {
		return
	}
	c.Frames++
	c.Signal.add(f)
	c.BSSID = f.Addr1
	if n := a.nets[f.Addr1]; n != nil {
		n.clients[c.MAC] = true
		ssid := m.Elements.SSID
		if n.Hidden && !n.Revealed && ssid != "" {
			a.reveal(n, ssid, "an association request", ts)
		}
	}
}

func (a *Auditor) auth(f dot11.Frame, m dot11.Mgmt, ts time.Time) {
	if m.AuthSeq != 1 || f.Addr1.Group() {
		return
	}
	a.tick(ts, tlAuth)
	ap := f.Addr1
	a.auths[ap] = append(a.auths[ap], stamp{ts, f.Addr2})
	w := a.auths[ap]
	cut := 0
	for cut < len(w) && ts.Sub(w[cut].t) > a.opts.AuthWindow {
		cut++
	}
	w = w[cut:]
	if len(w) > 4*a.opts.AuthFlood {
		w = w[len(w)-4*a.opts.AuthFlood:]
	}
	a.auths[ap] = w
	seen := map[dot11.MAC]bool{}
	for _, s := range w {
		seen[s.mac] = true
	}
	label := ap.String()
	if n := a.nets[ap]; n != nil {
		label = n.Name()
	}
	if f := a.events["auth-flood|"+ap.String()]; f != nil {
		// Every request during a flood counts; the detail keeps the peak.
		detail := ""
		if len(seen) > a.peak[ap] {
			a.peak[ap] = len(seen)
			detail = fmt.Sprintf("up to %d different stations authenticated within %s", len(seen), a.opts.AuthWindow)
		}
		a.raise("auth-flood", KindNetwork, ap.String(), label, detail, ts, 1)
		return
	}
	if len(seen) >= a.opts.AuthFlood {
		a.peak[ap] = len(seen)
		a.raise("auth-flood", KindNetwork, ap.String(), label,
			fmt.Sprintf("up to %d different stations authenticated within %s", len(seen), a.opts.AuthWindow), ts, len(w))
	}
}

func (a *Auditor) deauth(f dot11.Frame, m dot11.Mgmt, ts time.Time) {
	if f.Protected() {
		// Protected frames cannot be forged without the key.
		a.sum.ProtectedDeauths++
		return
	}
	a.tick(ts, tlDeauth)
	what := "deauthentication"
	if f.Subtype == dot11.Disassoc {
		what = "disassociation"
	}
	reason := dot11.Reason(m.Reason)
	if f.Addr1.Group() {
		label := f.Addr3.String()
		if n := a.nets[f.Addr3]; n != nil {
			label = n.Name()
		}
		a.raise("broadcast-deauth", KindNetwork, f.Addr3.String(), label,
			fmt.Sprintf("%s to every station, sent as %s, %s", what, f.Addr2, reason), ts, 1)
		return
	}
	target := f.Addr1
	kind, label := KindClient, target.String()
	if n := a.nets[target]; n != nil {
		kind, label = KindNetwork, n.Name()
	} else if c := a.client(target, ts); c != nil {
		c.Deauths++
		if c.BSSID == f.Addr2 || c.BSSID == f.Addr3 {
			c.Associated = false
		}
	}
	a.deauths[target] = append(a.deauths[target], ts)
	w := a.deauths[target]
	cut := 0
	for cut < len(w) && ts.Sub(w[cut]) > a.opts.DeauthWindow {
		cut++
	}
	w = w[cut:]
	a.deauths[target] = w
	detail := fmt.Sprintf("up to %d %s frames within %s, sent as %s, %s", len(w), what, a.opts.DeauthWindow, f.Addr2, reason)
	if a.events["deauth-flood|"+target.String()] != nil {
		if len(w) <= a.peak[target] {
			detail = ""
		} else {
			a.peak[target] = len(w)
		}
		a.raise("deauth-flood", kind, target.String(), label, detail, ts, 1)
		return
	}
	if len(w) >= a.opts.DeauthBurst {
		a.peak[target] = len(w)
		a.raise("deauth-flood", kind, target.String(), label, detail, ts, len(w))
	}
}

func (a *Auditor) data(f dot11.Frame, ts time.Time) {
	var sta, bssid dot11.MAC
	switch f.Flags & (dot11.FlagToDS | dot11.FlagFromDS) {
	case dot11.FlagToDS:
		sta, bssid = f.Addr2, f.Addr1
	case dot11.FlagFromDS:
		sta, bssid = f.Addr1, f.Addr2
	default:
		return
	}
	if n := a.nets[bssid]; n != nil {
		n.Data++
		if ts.After(n.Last) {
			n.Last = ts
		}
	}
	c := a.client(sta, ts)
	if c == nil {
		return
	}
	c.Frames++
	c.Bytes += f.Len
	if f.Flags&dot11.FlagToDS != 0 {
		c.Signal.add(f)
	}
	a.join(c, bssid)
}

func (a *Auditor) malformed(f dot11.Frame, ts time.Time, why string) {
	a.sum.Malformed++
	kind, label := KindClient, f.Addr2.String()
	if n := a.nets[f.Addr2]; n != nil {
		kind, label = KindNetwork, n.Name()
	}
	a.raise("malformed", kind, f.Addr2.String(), label, why, ts, 1)
}

// raise records an event finding, or adds to one already raised. An
// empty detail keeps the one there.
func (a *Auditor) raise(code, kind, subject, label, detail string, ts time.Time, n int) {
	key := code + "|" + subject
	if f := a.events[key]; f != nil {
		f.Count += n
		if ts.After(f.Last) {
			f.Last = ts
		}
		if detail != "" {
			f.Detail = detail
		}
		f.Label = label
		return
	}
	if len(a.events) >= a.opts.MaxFindings {
		a.sum.DroppedFindings++
		return
	}
	c := CheckFor(code)
	a.events[key] = &Finding{Code: code, Level: c.Level, Title: c.Title, Kind: kind, Subject: subject, Label: label, Detail: detail, Count: n, First: ts, Last: ts}
	a.order = append(a.order, key)
}

// plural writes a count and a noun, adding an s when the count is not 1.
func plural(n int, noun string) string {
	if n == 1 {
		return "1 " + noun
	}
	return fmt.Sprintf("%d %ss", n, noun)
}

// list joins up to max names, quoted, and says how many more there are.
func list(names []string, limit int) string {
	var b strings.Builder
	for i, n := range names {
		if i == limit {
			fmt.Fprintf(&b, " and %d more", len(names)-limit)
			break
		}
		if i > 0 {
			b.WriteString(", ")
		}
		fmt.Fprintf(&b, "%q", n)
	}
	return b.String()
}

// Findings returns every finding, worst first.
func (a *Auditor) Findings() []Finding {
	if a.cacheAt == a.version {
		return a.cache
	}
	out := make([]Finding, 0, len(a.order))
	for _, k := range a.order {
		out = append(out, *a.events[k])
	}
	out = append(out, a.derive()...)
	slices.SortStableFunc(out, func(x, y Finding) int {
		return cmp.Or(
			cmp.Compare(Rank(y.Level), Rank(x.Level)),
			x.First.Compare(y.First),
			cmp.Compare(x.Code, y.Code),
			cmp.Compare(x.Subject, y.Subject))
	})
	a.cache, a.cacheAt = out, a.version
	return out
}

func (a *Auditor) worst() map[string]string {
	w := map[string]string{}
	for _, f := range a.Findings() {
		if Rank(f.Level) > Rank(w[f.Subject]) {
			w[f.Subject] = f.Level
		}
	}
	return w
}

func (a *Auditor) snapNetwork(n *Network, worst map[string]string) Network {
	v := *n
	v.Standards = slices.Clone(n.Standards)
	v.Answered = slices.Clone(n.Answered)
	v.Clients = len(n.clients)
	v.Policy = a.policyState(n)
	v.Worst = worst[n.BSSID.String()]
	v.clients = nil
	return v
}

func bandRank(b string) int {
	switch b {
	case "2.4":
		return 0
	case "5":
		return 1
	}
	return 2
}

// Networks returns every access point, by band, channel and name.
func (a *Auditor) Networks() []Network {
	worst := a.worst()
	out := make([]Network, 0, len(a.nets))
	for _, n := range a.nets {
		out = append(out, a.snapNetwork(n, worst))
	}
	slices.SortFunc(out, func(x, y Network) int {
		return cmp.Or(
			cmp.Compare(bandRank(x.Band), bandRank(y.Band)),
			cmp.Compare(x.Channel, y.Channel),
			cmp.Compare(x.SSID, y.SSID),
			cmp.Compare(x.BSSID.String(), y.BSSID.String()))
	})
	return out
}

// Network returns one access point.
func (a *Auditor) Network(bssid dot11.MAC) (Network, bool) {
	n := a.nets[bssid]
	if n == nil {
		return Network{}, false
	}
	return a.snapNetwork(n, a.worst()), true
}

// ClientsOf lists the stations seen with an access point.
func (a *Auditor) ClientsOf(bssid dot11.MAC) []Client {
	var out []Client
	for _, c := range a.Clients() {
		if c.BSSID == bssid {
			out = append(out, c)
		}
	}
	return out
}

func (a *Auditor) snapClient(c *Client, worst map[string]string) Client {
	v := *c
	v.Probes = slices.Clone(c.Probes)
	if n := a.nets[c.BSSID]; n != nil {
		v.SSID = n.SSID
	}
	v.Worst = worst[c.MAC.String()]
	return v
}

// Clients returns every station, busiest first.
func (a *Auditor) Clients() []Client {
	worst := a.worst()
	out := make([]Client, 0, len(a.clients))
	for _, c := range a.clients {
		out = append(out, a.snapClient(c, worst))
	}
	slices.SortFunc(out, func(x, y Client) int {
		return cmp.Or(cmp.Compare(y.Frames, x.Frames), cmp.Compare(x.MAC.String(), y.MAC.String()))
	})
	return out
}

// Client returns one station.
func (a *Auditor) Client(mac dot11.MAC) (Client, bool) {
	c := a.clients[mac]
	if c == nil {
		return Client{}, false
	}
	return a.snapClient(c, a.worst()), true
}

func (a *Auditor) snapChannel(c *Channel) Channel {
	v := *c
	v.Span = c.last.Sub(c.first)
	if v.Span >= time.Second {
		v.Utilization = math.Round(float64(c.Airtime)/float64(v.Span)*1000) / 10
	}
	for _, n := range a.nets {
		if n.Channel == c.Number && n.Band == c.Band && !n.Flood {
			v.Networks++
		}
	}
	return v
}

// Channels returns every channel heard, by band and number. Only
// captures with a radiotap header say which channel a frame was heard on.
func (a *Auditor) Channels() []Channel {
	worst := a.worst()
	out := make([]Channel, 0, len(a.channels))
	for _, c := range a.channels {
		v := a.snapChannel(c)
		v.Worst = worst[v.Key()]
		out = append(out, v)
	}
	slices.SortFunc(out, func(x, y Channel) int {
		return cmp.Or(cmp.Compare(bandRank(x.Band), bandRank(y.Band)), cmp.Compare(x.Number, y.Number))
	})
	return out
}

// Summary counts what the auditor saw.
func (a *Auditor) Summary() Summary {
	s := a.sum
	s.Types = map[string]int{}
	for k, v := range a.sum.Types {
		s.Types[k] = v
	}
	s.Networks, s.Clients, s.Channels = len(a.nets), len(a.clients), len(a.channels)
	ssids := map[string]bool{}
	for _, n := range a.nets {
		if n.Hidden && !n.Revealed {
			s.Hidden++
		}
		if n.SSID != "" && !n.Flood {
			ssids[n.SSID] = true
		}
	}
	s.SSIDs = len(ssids)
	for _, f := range a.Findings() {
		switch f.Level {
		case Bad:
			s.Bad++
		case Warn:
			s.Warn++
		case Info:
			s.Info++
		}
		if Rank(f.Level) > Rank(s.Worst) {
			s.Worst = f.Level
		}
	}
	if !s.Start.IsZero() {
		s.Seconds = math.Round(s.End.Sub(s.Start).Seconds()*1000) / 1000
	}
	return s
}

// Bin is one slice of the capture's time line.
type Bin struct {
	Start   time.Time `json:"start"`
	Deauth  int       `json:"deauth"`
	Auth    int       `json:"auth"`
	Beacons int       `json:"beacons"`
}

// Timeline splits the capture into bins of whole seconds and counts the
// unprotected deauthentications, authentication requests and beacons in
// each.
func (a *Auditor) Timeline(bins int) []Bin {
	s := a.sum
	if s.Start.IsZero() || bins < 1 {
		return []Bin{}
	}
	first, last := s.Start.Unix(), s.End.Unix()
	secs := last - first + 1
	width := max(1, (secs+int64(bins)-1)/int64(bins))
	n := int((secs + width - 1) / width)
	out := make([]Bin, n)
	for i := range out {
		out[i].Start = time.Unix(first+int64(i)*width, 0).UTC()
	}
	for sec, c := range a.seconds {
		i := (sec - first) / width
		if i < 0 || int(i) >= n {
			continue
		}
		out[i].Deauth += c[tlDeauth]
		out[i].Auth += c[tlAuth]
		out[i].Beacons += c[tlBeacon]
	}
	return out
}
