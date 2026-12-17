package air

// Levels of a finding.
const (
	Info = "info"
	Warn = "warn"
	Bad  = "bad"
)

// Rank orders levels: bad above warn above info.
func Rank(level string) int {
	switch level {
	case Bad:
		return 3
	case Warn:
		return 2
	case Info:
		return 1
	}
	return 0
}

// Kinds of subject a finding is about.
const (
	KindNetwork = "network"
	KindClient  = "client"
	KindChannel = "channel"
	KindAir     = "air"
)

// Check describes one kind of finding.
type Check struct {
	Code  string `json:"code"`
	Level string `json:"level"`
	Title string `json:"title"`
	// Why says what the finding means and why it matters.
	Why string `json:"why"`
	// Fix says what to do about it.
	Fix string `json:"fix"`
}

// Checks is every finding skylark can raise, worst first.
var Checks = []Check{
	{"deauth-flood", Bad, "Deauthentication flood",
		"A station was sent a burst of deauthentication or disassociation frames. Without management frame protection anyone can forge them; a burst knocks the station off the network again and again, and is the usual first step to capture its handshake or push it onto a twin.",
		"Turn on management frame protection (PMF, 802.11w) on the network, required where the clients allow it. Find the transmitter by its signal and remove it."},
	{"broadcast-deauth", Bad, "Deauthentication sent to everyone",
		"A deauthentication or disassociation frame went to the broadcast address in a network's name, which disconnects every station at once. Access points rarely do this; attack tools do.",
		"Turn on management frame protection. If the access point really sent it, look at its logs for a restart or a configuration change."},
	{"evil-twin", Bad, "Weaker twin of a network",
		"An access point broadcasts the name of a network with weaker security than the network has, or than the policy requires. Devices that remember the name may join it and send their traffic through it.",
		"Find and remove the access point. Use WPA3 or WPA2 with PMF so clients refuse a downgrade, and teach users to forget open networks with a work name."},
	{"rogue-ap", Bad, "Access point not in the policy",
		"An access point broadcasts the name of one of our networks, but the policy does not list its BSSID.",
		"If it is a new access point of ours, add it to the policy. If not, locate it by signal and remove it."},
	{"bssid-clone", Bad, "Two transmitters share one BSSID",
		"Beacons for one BSSID come from two radios: their timers disagree or they alternate between channels. Cloning a BSSID lets an attacker pass as a real access point.",
		"Compare the signal of the two streams of beacons to find the impostor. Wireless intrusion prevention on the access points can contain it."},
	{"beacon-flood", Bad, "Beacon flood",
		"Dozens of access points appeared within seconds, most heard only briefly: a tool is beaconing made-up networks, to hide a real one among them or to confuse clients and scanners.",
		"Locate the transmitter by signal. The made-up networks are counted, not listed."},
	{"auth-flood", Bad, "Authentication flood",
		"An access point received authentication requests from many different stations in a short time, as tools send to fill its station table so real clients cannot join.",
		"Rate-limit authentication on the access point if it can, and locate the transmitter."},
	{"karma", Bad, "Access point answers for any network",
		"One BSSID answered probe requests with several different network names. A karma access point says yes to whatever name a device asks for, so the device joins it thinking it is home.",
		"Remove the access point. Clients should not probe for open networks they remember; turn off automatic joining of open networks."},
	{"wep", Bad, "WEP",
		"The network uses WEP. Its key can be recovered from captured traffic within minutes.",
		"Move the network to WPA2 or WPA3. Devices that only do WEP belong on a separate network with no access to anything else."},
	{"open-network", Warn, "Open network",
		"The network has no encryption: anyone in range can read its traffic and anyone can broadcast its name.",
		"Use WPA2 or WPA3, or OWE (Enhanced Open) where a password is not wanted. If it is open on purpose, say so in the policy."},
	{"tkip", Warn, "TKIP offered",
		"The network still offers TKIP, which is deprecated and limits clients to 54 Mb/s, and WPA (version 1) with it.",
		"Offer CCMP only, on WPA2 or WPA3."},
	{"no-pmf", Warn, "No management frame protection",
		"The network does not protect its management frames, so its deauthentication and disassociation frames can be forged to disconnect clients.",
		"Set PMF to capable, or required once every client supports it. WPA3 requires it."},
	{"wps", Warn, "WPS enabled",
		"The access point offers Wi-Fi Protected Setup. Its PIN method can be brute-forced and some implementations give the key away offline.",
		"Turn WPS off."},
	{"policy-drift", Warn, "Differs from the policy",
		"A network or access point in the policy is set up differently: another security level, less management frame protection, another channel, or a name hidden or shown against the policy.",
		"Change the access point back, or update the policy if the change was meant."},
	{"channel-busy", Warn, "Busy channel",
		"Frames heard on the channel took more than half of the capture time on air. Clients on it wait for the air and slow down.",
		"Move access points to quieter channels, narrow wide channels, and lower beacon rates or the number of SSIDs per radio."},
	{"channel-overlap", Warn, "Overlapping 2.4 GHz channel",
		"The network uses a 2.4 GHz channel other than 1, 6 or 11, so it overlaps two of them and interferes with networks on both.",
		"Use channel 1, 6 or 11."},
	{"fcs-errors", Warn, "Many damaged frames",
		"More than a tenth of the frames heard on the channel failed their check sequence: interference, distance or a noisy device nearby.",
		"Look for non-Wi-Fi interference such as microwave ovens or video senders, and check the capture was taken close enough."},
	{"malformed", Warn, "Malformed management frame",
		"A management frame was too short for its type or its elements ran past its end. Fuzzers and broken drivers send these; some clients crash on them.",
		"Find the transmitter. Keep client drivers up to date."},
	{"hidden-ssid", Info, "Hidden network name",
		"The access point beacons without its network name. Hiding the name does not protect the network: clients that know it ask for it out loud wherever they go.",
		"Broadcast the name. Protect the network with WPA2 or WPA3 instead."},
	{"hidden-revealed", Info, "Hidden name revealed",
		"A hidden network's name was learned from a probe response or an association request.",
		"Nothing to do; it shows why hiding a name protects nothing."},
	{"probe-leak", Info, "Station asks for networks by name",
		"A station probed for networks by name, telling everyone around which networks it remembers: home, work, hotels. That tracks the device and invites karma attacks.",
		"Remove networks a device no longer needs, and prefer devices that do not probe by name."},
	{"wpa3-transition", Info, "WPA3 transition mode",
		"The network accepts both WPA2 and WPA3, so a client can be pushed down to WPA2 by a twin that offers only it.",
		"Move to WPA3 only when every client supports it, and keep PMF on meanwhile."},
}

// CheckFor returns the check with the given code.
func CheckFor(code string) Check {
	for _, c := range Checks {
		if c.Code == code {
			return c
		}
	}
	return Check{Code: code, Level: Warn, Title: code}
}
