# Architecture

skylark is one binary in plain Go with no dependencies. A frame goes
through the same steps whether it comes from a file, a file that is still
growing, an upload or the built-in demo.

```mermaid
flowchart TB
    subgraph input
        F[file or stdin] --> PR[pcap.Reader<br/>pcap, pcapng]
        G[growing file] --> FO[pcap.Follow] --> PR
        U[upload] --> PR
        DM[demo.Frames]
    end
    PR --> CA[capture.Capture]
    DM --> CA
    CA --> DE[dot11.Decode<br/>radiotap, header, FCS]
    DE --> AU[air.Auditor]
    AU --> MG[dot11.ParseMgmt<br/>fixed fields, elements, RSN]
    PO[policy.Policy] --> AU
    AU --> V[views<br/>networks, clients, channels, findings, timeline]
    V --> RP[report<br/>table, json, markdown]
    V --> SV[server<br/>JSON API, SSE, panel]
```

| Package | Role |
|---|---|
| `internal/pcap` | Reads classic pcap and pcapng, both byte orders and every timestamp resolution; `Follow` turns a file being written into a stream; writes pcap with a snap length for the demo. |
| `internal/radiotap` | Reads the radiotap header: field alignment, extended present words, further radiotap and vendor namespaces; builds headers for tests and the demo. |
| `internal/dot11` | Decodes the 802.11 header of every frame type, checks the frame check sequence, reads management bodies, information elements, RSN and WPA suites and WPS, and works out a network's security; builds frames. |
| `internal/policy` | Reads, checks and writes policy files. |
| `internal/air` | The engine: keeps the access points, clients and channels heard and raises findings. |
| `internal/capture` | Ties a source of frames to an auditor; safe for the server to read while frames arrive. |
| `internal/report` | Writes the views as a table, JSON or Markdown. |
| `internal/server` | The JSON API, the change stream and the embedded panel. |
| `internal/demo` | Three minutes of an office's air with its neighbours and every attack skylark knows. |

## From bytes to frame

Captures with link type 127 carry a radiotap header; type 105 is bare
802.11. Ethernet and other link types are counted as skipped, and the
command line says the capture was not taken in monitor mode.

`radiotap.Parse` reads the present words until one without the extension
bit, then walks the fields in order, aligning each to its natural size. A
radiotap namespace bit starts the next 32 fields over; a vendor namespace
gives its own length and is skipped whole. A field skylark does not know
has an unknown size, so the parse stops there and keeps what it read. It
takes the flags (check sequence present, check sequence bad), the channel
frequency, signal and noise in dBm, the legacy rate, and the HT and VHT
MCS, streams and width, from which `RateMbps` works out the data rate.

`dot11.Decode` strips the radiotap header and, when the flags say the frame
kept its check sequence, verifies the CRC-32 and strips it. A frame cut by
a snap length cannot be checked and is not called damaged. The header is
then read by type: control frames carry one or two addresses, management
frames three, data frames three or four, with QoS and HT control fields
skipped. A damaged frame is counted on its channel and goes no further.

`dot11.ParseMgmt` reads the fixed fields of each management subtype
(timer, beacon interval and capabilities; listen interval and current
access point; status and association ID; authentication algorithm and
sequence; reason code; action category) and the information elements:
SSID (an empty or all-zero one is hidden), rates, DS channel, country, HT,
VHT and HE capabilities and operation, RSN, and the vendor elements for WPA
and WPS. An element that runs past the frame marks the elements bad; a
body too short for its type is an error. Both become `malformed`.

`dot11.SecurityOf` turns the capability bit and the RSN and WPA elements
into a level: open, WEP, WPA, OWE, WPA2, WPA2/WPA3 transition or WPA3, with
the authentication (PSK, SAE, 802.1X or OWE), the ciphers, the key
management suites and management frame protection (required, capable or
none) from the RSN capabilities.

## The engine

`air.Auditor.Add` takes one decoded frame and its time.

### Channels

With a radiotap header each frame counts on the channel its frequency
names. Its air time is estimated as a preamble (192 µs for DSSS rates,
20 µs otherwise) plus its length at the rate it was sent, or at the
band's lowest rate when the header gives none. Utilisation is that air
time over the time between the first and last frame heard on the channel.

- More than half of the air busy, over at least 50 frames and a second, is
  `channel-busy`.
- More than a tenth of the frames damaged is `fcs-errors`.

### Access points

Beacons and probe responses make an access point per BSSID. Beacons
describe it: name or hidden, security, channel (from the DS element or HT
operation, else the radio), band, width (20, or 40, 80 or 160 from HT and
VHT operation), standards from the rates and capability elements, country,
WPS and beacon interval. A probe response describes an access point only
until it beacons.

- **Hidden names.** A beacon without a name is `hidden-ssid`. When a probe
  response from the BSSID or an association request to it names the
  network, the name is kept and `hidden-revealed` is raised.
- **Clones.** Each beacon's timer is compared with the previous one plus
  the time between them. A jump of more than half a second, or a DS channel
  different from the last, counts against the BSSID; three of either is
  `bssid-clone`. An access point that restarts jumps once.
- **Karma.** The names a BSSID answers probe requests with are collected;
  three different ones is `karma`.
- **Beacon flood.** Access points heard in the first ten seconds are the
  baseline. After that, 40 new BSSIDs within five seconds is a
  `beacon-flood`; every access point that arrived in the window is marked
  as a flood network. Flood networks raise no findings of their own, are
  left out of name counts and lists unless asked for, and are drawn in grey
  on the spectrum.

### Clients

A station is any address that sends probe requests, association requests
or data, or receives data or a deauthentication, and is not an access
point. Data frames and successful association responses tie it to a BSSID.
Authentication requests alone make no client, so an authentication flood
from made-up addresses does not fill the table.

- A probe request that names a network is `probe-leak`, listing every name
  the station asked for.
- Locally administered addresses are marked random.

### Attacks in management frames

- **Deauthentication.** Unprotected deauthentication and disassociation
  frames are counted per receiver in a five-second window; ten is a
  `deauth-flood` against that station or access point, and every later one
  adds to it. A frame to the broadcast address is `broadcast-deauth`
  against the BSSID it names. Protected frames, sent under management
  frame protection, cannot be forged and are only counted.
- **Authentication.** Twenty different stations sending the first
  authentication frame to one access point within ten seconds is
  `auth-flood`.
- **Malformed.** A management body too short for its type, or elements that
  run past the frame, is `malformed` against the transmitter.

### Settings and the policy

These are worked out when the findings are asked for, from what the access
points look like as a whole.

- `wep`; `open-network` unless the policy names the network as open; `tkip`
  for WPA or a TKIP cipher; `no-pmf` for WPA2 or transition mode without
  management frame protection; `wps`; `wpa3-transition`.
- `channel-overlap` for a 2.4 GHz channel other than 1, 6, 11 or 14.
- **With a policy** that names the network: when the policy lists access
  points for it and this BSSID is not one, it is `evil-twin` if its
  security is weaker than the policy requires and `rogue-ap` otherwise.
  When the access point is listed, or none are, differences are
  `policy-drift`: another security level, less frame protection, a hidden
  name that should be shown or the reverse, another channel than the one
  listed. A weaker access point when no access points are listed is
  `evil-twin`.
- **Without a policy**, or for names it does not know, access points that
  share a name are compared: any weaker than the strongest is `evil-twin`.

### Findings

A finding is a code, a subject (a BSSID, a MAC address, a channel such as
`2.4:11`, or `air`), a label and a sentence. A second occurrence with the
same code and subject raises its count and moves its last time rather than
adding a row. The views sort findings worst first, then earliest. Each
access point, client and channel carries the worst level raised against
it.

### Limits

| What | At most |
|---|---|
| access points | 2 048 |
| clients | 4 096 |
| findings from frames | 2 048 |
| names probed per client | 32 |
| names answered per access point | 64 |

When a table is full, new entries are counted as dropped; what is already
there keeps being updated.

### Time line

Unprotected deauthentications, first authentication frames and beacons are
counted per second. `Timeline(n)` folds them into at most `n` bins over the
capture; the panel draws 90.

## Policy

A policy is a text file, one statement per line, `#` for comments, names in
double quotes when they hold spaces.

```
network "Corp Wi-Fi" security wpa2 pmf capable
network Guest security open
network Lab security wpa3 pmf required hidden
ap 00:00:5e:00:53:01 ssid "Corp Wi-Fi" channel 1 name lobby
```

`policy.Load` reads it strictly and reports the first problem as
`file:line: message`: an unknown security level or protection, a name
longer than 32 bytes, a group address as a BSSID, a channel outside 1 to
233, a repeated network or access point, an access point for a network no
line names.

`Auditor.Learn` writes a policy from what was heard. Flood networks, hidden
networks whose name never appeared and access points with an `evil-twin`,
`rogue-ap`, `bssid-clone` or `karma` finding are left out and listed with
the reason. For each remaining name, the strongest security wins; weaker
access points are left out. The protection is the least the remaining
access points offer, and each is listed with its channel. The draft names
every network heard, the neighbours' too, and says so.

## The panel

The server embeds `internal/server/ui`: one HTML page, a stylesheet and
two scripts, served under a content security policy that allows nothing
from elsewhere and nothing inline.

| Route | Returns |
|---|---|
| `GET /api/meta` | version, mode, whether uploads are on and a policy is set, the captures |
| `GET /api/captures`, `POST /api/captures?name=` | the captures; add one from the request body |
| `GET /api/captures/{id}` | summary, access points, channels, findings and time line |
| `GET /api/captures/{id}/networks/{bssid}` | one access point with its clients and findings |
| `GET /api/captures/{id}/clients[/{mac}]` | the clients, or one with its findings |
| `GET /api/captures/{id}/learn` | a policy drafted from the capture |
| `GET /api/captures/{id}/report?format=` | the audit as Markdown, JSON or text |
| `GET /api/policy`, `POST /api/policy/check` | the policy in force; check a policy text |
| `GET /api/checks` | the catalog of findings |
| `GET /api/stream` | server-sent events when a capture changes, at most twice a second |

The overview draws the spectrum: for each band, every access point is an
arc over the frequencies its channel covers (centred on the bonded channel
for 40 and 80 MHz), as tall as its average signal, coloured by the worst
finding against it; below the band, a bar per channel shows how busy it
was. Under it, the time line of deauthentications and authentication
requests. The page redraws when the stream says the capture it shows has
changed, at most every two seconds, and never while someone types.

## The demo

`internal/demo` builds three minutes of air from frames, with a fixed
random seed so every run is the same. The card is taken to hop channels,
so one beacon in four is kept, and data frames are cut to their headers
as a snap length would.

The office has "Corp Wi-Fi" on two access points (WPA2-PSK with frame
protection capable; the 5 GHz one was moved from channel 36 to 40 without
the policy knowing), an open Guest network, a hidden WPA3 Lab network and a
WEP printer. The neighbours have a WPA2 network on channel 3 with WPS, a
WPA network with TKIP, a WPA2/WPA3 transition network, and an old 802.11b
camera streaming at 1 Mb/s that fills channel 11 with frequently damaged
frames. Clients join and talk; phones with random addresses probe for
networks by name.

The intruder then:

| At | Attack |
|---|---|
| 40 s | forty deauthentications knock a laptop off the lobby access point, in its name |
| 44 s | an open "Corp Wi-Fi" appears on channel 6; the laptop joins it |
| 60 s | six deauthentications to everyone, in the guest network's name |
| 75 s | an access point answers every phone's probes, and one phone joins it |
| 100 s | sixty made-up networks beacon on channel 1 |
| 120 s | a second radio sends the lobby access point's BSSID on channel 11 |
| 140 s | thirty made-up stations authenticate to the 5 GHz access point |
| 160 s | probe requests whose elements run past their end, and a cut-short authentication |

`demo_test.go` checks that every one of them is found, with and without the
policy.
