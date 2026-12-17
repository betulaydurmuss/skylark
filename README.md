<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/wordmark-dark.svg">
  <img alt="skylark" src="docs/assets/wordmark-light.svg" width="460">
</picture>

Wireless air audit: reads monitor-mode captures, lists the access points, clients and channels heard, works out how each network is secured, and finds evil twins, deauthentication floods, karma access points and the other attacks that ride on 802.11 management frames.

[![ci](https://github.com/betulaydurmuss/skylark/actions/workflows/ci.yml/badge.svg)](https://github.com/betulaydurmuss/skylark/actions/workflows/ci.yml)
[![codeql](https://github.com/betulaydurmuss/skylark/actions/workflows/codeql.yml/badge.svg)](https://github.com/betulaydurmuss/skylark/actions/workflows/codeql.yml)
![Go 1.25](https://img.shields.io/badge/go-1.25-0284c7)
[![MIT](https://img.shields.io/badge/license-MIT-64748b)](LICENSE)

## What it does

Most 802.11 management frames carry no proof of who sent them. Without
management frame protection anyone in range can disconnect a station,
announce a network under a familiar name with weaker security, answer for
every network a phone remembers, or copy an access point's address. All
of it is in plain sight in a capture taken in monitor mode.

skylark reads a pcap or pcapng file with radiotap headers (or bare 802.11),
decodes every frame's header, checks its frame check sequence, reads the
management frames with their information elements, and builds three
tables:

- **access points**: each BSSID with its network name (and the hidden
  names it gave away), channel, band and width, security level, ciphers,
  key management and management frame protection, WPS, 802.11 standards,
  signal, and the clients seen with it;
- **clients**: each station with the access point it joined, its signal,
  traffic, the deauthentications it received and the network names it
  asked for;
- **channels**: frames, damaged frames and the share of air time frames
  took, estimated from their size and rate.

It checks them against a **policy** that names your networks, how they
must be secured and which access points may broadcast them, and raises
**findings**: 22 checks, from a weaker twin of your network to a beacon
flood of made-up names.

skylark only reads files. It never opens a wireless interface, never puts a
card into monitor mode and never sends a frame. It has no dependencies
beyond the Go standard library.

## Architecture

```mermaid
flowchart LR
    F[pcap / pcapng<br/>file, upload, growing file] --> R[pcap reader]
    D[demo air] --> C
    R --> C[capture]
    C --> T[radiotap<br/>channel, signal, rate, FCS flags]
    T --> X[dot11<br/>header, FCS, elements, RSN]
    X --> A[air<br/>access points, clients, channels]
    P[policy] --> A
    A --> O[report<br/>table, json, markdown]
    A --> S[panel<br/>API + SSE]
```

How each check decides, the limits and the policy format are described in
[docs/architecture.md](docs/architecture.md).

## Screenshots

The air at a glance. Each arc is an access point over the frequencies its
channel covers, as tall as its signal: blue when nothing is wrong, shaded
when the policy says it is ours, amber for a warning, red for a serious
finding. Sixty networks from a beacon flood are the grey lines on channel
1. Under each band, how busy each channel was; below, the
deauthentications and authentication requests over time.

![Overview](docs/screenshots/overview.png)

One access point: an open "Corp Wi-Fi" the policy does not list, its
radio and security, the laptop that joined it after being knocked off the
real network, and the findings against it.

![An access point](docs/screenshots/network.png)

Findings, worst first. Each opens to what it means and what to do.

![Findings](docs/screenshots/findings.png)

<details>
<summary>Networks, clients, channels, policy and captures</summary>

![Networks](docs/screenshots/networks.png)
![Clients](docs/screenshots/clients.png)
![Channels](docs/screenshots/channels.png)
![Policy](docs/screenshots/policy.png)
![Captures](docs/screenshots/captures.png)

</details>

## Install

```sh
go install github.com/betulaydurmuss/skylark/cmd/skylark@latest
```

Or download a binary from the [releases](https://github.com/betulaydurmuss/skylark/releases).

## Capturing

skylark needs a capture taken in monitor mode, ideally with radiotap
headers, which carry the channel, signal and rate of every frame. On
Linux, for example:

```sh
iw dev wlan0 interface add mon0 type monitor && ip link set mon0 up
tcpdump -i mon0 -w air.pcap                 # one channel, as set with iw
airodump-ng -w air --output-format pcap mon0 # hopping across channels
```

A capture of a normal interface shows Ethernet frames and no management
traffic; skylark says so. A capture from a card that hops channels sees
each channel part of the time, so counts are samples and utilisation is
of the time the card listened.

## Usage

```sh
# Audit a capture against your networks
skylark audit -policy site.policy air.pcapng

# Only the serious findings, as Markdown for a ticket
skylark audit -policy site.policy -level bad -format markdown air.pcap > audit.md

# Fail a CI step or a cron job when anything serious turns up
skylark audit -policy site.policy -fail-on bad air.pcap

# Without a policy, access points that share a name are compared
skylark audit air.pcap

# The access points, one in full, the clients and the channels
skylark networks air.pcap
skylark network -bssid 00:00:5e:00:53:01 air.pcap
skylark clients -format json air.pcap
skylark channels air.pcap

# Draft a policy from a capture, cut it down to your own networks, check it
skylark learn -o site.policy air.pcap
skylark policy -check site.policy

# Every finding skylark can raise
skylark checks

# The panel, on files, on a file a capture tool is still writing, or on the demo
skylark serve -policy site.policy air.pcap other.pcapng
skylark serve -follow -policy site.policy /tmp/air.pcap   # with: tcpdump -i mon0 -w /tmp/air.pcap
skylark serve -demo                                       # http://127.0.0.1:8763/

# Write the demo capture and its policy to look at in other tools
skylark demo -o demo.pcap -policy-out demo.policy
```

Flags come before file names.

```
$ skylark audit -policy demo.policy -limit 5 demo.pcap
demo.pcap  radiotap  14532 frames over 3m0s, policy demo.policy: under attack or badly exposed
71 access points (9 network names), 15 clients, 7 channels; 4643 management, 759 control, 9130 data; 60 from beacon floods; 1203 damaged
findings: 8 bad, 11 warn, 7 info

LEVEL  FINDING           SUBJECT                       SEEN  LAST      DETAIL
bad    wep               PRINT-3F 00:00:5e:00:53:05    440   09:02:59  the network uses WEP
bad    deauth-flood      00:00:5e:00:53:20             40    09:00:43  up to 40 deauthentication frames within 5s, sent as 00:00:5e:00:53:01, class 3 frame from an unassociated station
bad    evil-twin         Corp Wi-Fi 00:00:5e:00:53:66  260   09:02:29  broadcasts "Corp Wi-Fi" as Open; the policy requires wpa2 and does not list this access point
bad    broadcast-deauth  Guest 00:00:5e:00:53:03       6     09:01:01  deauthentication to every station, sent as 00:00:5e:00:53:03, class 3 frame from an unassociated station
bad    karma             HomeNet 00:00:5e:00:53:77     13    09:01:50  answered probe requests as 4 networks: "HomeNet", "Airport Free", "Hotel Lobby", "Cafe Corner"
```

```
$ skylark networks -policy demo.policy demo.pcap
BSSID              SSID        BAND  CH   WIDTH  SECURITY       PMF       SIGNAL   BEACONS  CLIENTS  POLICY  WORST
00:00:5e:00:53:01  Corp Wi-Fi  2.4   1    20     WPA2-PSK       capable   -47 dBm  488      1        ours    bad
00:00:5e:00:53:10  Bakery      2.4   3    20     WPA2-PSK       none      -71 dBm  440      0        -       warn
00:00:5e:00:53:66  Corp Wi-Fi  2.4   6    20     Open           none      -36 dBm  259      1        rogue   bad
00:00:5e:00:53:03  Guest       2.4   6    20     Open           none      -52 dBm  439      1        ours    bad
00:00:5e:00:53:77  HomeNet     2.4   6    20     Open           none      -40 dBm  0        1        -       bad
00:00:5e:00:53:05  PRINT-3F    2.4   6    20     WEP            none      -61 dBm  440      1        -       bad
00:00:5e:00:53:13  CamLink     2.4   11   20     WPA2-PSK       none      -69 dBm  439      1        -       warn
00:00:5e:00:53:11  Flat 4B     2.4   11   20     WPA-PSK        none      -77 dBm  439      0        -       warn
00:00:5e:00:53:02  Corp Wi-Fi  5     40   80     WPA2-PSK       capable   -58 dBm  439      1        ours    bad
00:00:5e:00:53:04  Lab         5     44   80     WPA3-SAE       required  -66 dBm  439      1        ours    info
00:00:5e:00:53:12  Studio Net  5     149  80     WPA2/WPA3-SAE  capable   -74 dBm  440      0        -       info
```

### Policy

```
# Our networks and how they must be secured.
network "Corp Wi-Fi" security wpa2 pmf capable
network Guest security open
network Lab security wpa3 pmf required hidden

# The access points allowed to broadcast them.
ap 00:00:5e:00:53:01 ssid "Corp Wi-Fi" channel 1 name lobby
ap 00:00:5e:00:53:02 ssid "Corp Wi-Fi" channel 36 name floor-2
ap 00:00:5e:00:53:03 ssid Guest channel 6
ap 00:00:5e:00:53:04 ssid Lab channel 44
```

| Statement | Meaning |
|---|---|
| `network NAME [security LEVEL] [pmf none\|capable\|required] [hidden]` | one of our networks; `LEVEL` is `open`, `owe`, `wep`, `wpa`, `wpa2` (the default), `wpa2-wpa3` or `wpa3`; `pmf` is the least management frame protection it must offer; `hidden` says it does not broadcast its name |
| `ap BSSID ssid NAME [channel N] [name LABEL]` | an access point allowed to broadcast a network; with `channel`, another channel is drift |

Names with spaces go in double quotes. A network with no `ap` lines may be
broadcast by any access point, and its security is still checked. A network
the policy calls open raises no `open-network`. `skylark learn` writes a
draft from a capture; it names every network heard, the neighbours' too,
so cut it down to your own.

### Findings

| Level | Code | Raised when |
|---|---|---|
| bad | `deauth-flood` | a station or access point receives a burst of unprotected deauthentication or disassociation frames |
| bad | `broadcast-deauth` | a deauthentication or disassociation goes to every station at once |
| bad | `evil-twin` | an access point broadcasts one of our names, or a name others use, with weaker security |
| bad | `rogue-ap` | an access point broadcasts one of our names and the policy does not list it |
| bad | `bssid-clone` | beacons for one BSSID come from two radios: the timer jumps or the channel flips |
| bad | `beacon-flood` | dozens of new access points appear within seconds |
| bad | `auth-flood` | many different stations authenticate to one access point at once |
| bad | `karma` | one BSSID answers probe requests with several network names |
| bad | `wep` | a network uses WEP |
| warn | `open-network`, `tkip`, `no-pmf`, `wps` | no encryption, TKIP or WPA, no management frame protection, or WPS offered |
| warn | `policy-drift` | an access point's security, protection, hidden name or channel differs from the policy |
| warn | `channel-busy`, `fcs-errors` | frames take more than half of a channel's air, or more than a tenth fail their check sequence |
| warn | `channel-overlap` | a 2.4 GHz network uses a channel other than 1, 6 or 11 |
| warn | `malformed` | a management frame is too short for its type or its elements run past its end |
| info | `hidden-ssid`, `hidden-revealed` | an access point hides its name, and the name was seen anyway |
| info | `probe-leak` | a station asks for networks by name |
| info | `wpa3-transition` | a network accepts both WPA2 and WPA3 |

`skylark checks` lists them with what each means and what to do.

### Formats and links

Classic pcap (microsecond and nanosecond, both byte orders) and pcapng with
several interfaces and timestamp resolutions. Radiotap (link type 127),
including extended present words and vendor namespaces, and bare 802.11
(link type 105). Frames with a check sequence are verified; frames cut by a
snap length are read as far as they go.

### Container

```sh
docker build -t skylark .
docker run --rm -p 127.0.0.1:8763:8763 -e SKYLARK_TOKEN=change-me skylark
```

The image runs the demo. [deploy/docker-compose.yml](deploy/docker-compose.yml)
serves the captures in a folder instead, read-only, against the policy
beside them, with uploads off.

## Limits

skylark sees what the capture saw. A card on one channel misses the
others, and a card that hops sees each only part of the time, so a short
attack on another channel can be missed. Frames from far away arrive
damaged or not at all. Without a policy it can only compare access points
that share a name; an impostor with the same security as the real network
then looks like one more access point, which is what the `ap` lines of a
policy are for. MAC addresses can be forged, so a policy catches an
impostor with its own BSSID, while one that copies a listed BSSID shows up
as `bssid-clone` only when both radios are heard. Protected management
frames cannot be forged and are counted, not judged.

## Security note

skylark reads untrusted files: every length is checked before use, and
access points, clients and findings are all bounded, so a beacon flood
cannot exhaust memory. Network names come from the air and are always
shown as text. The panel listens on loopback by default; any other address
needs `-listen-any` and a token. Uploads are size-limited and can be
turned off with `-max-upload 0`. The demo uses only documentation MAC
addresses (00:00:5e:00:53:00/24, and the same range with the locally
administered bit for random addresses). See [SECURITY.md](SECURITY.md).

## License

MIT, Copyright (c) 2026 Betülay Durmuş. See [LICENSE](LICENSE).
