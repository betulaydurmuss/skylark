# Security policy

## Reporting a vulnerability

Please report vulnerabilities privately through GitHub's
[security advisories](https://github.com/betulaydurmuss/skylark/security/advisories/new)
rather than a public issue.

## What skylark touches

- It is passive. It only reads capture files: the ones named on the command
  line, standard input for `audit -`, and files uploaded through the panel.
  It never opens a socket or a wireless interface, never puts a card into
  monitor mode and never sends a frame. It writes nothing except the files
  `skylark demo` and `skylark learn -o` are asked to create.
- Capture files are untrusted input, and hostile frames are exactly what
  they record. Every length is checked before it is used: a record larger
  than 256 KiB, a radiotap header that claims more bytes than it has, an
  information element that runs past the frame or a management body too
  short for its type stops that frame or becomes a `malformed` finding,
  never a large allocation or a panic. The decoders are covered by tests
  with cut and malformed frames.
- Frames whose check sequence fails, or that the card marked as damaged,
  are counted per channel but their contents are not trusted.
- Memory is bounded per capture: at most 2 048 access points, 4 096
  clients and 2 048 findings, with 32 probed names per client and 64
  answered names per access point. Beyond that, what arrives is counted,
  not stored, so a beacon flood of made-up networks cannot exhaust memory.
- Policy files are parsed strictly; a bad line is reported with its file
  and line number and nothing is loaded.

## The panel

- A capture shows every network, device and probed network name heard
  nearby. The panel listens on `127.0.0.1:8763`. An address outside
  loopback needs `-listen-any`, and then also a token (`-token` or
  `$SKYLARK_TOKEN`).
- With a token set, every API request must carry it as a bearer header or a
  `token` query parameter, compared in constant time. `/healthz` and the
  static page are the only open routes; the page asks for the token.
- Uploads are limited by `-max-upload` (256 MiB by default) and can be
  turned off with `-max-upload 0`. An upload that is not a capture is
  refused before anything is kept. Uploaded names are reduced to letters,
  digits, dot, dash and underscore. The policy check takes at most 64 KiB.
- Network names come from the air and may hold anything. They are shown
  as text, never as HTML, and the pages are served under a strict content
  security policy: scripts and styles come from the binary itself, nothing
  inline, no third-party hosts.
