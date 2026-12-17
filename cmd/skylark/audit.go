package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/betulaydurmuss/skylark/internal/air"
	"github.com/betulaydurmuss/skylark/internal/capture"
	"github.com/betulaydurmuss/skylark/internal/demo"
	"github.com/betulaydurmuss/skylark/internal/dot11"
	"github.com/betulaydurmuss/skylark/internal/policy"
	"github.com/betulaydurmuss/skylark/internal/report"
)

func init() {
	register(command{"audit", "check the air in captures, against a policy if given", auditCmd})
	register(command{"networks", "list the access points that beaconed", networksCmd})
	register(command{"network", "show one access point, its clients and findings", networkCmd})
	register(command{"clients", "list the stations heard", clientsCmd})
	register(command{"channels", "list the channels heard, how busy and how noisy", channelsCmd})
	register(command{"learn", "write a policy from a capture of the office's own air", learnCmd})
	register(command{"policy", "check a policy file or print an example", policyCmd})
	register(command{"checks", "list the findings skylark can raise", checksCmd})
}

// loadPolicy reads the policy file named, or returns nil for none.
func loadPolicy(name string) (*policy.Policy, error) {
	if name == "" {
		return nil, nil
	}
	f, err := os.Open(name) //nolint:gosec // reading the file the user named is the point
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return policy.Load(f, filepath.Base(name))
}

// load reads capture files into one capture, "-" meaning standard input.
func load(ctx context.Context, names []string, opt air.Options, stdin io.Reader) (*capture.Capture, error) {
	label := "stdin"
	if len(names) == 1 && names[0] != "-" {
		label = filepath.Base(names[0])
	} else if len(names) > 1 {
		label = fmt.Sprintf("%d captures", len(names))
	}
	c := capture.New("1", label, strings.Join(names, ", "), opt)
	for _, name := range names {
		if err := readOne(ctx, c, name, stdin); err != nil {
			return nil, err
		}
	}
	return c, nil
}

// readOne adds one file to c. A file that breaks off part way keeps what
// was read and only warns.
func readOne(ctx context.Context, c *capture.Capture, name string, stdin io.Reader) error {
	r := stdin
	if name != "-" {
		f, err := os.Open(name) //nolint:gosec // reading the file the user named is the point
		if err != nil {
			return err
		}
		defer f.Close()
		r = f
	}
	before := c.Info().Frames
	if err := c.ReadFrom(ctx, r); err != nil {
		if c.Info().Frames == before {
			return fmt.Errorf("%s: %w", name, err)
		}
		c.SetError(fmt.Errorf("%s: %w", name, err))
	}
	return nil
}

// captureFlags are the flags every command that reads captures takes.
type captureFlags struct {
	policy *string
}

func addCaptureFlags(fs interface {
	String(name, value, usage string) *string
}) captureFlags {
	return captureFlags{policy: fs.String("policy", "", "policy file naming our networks and the access points allowed to broadcast them")}
}

func (cf captureFlags) open(args []string, stderr io.Writer) (*capture.Capture, *policy.Policy, error) {
	p, err := loadPolicy(*cf.policy)
	if err != nil {
		return nil, nil, err
	}
	names, err := expand(args)
	if err != nil {
		return nil, nil, err
	}
	opt := air.DefaultOptions()
	opt.Policy = p
	c, err := load(context.Background(), names, opt, os.Stdin)
	if err != nil {
		return nil, nil, err
	}
	in := c.Info()
	if in.Error != "" {
		fmt.Fprintf(stderr, "skylark: stopped early: %s\n", in.Error)
	}
	if in.Skipped["link-type"] > 0 && in.Skipped["link-type"] == in.Frames {
		fmt.Fprintf(stderr, "skylark: the capture is %s, not 802.11: capture in monitor mode, with a radiotap header\n", in.Link)
	}
	return c, p, nil
}

func auditCmd(args []string, stdout, stderr io.Writer) error {
	fs := newFlags("audit", stderr, "capture.pcap[ng]... (- for stdin)")
	cf := addCaptureFlags(fs)
	format := fs.String("format", "table", "output: table, json or markdown")
	level := fs.String("level", "", "list only findings at this level or worse: info, warn or bad")
	code := fs.String("code", "", "list only this finding, as skylark checks names it")
	limit := fs.Int("limit", 0, "list at most this many findings (0 for all)")
	failOn := fs.String("fail-on", "", "exit 1 when there is a finding at this level or worse: warn or bad")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() == 0 {
		fs.Usage()
		return errUsage
	}
	o := report.Options{Format: *format, Level: *level, Code: *code, Limit: *limit}
	if err := o.Check(); err != nil {
		return err
	}
	if *failOn != "" && *failOn != air.Warn && *failOn != air.Bad {
		return fmt.Errorf("fail-on %q: want warn or bad", *failOn)
	}
	c, p, err := cf.open(fs.Args(), stderr)
	if err != nil {
		return err
	}
	v := c.View()
	pol := ""
	if p != nil {
		pol = p.Source
	}
	if err := report.Audit(stdout, v, pol, o); err != nil {
		return err
	}
	if *failOn != "" && len(report.Pick(v.Findings, report.Options{Level: *failOn})) > 0 {
		return errFailed
	}
	return nil
}

func networksCmd(args []string, stdout, stderr io.Writer) error {
	fs := newFlags("networks", stderr, "capture.pcap[ng]...")
	cf := addCaptureFlags(fs)
	format := fs.String("format", "table", "output: table, json or markdown")
	all := fs.Bool("all", false, "include the made-up access points of beacon floods")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() == 0 {
		fs.Usage()
		return errUsage
	}
	c, _, err := cf.open(fs.Args(), stderr)
	if err != nil {
		return err
	}
	return report.Networks(stdout, c.View().Networks, *all, *format)
}

func networkCmd(args []string, stdout, stderr io.Writer) error {
	fs := newFlags("network", stderr, "-bssid address capture.pcap[ng]...")
	cf := addCaptureFlags(fs)
	bssid := fs.String("bssid", "", "BSSID of the access point, as networks lists it")
	format := fs.String("format", "table", "output: table, json or markdown")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() == 0 || *bssid == "" {
		fs.Usage()
		return errUsage
	}
	m, err := dot11.ParseMAC(*bssid)
	if err != nil {
		return fmt.Errorf("-bssid: %w", err)
	}
	c, _, err := cf.open(fs.Args(), stderr)
	if err != nil {
		return err
	}
	n, clients, ok := c.Network(m)
	if !ok {
		return errors.New("no access point beaconed or answered as that BSSID; run networks to list them")
	}
	return report.Network(stdout, n, clients, c.View().Findings, *format)
}

func clientsCmd(args []string, stdout, stderr io.Writer) error {
	fs := newFlags("clients", stderr, "capture.pcap[ng]...")
	cf := addCaptureFlags(fs)
	format := fs.String("format", "table", "output: table, json or markdown")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() == 0 {
		fs.Usage()
		return errUsage
	}
	c, _, err := cf.open(fs.Args(), stderr)
	if err != nil {
		return err
	}
	return report.Clients(stdout, c.Clients(), *format)
}

func channelsCmd(args []string, stdout, stderr io.Writer) error {
	fs := newFlags("channels", stderr, "capture.pcap[ng]...")
	cf := addCaptureFlags(fs)
	format := fs.String("format", "table", "output: table, json or markdown")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() == 0 {
		fs.Usage()
		return errUsage
	}
	c, _, err := cf.open(fs.Args(), stderr)
	if err != nil {
		return err
	}
	chs := c.View().Channels
	if len(chs) == 0 {
		fmt.Fprintln(stderr, "skylark: no channel information: the capture has no radiotap header")
	}
	return report.Channels(stdout, chs, *format)
}

func learnCmd(args []string, stdout, stderr io.Writer) error {
	fs := newFlags("learn", stderr, "capture.pcap[ng]...")
	out := fs.String("o", "", "write the policy to this file instead of standard output")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() == 0 {
		fs.Usage()
		return errUsage
	}
	names, err := expand(fs.Args())
	if err != nil {
		return err
	}
	c, err := load(context.Background(), names, air.DefaultOptions(), os.Stdin)
	if err != nil {
		return err
	}
	d := c.Learn()
	for _, s := range d.Skipped {
		name := s.SSID
		if name == "" {
			name = "(hidden)"
		}
		fmt.Fprintf(stderr, "skylark: left out %s %q: %s\n", s.BSSID, name, s.Reason)
	}
	p := d.Policy
	if len(p.Networks) == 0 {
		return errors.New("no access point to trust in this capture: nothing to learn")
	}
	comment := "Learned by skylark from " + c.Info().Name + ".\nIt names every network heard, the neighbours' too: keep only your own."
	if *out == "" {
		return policy.Format(stdout, p, comment)
	}
	var b strings.Builder
	if err := policy.Format(&b, p, comment); err != nil {
		return err
	}
	if err := os.WriteFile(*out, []byte(b.String()), 0o600); err != nil {
		return err
	}
	_, err = fmt.Fprintf(stdout, "wrote a policy with %s and %s to %s\n", count(len(p.Networks), "network"), count(len(p.APs), "access point"), *out)
	return err
}

func policyCmd(args []string, stdout, stderr io.Writer) error {
	fs := newFlags("policy", stderr, "")
	check := fs.String("check", "", "check a policy file and print it as skylark reads it")
	example := fs.Bool("example", false, "print the policy of the demo capture as an example")
	if err := fs.Parse(args); err != nil {
		return err
	}
	switch {
	case *check != "":
		p, err := loadPolicy(*check)
		if err != nil {
			return err
		}
		return policy.Format(stdout, p, fmt.Sprintf("%s: %s, %s.", p.Source, count(len(p.Networks), "network"), count(len(p.APs), "access point")))
	case *example:
		_, err := io.WriteString(stdout, demo.Policy)
		return err
	}
	fs.Usage()
	return errUsage
}

func checksCmd(args []string, stdout, stderr io.Writer) error {
	fs := newFlags("checks", stderr, "")
	format := fs.String("format", "table", "output: table, json or markdown")
	if err := fs.Parse(args); err != nil {
		return err
	}
	return report.Checks(stdout, *format)
}

// count writes n with its noun, plural when n is not one.
func count(n int, noun string) string {
	if n == 1 {
		return "1 " + noun
	}
	return fmt.Sprintf("%d %ss", n, noun)
}
