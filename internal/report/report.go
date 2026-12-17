// Package report writes what the auditor found as a table for the
// terminal, as JSON, or as Markdown for a ticket.
package report

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/betulaydurmuss/skylark/internal/air"
	"github.com/betulaydurmuss/skylark/internal/capture"
)

// Formats.
const (
	Table    = "table"
	JSON     = "json"
	Markdown = "markdown"
)

func checkFormat(f string) error {
	switch f {
	case Table, JSON, Markdown:
		return nil
	}
	return fmt.Errorf("format %q is not table, json or markdown", f)
}

// Options filter the findings of an audit.
type Options struct {
	Format string
	// Level keeps findings at this level or worse.
	Level string
	// Code keeps one kind of finding.
	Code  string
	Limit int
}

// Check reports options that make no sense.
func (o Options) Check() error {
	if err := checkFormat(o.Format); err != nil {
		return err
	}
	switch o.Level {
	case "", air.Info, air.Warn, air.Bad:
	default:
		return fmt.Errorf("level %q is not info, warn or bad", o.Level)
	}
	if o.Code != "" && air.CheckFor(o.Code).Why == "" {
		return fmt.Errorf("no finding is called %q; see skylark checks", o.Code)
	}
	if o.Limit < 0 {
		return fmt.Errorf("limit %d is negative", o.Limit)
	}
	return nil
}

// Pick returns the findings the options keep.
func Pick(fs []air.Finding, o Options) []air.Finding {
	out := []air.Finding{}
	for _, f := range fs {
		if o.Level != "" && air.Rank(f.Level) < air.Rank(o.Level) {
			continue
		}
		if o.Code != "" && f.Code != o.Code {
			continue
		}
		out = append(out, f)
		if o.Limit > 0 && len(out) == o.Limit {
			break
		}
	}
	return out
}

func writeJSON(w io.Writer, v any) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}

// table writes rows under a header, aligned for the terminal or as a
// Markdown table. Markdown cells are escaped.
func table(b *strings.Builder, md bool, head []string, rows [][]string) error {
	if md {
		b.WriteString("| " + strings.Join(head, " | ") + " |\n|")
		b.WriteString(strings.Repeat("---|", len(head)) + "\n")
		for _, r := range rows {
			cells := make([]string, len(r))
			for i, c := range r {
				cells[i] = mdEscape(c)
			}
			b.WriteString("| " + strings.Join(cells, " | ") + " |\n")
		}
		return nil
	}
	tw := tabwriter.NewWriter(b, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, strings.ToUpper(strings.Join(head, "\t")))
	for _, r := range rows {
		fmt.Fprintln(tw, strings.Join(r, "\t"))
	}
	return tw.Flush()
}

func flush(w io.Writer, b *strings.Builder, err error) error {
	if err != nil {
		return err
	}
	_, err = io.WriteString(w, b.String())
	return err
}

// Audit writes the summary and the findings of a capture.
func Audit(w io.Writer, v capture.View, policyName string, o Options) error {
	if err := o.Check(); err != nil {
		return err
	}
	fs := Pick(v.Findings, o)
	switch o.Format {
	case JSON:
		return writeJSON(w, struct {
			Info     capture.Info  `json:"info"`
			Summary  air.Summary   `json:"summary"`
			Findings []air.Finding `json:"findings"`
		}{v.Info, v.Summary, fs})
	case Markdown:
		return auditMarkdown(w, v, policyName, fs)
	}
	var b strings.Builder
	fmt.Fprintf(&b, "%s\n%s\n\n", headline(v, policyName), counts(v))
	if len(fs) == 0 {
		b.WriteString("No findings.\n")
		return flush(w, &b, nil)
	}
	rows := make([][]string, 0, len(fs))
	for _, f := range fs {
		rows = append(rows, []string{f.Level, f.Code, subject(f), fmt.Sprint(f.Count), clock(f.Last), f.Detail})
	}
	return flush(w, &b, table(&b, false, []string{"level", "finding", "subject", "seen", "last", "detail"}, rows))
}

// subject names what a finding is about: its label and, when they differ,
// its address.
func subject(f air.Finding) string {
	if f.Label == "" || f.Label == f.Subject {
		return f.Subject
	}
	if f.Kind == air.KindChannel || f.Kind == air.KindAir {
		return f.Label
	}
	return f.Label + " " + f.Subject
}

// Verdict sums up a summary in a few words.
func Verdict(s air.Summary) string {
	switch s.Worst {
	case air.Bad:
		return "under attack or badly exposed"
	case air.Warn:
		return "needs attention"
	}
	return "clean"
}

func headline(v capture.View, policyName string) string {
	pol := "no policy"
	if policyName != "" {
		pol = "policy " + policyName
	}
	return fmt.Sprintf("%s  %s  %s over %s, %s: %s", v.Info.Name, v.Info.Link, plural(v.Info.Frames, "frame"), Dur(time.Duration(v.Summary.Seconds*float64(time.Second))), pol, Verdict(v.Summary))
}

func counts(v capture.View) string {
	s := v.Summary
	line := fmt.Sprintf("%s (%s), %s, %s; %d management, %d control, %d data",
		plural(s.Networks, "access point"), plural(s.SSIDs, "network name"), plural(s.Clients, "client"), plural(s.Channels, "channel"), s.Mgmt, s.Control, s.Data)
	if s.FloodNetworks > 0 {
		line += fmt.Sprintf("; %d from beacon floods", s.FloodNetworks)
	}
	if s.BadFCS > 0 {
		line += fmt.Sprintf("; %d damaged", s.BadFCS)
	}
	if n := s.DroppedNetworks + s.DroppedClients + s.DroppedFindings; n > 0 {
		line += fmt.Sprintf("; %d over the limits", n)
	}
	return line + fmt.Sprintf("\nfindings: %d bad, %d warn, %d info", s.Bad, s.Warn, s.Info)
}

func auditMarkdown(w io.Writer, v capture.View, policyName string, fs []air.Finding) error {
	var b strings.Builder
	fmt.Fprintf(&b, "# Wireless audit: %s\n\n", mdEscape(v.Info.Name))
	fmt.Fprintf(&b, "%s\n\n%s\n", mdEscape(headline(v, policyName)), mdEscape(strings.ReplaceAll(counts(v), "\n", "\n\n")))
	nets := []air.Network{}
	for _, n := range v.Networks {
		if !n.Flood {
			nets = append(nets, n)
		}
	}
	if len(nets) > 0 {
		b.WriteString("\n## Access points\n\n")
		if err := table(&b, true, networkHead, networkRows(nets)); err != nil {
			return err
		}
	}
	b.WriteString("\n## Findings\n\n")
	if len(fs) == 0 {
		b.WriteString("None.\n")
	}
	for _, f := range fs {
		c := air.CheckFor(f.Code)
		fmt.Fprintf(&b, "### %s: %s\n\n**%s** %s, seen %d times, last at %s.\n\n%s\n\n%s\n\n*What to do:* %s\n\n",
			f.Level, mdEscape(f.Title), f.Code, mdEscape(subject(f)), f.Count, clock(f.Last), mdEscape(f.Detail), mdEscape(c.Why), mdEscape(c.Fix))
	}
	return flush(w, &b, nil)
}

var networkHead = []string{"BSSID", "SSID", "Band", "Ch", "Width", "Security", "PMF", "Signal", "Beacons", "Clients", "Policy", "Worst"}

func networkRows(ns []air.Network) [][]string {
	rows := make([][]string, 0, len(ns))
	for _, n := range ns {
		name := n.Name()
		if n.Flood {
			name += " (flood)"
		}
		rows = append(rows, []string{
			n.BSSID.String(), name, n.Band, fmt.Sprint(n.Channel), fmt.Sprint(n.Width), n.Security.Label(), n.Security.PMF,
			signal(n.Signal), fmt.Sprint(n.Beacons), fmt.Sprint(n.Clients), orDash(n.Policy), orDash(n.Worst),
		})
	}
	return rows
}

// Networks writes one line per access point. Flood networks are left
// out unless all is set.
func Networks(w io.Writer, ns []air.Network, all bool, format string) error {
	if err := checkFormat(format); err != nil {
		return err
	}
	keep := []air.Network{}
	for _, n := range ns {
		if all || !n.Flood {
			keep = append(keep, n)
		}
	}
	if format == JSON {
		return writeJSON(w, keep)
	}
	var b strings.Builder
	return flush(w, &b, table(&b, format == Markdown, networkHead, networkRows(keep)))
}

// Network writes one access point in full, with its clients and the
// findings about it.
func Network(w io.Writer, n air.Network, clients []air.Client, fs []air.Finding, format string) error {
	if err := checkFormat(format); err != nil {
		return err
	}
	mine := []air.Finding{}
	for _, f := range fs {
		if f.Subject == n.BSSID.String() {
			mine = append(mine, f)
		}
	}
	if clients == nil {
		clients = []air.Client{}
	}
	if format == JSON {
		return writeJSON(w, struct {
			air.Network
			ClientList  []air.Client  `json:"clientList"`
			FindingList []air.Finding `json:"findingList"`
		}{n, clients, mine})
	}
	md := format == Markdown
	var b strings.Builder
	head := func(s string) {
		if md {
			fmt.Fprintf(&b, "\n## %s\n\n", s)
		} else {
			fmt.Fprintf(&b, "\n%s\n", strings.ToUpper(s))
		}
	}
	title := n.Name() + " " + n.BSSID.String()
	if md {
		fmt.Fprintf(&b, "# %s\n\n", mdEscape(title))
	} else {
		fmt.Fprintf(&b, "%s\n", title)
	}
	fmt.Fprintf(&b, "%s, %s and %s, first %s, last %s\n", plural(n.Beacons, "beacon"), plural(n.ProbeResps, "probe response"), plural(n.Data, "data frame"), clock(n.First), clock(n.Last))
	rows := [][]string{
		{"band", n.Band + " GHz"},
		{"channel", fmt.Sprintf("%d, %d MHz wide", n.Channel, n.Width)},
		{"security", n.Security.Label()},
		{"ciphers", orDash(strings.Join(n.Security.Ciphers, ", "))},
		{"key management", orDash(strings.Join(n.Security.AKMs, ", "))},
		{"frame protection", n.Security.PMF},
		{"standards", orDash(strings.Join(n.Standards, ", "))},
		{"beacon interval", fmt.Sprintf("%d TU", n.Interval)},
		{"signal", signal(n.Signal)},
		{"country", orDash(n.Country)},
		{"WPS", yes(n.WPS)},
		{"hidden", hidden(n)},
		{"policy", orDash(n.Policy)},
	}
	if len(n.Answered) > 0 {
		rows = append(rows, []string{"answered as", strings.Join(n.Answered, ", ")})
	}
	head("Settings")
	if err := table(&b, md, []string{"Field", "Value"}, rows); err != nil {
		return err
	}
	head("Clients")
	if len(clients) == 0 {
		b.WriteString("None.\n")
	} else if err := table(&b, md, clientHead, clientRows(clients)); err != nil {
		return err
	}
	head("Findings")
	if len(mine) == 0 {
		b.WriteString("None.\n")
	}
	for _, f := range mine {
		fmt.Fprintf(&b, "- %s %s (%dx, last %s): %s\n", f.Level, f.Code, f.Count, clock(f.Last), mdOr(md, f.Detail))
	}
	return flush(w, &b, nil)
}

func hidden(n air.Network) string {
	switch {
	case n.Hidden && n.Revealed:
		return "yes, name revealed"
	case n.Hidden:
		return "yes"
	}
	return "no"
}

var clientHead = []string{"MAC", "Random", "Network", "BSSID", "Signal", "Frames", "Deauths", "Probes", "Worst"}

func clientRows(cs []air.Client) [][]string {
	rows := make([][]string, 0, len(cs))
	for _, c := range cs {
		bssid, name := "-", "-"
		if !c.BSSID.IsZero() {
			bssid, name = c.BSSID.String(), orDash(c.SSID)
		}
		rows = append(rows, []string{
			c.MAC.String(), yes(c.Random), name, bssid, signal(c.Signal), fmt.Sprint(c.Frames), fmt.Sprint(c.Deauths),
			orDash(strings.Join(c.Probes, ", ")), orDash(c.Worst),
		})
	}
	return rows
}

// Clients writes one line per station.
func Clients(w io.Writer, cs []air.Client, format string) error {
	if err := checkFormat(format); err != nil {
		return err
	}
	if format == JSON {
		return writeJSON(w, cs)
	}
	var b strings.Builder
	return flush(w, &b, table(&b, format == Markdown, clientHead, clientRows(cs)))
}

// Channels writes one line per channel.
func Channels(w io.Writer, cs []air.Channel, format string) error {
	if err := checkFormat(format); err != nil {
		return err
	}
	if format == JSON {
		return writeJSON(w, cs)
	}
	rows := make([][]string, 0, len(cs))
	for _, c := range cs {
		damaged := "0"
		if c.BadFCS > 0 {
			damaged = fmt.Sprintf("%d (%.1f%%)", c.BadFCS, float64(c.BadFCS)*100/float64(c.Frames))
		}
		rows = append(rows, []string{
			c.Band, fmt.Sprint(c.Number), fmt.Sprintf("%d MHz", c.Freq), fmt.Sprint(c.Networks), fmt.Sprint(c.Frames),
			damaged, fmt.Sprintf("%.1f%%", c.Utilization), signal(c.Signal), orDash(c.Worst),
		})
	}
	var b strings.Builder
	return flush(w, &b, table(&b, format == Markdown, []string{"Band", "Ch", "Freq", "APs", "Frames", "Damaged", "Busy", "Signal", "Worst"}, rows))
}

// Checks writes the catalog of findings.
func Checks(w io.Writer, format string) error {
	if err := checkFormat(format); err != nil {
		return err
	}
	switch format {
	case JSON:
		return writeJSON(w, air.Checks)
	case Markdown:
		var b strings.Builder
		for _, c := range air.Checks {
			fmt.Fprintf(&b, "## %s (%s)\n\n**%s.** %s\n\n*What to do:* %s\n\n", c.Code, c.Level, mdEscape(c.Title), mdEscape(c.Why), mdEscape(c.Fix))
		}
		return flush(w, &b, nil)
	}
	rows := make([][]string, 0, len(air.Checks))
	for _, c := range air.Checks {
		rows = append(rows, []string{c.Level, c.Code, c.Title})
	}
	var b strings.Builder
	return flush(w, &b, table(&b, false, []string{"level", "code", "title"}, rows))
}

func signal(s air.Signal) string {
	if s.N == 0 {
		return "-"
	}
	return fmt.Sprintf("%.0f dBm", s.Avg)
}

func yes(b bool) string {
	if b {
		return "yes"
	}
	return "-"
}

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

func mdOr(md bool, s string) string {
	if md {
		return mdEscape(s)
	}
	return s
}

// mdEscape keeps text from being read as Markdown or breaking a table.
func mdEscape(s string) string {
	return strings.NewReplacer(`\`, `\\`, "|", `\|`, "*", `\*`, "_", `\_`, "`", "\\`", "<", "&lt;", "\n", " ").Replace(s)
}

func plural(n int, noun string) string {
	if n == 1 {
		return "1 " + noun
	}
	return fmt.Sprintf("%d %ss", n, noun)
}

// clock writes a time of day, or a dash for none.
func clock(t time.Time) string {
	if t.IsZero() {
		return "-"
	}
	return t.UTC().Format("15:04:05")
}

// Dur writes a duration rounded for reading.
func Dur(d time.Duration) string {
	switch {
	case d < time.Second:
		return d.Round(time.Millisecond).String()
	case d < time.Minute:
		return d.Round(100 * time.Millisecond).String()
	}
	return d.Round(time.Second).String()
}
