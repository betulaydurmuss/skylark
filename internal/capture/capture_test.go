package capture

import (
	"bytes"
	"context"
	"strings"
	"testing"
	"time"

	"github.com/betulaydurmuss/skylark/internal/air"
	"github.com/betulaydurmuss/skylark/internal/demo"
	"github.com/betulaydurmuss/skylark/internal/dot11"
	"github.com/betulaydurmuss/skylark/internal/pcap"
	"github.com/betulaydurmuss/skylark/internal/policy"
	"github.com/betulaydurmuss/skylark/internal/radiotap"
)

func demoFile(t *testing.T) *bytes.Buffer {
	t.Helper()
	var buf bytes.Buffer
	if _, err := demo.WritePcap(&buf); err != nil {
		t.Fatal(err)
	}
	return &buf
}

func demoOptions(t *testing.T) air.Options {
	t.Helper()
	p, err := policy.Load(strings.NewReader(demo.Policy), "demo.policy")
	if err != nil {
		t.Fatal(err)
	}
	o := air.DefaultOptions()
	o.Policy = p
	return o
}

func TestReadFromAndView(t *testing.T) {
	s := NewSet(demoOptions(t))
	c := s.Add("demo.pcap", "demo.pcap")
	if err := c.ReadFrom(context.Background(), demoFile(t)); err != nil {
		t.Fatal(err)
	}
	v := c.View()
	if v.Info.Format != "pcap" || v.Info.Link != "radiotap" || v.Info.Frames != len(demo.Frames()) || len(v.Info.Skipped) != 0 {
		t.Fatalf("info %+v", v.Info)
	}
	if v.Summary.Worst != air.Bad || len(v.Networks) != v.Summary.Networks || len(v.Findings) == 0 || len(v.Channels) != v.Summary.Channels || len(v.Timeline) != TimelineBins {
		t.Fatalf("summary %+v, %d bins", v.Summary, len(v.Timeline))
	}
	again := c.View()
	if again.Info.Version != v.Info.Version || &again.Networks[0] != &v.Networks[0] {
		t.Fatal("view not cached between calls")
	}
	n, clients, ok := c.Network(demo.MAC(0x01))
	if !ok || n.SSID != "Corp Wi-Fi" || n.Policy != "ours" || len(clients) != 0 {
		t.Fatalf("network %+v %d", n, len(clients))
	}
	if _, cl, _ := c.Network(demo.MAC(0x66)); len(cl) != 1 || cl[0].MAC != demo.MAC(0x20) {
		t.Fatal("twin's client", cl)
	}
	if _, _, ok := c.Network(demo.MAC(0xfe)); ok {
		t.Fatal("network that never beaconed")
	}
	cs := c.Clients()
	if len(cs) != v.Summary.Clients {
		t.Fatal(len(cs))
	}
	if cl, ok := c.Client(cs[0].MAC); !ok || cl.MAC != cs[0].MAC {
		t.Fatal("client")
	}
	if _, ok := c.Client(demo.MAC(0xfe)); ok {
		t.Fatal("unknown client")
	}
	d := c.Learn()
	if len(d.Policy.Networks) == 0 || len(d.Skipped) == 0 {
		t.Fatal(d)
	}
	if s.Get(c.Info().ID) != c || s.Get("nope") != nil || len(s.Infos()) != 1 || s.Policy() == nil {
		t.Fatal("set lookup")
	}
}

func TestSkippedFramesAreCounted(t *testing.T) {
	c := New("1", "x", "x", air.DefaultOptions())
	frame := dot11.MgmtFrame(dot11.Beacon, dot11.Broadcast, demo.MAC(1), demo.MAC(1), 1, dot11.BeaconBody(1, 100, dot11.CapESS, dot11.SSIDElement("x")))
	good := append(radiotap.Build(radiotap.Header{Freq: 2412}), frame...)
	badRadio := append([]byte{}, good...)
	badRadio[0] = 9
	c.Add(pcap.Packet{Time: time.Unix(1, 0), Data: good, OrigLen: len(good), Link: pcap.LinkRadiotap})
	c.Add(pcap.Packet{Time: time.Unix(2, 0), Data: badRadio, OrigLen: len(good), Link: pcap.LinkRadiotap})
	c.Add(pcap.Packet{Time: time.Unix(3, 0), Data: good[:len(good)-len(frame)+12], OrigLen: len(good), Link: pcap.LinkRadiotap})
	c.Add(pcap.Packet{Time: time.Unix(4, 0), Data: frame, OrigLen: len(frame), Link: pcap.LinkEthernet})
	c.Add(pcap.Packet{Time: time.Unix(5, 0), Data: []byte{0x81, 0, 0, 0, 1, 2, 3, 4, 5, 6}, OrigLen: 10, Link: pcap.LinkIEEE80211})
	in := c.Info()
	if in.Frames != 5 || in.Skipped["radiotap"] != 1 || in.Skipped["truncated"] != 1 || in.Skipped["link-type"] != 1 || in.Skipped["other"] != 1 || in.Link != "radiotap" {
		t.Fatalf("%+v", in)
	}
	if v := c.View(); v.Summary.Networks != 1 {
		t.Fatalf("%+v", v.Summary)
	}
}

func TestReadFromBadInput(t *testing.T) {
	c := New("1", "x", "x", air.DefaultOptions())
	if err := c.ReadFrom(context.Background(), bytes.NewReader([]byte("not a capture at all, sorry"))); err == nil {
		t.Fatal("want an error")
	}
	// A cut-off file keeps what was read and reports the cut.
	full := demoFile(t).Bytes()
	c = New("2", "x", "x", air.DefaultOptions())
	if err := c.ReadFrom(context.Background(), bytes.NewReader(full[:len(full)/2])); err == nil {
		t.Fatal("want a truncation error")
	}
	if c.Info().Frames == 0 {
		t.Fatal("frames before the cut were lost")
	}
	c.SetError(context.Canceled)
	c.SetLive(true)
	if in := c.Info(); in.Error == "" || !in.Live {
		t.Fatalf("%+v", in)
	}
}

func TestSubscribeCoalesces(t *testing.T) {
	s := NewSet(air.DefaultOptions())
	ch, stop := s.Subscribe()
	defer stop()
	c := s.Add("a", "a")
	for range 10 {
		c.SetLive(true)
	}
	select {
	case <-ch:
	case <-time.After(time.Second):
		t.Fatal("no change signal")
	}
	select {
	case <-ch:
		t.Fatal("signals were not coalesced")
	default:
	}
	stop()
	c.SetLive(false)
	select {
	case <-ch:
		t.Fatal("signal after stop")
	default:
	}
}

func TestConcurrentReaders(t *testing.T) {
	s := NewSet(demoOptions(t))
	c := s.Add("live", "demo")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	go func() {
		defer close(done)
		demo.Replay(ctx, 200, c.Add)
	}()
	deadline := time.After(3 * time.Second)
	for {
		v := c.View()
		if len(v.Networks) > 0 {
			c.Network(v.Networks[0].BSSID)
			c.Clients()
			c.Learn()
		}
		_ = s.Infos()
		select {
		case <-deadline:
			cancel()
			<-done
			return
		case <-done:
			return
		default:
		}
		time.Sleep(5 * time.Millisecond)
	}
}
