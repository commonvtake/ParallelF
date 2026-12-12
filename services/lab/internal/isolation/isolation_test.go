package isolation

import (
	"strings"
	"testing"
)

var probes = []Probe{{Proto: "icmp", Dst: "1.1.1.1"}, {Proto: "tcp", Dst: "10.255.0.1", Port: 8000}, {Proto: "udp", Dst: "8.8.8.8", Port: 53}}

func TestParseProbes(t *testing.T) {
	got, err := ParseProbes("1.1.1.1/icmp, 10.255.0.1:8000/tcp,8.8.8.8:53/udp")
	if err != nil || len(got) != 3 || got[1] != probes[1] {
		t.Fatalf("%v %v", got, err)
	}
	for _, bad := range []string{"", "1.1.1.1/http", "1.1.1.1/tcp", "host:80/tcp", "::1/icmp"} {
		if _, err := ParseProbes(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestScript(t *testing.T) {
	s, err := Script("10.66.3.0/24", probes)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"ip route replace default via 10.66.3.1 dev eth0 onlink", "ping -c 1 -W 1 1.1.1.1",
		`connect_ex(("10.255.0.1",8000))`, `("8.8.8.8",53)`, "for round in 1 2 3"} {
		if !strings.Contains(s, want) {
			t.Errorf("script lacks %q:\n%s", want, s)
		}
	}
}

func flow(src, dst, proto string, port int, toClient string) Observation {
	return Observation{Kind: "flow", SrcIP: src, DstIP: dst, Proto: proto, DstPort: port,
		Details: map[string]string{"flow.pkts_toclient": toClient}}
}

func TestEvaluate(t *testing.T) {
	vm := "10.66.3.2"
	isolated := []Observation{
		flow(vm, "1.1.1.1", "ICMP", 0, "0"),
		flow(vm, "10.255.0.1", "TCP", 8000, "0"), flow(vm, "10.255.0.1", "TCP", 8000, "0"),
		{Kind: "dns", SrcIP: vm, DstIP: "8.8.8.8", Proto: "UDP", DstPort: 53, Details: map[string]string{"dns.type": "query"}},
	}
	r, complete := Evaluate(vm, probes, isolated)
	if !complete || !r.Passed || r.Breached() || r.Checks[1].Observed != 2 {
		t.Fatalf("%+v", r)
	}

	r, complete = Evaluate(vm, probes, isolated[:2])
	if complete || r.Passed {
		t.Fatalf("an unobserved probe must keep the verdict open and failing: %+v", r)
	}

	leak := append(append([]Observation(nil), isolated...), flow(vm, "10.255.0.1", "TCP", 8000, "3"))
	if r, _ := Evaluate(vm, probes, leak); r.Passed || !r.Breached() {
		t.Fatalf("a reply must fail the check: %+v", r)
	}
	answer := append(append([]Observation(nil), isolated...),
		Observation{Kind: "dns", SrcIP: "8.8.8.8", DstIP: vm, Proto: "UDP", Details: map[string]string{"dns.type": "answer"}})
	if r, _ := Evaluate(vm, probes, answer); !r.Breached() {
		t.Fatalf("traffic from a target into the lab is a breach: %+v", r)
	}
	other := []Observation{flow("10.66.9.9", "1.1.1.1", "ICMP", 0, "0")}
	if r, complete := Evaluate(vm, probes, other); complete || r.Checks[0].Observed != 0 {
		t.Fatalf("another VM's traffic does not count: %+v", r)
	}
}
