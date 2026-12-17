package dns_test

import (
	"context"
	"fmt"
	"net"
	"strings"
	"sync"
	"testing"

	"github.com/miekg/dns"
	appdns "github.com/xtls/xray-core/app/dns"
	feature_dns "github.com/xtls/xray-core/app/dns/types"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/infra/conf/serial"
)

// recordingServer answers every A query with ip and records the names asked.
type recordingServer struct {
	ip    string
	mu    sync.Mutex
	names []string
}

func (s *recordingServer) ServeDNS(w dns.ResponseWriter, r *dns.Msg) {
	ans := new(dns.Msg)
	ans.SetReply(r)
	for _, q := range r.Question {
		s.mu.Lock()
		s.names = append(s.names, q.Name)
		s.mu.Unlock()
		if q.Qtype == dns.TypeA {
			rr, _ := dns.NewRR(q.Name + " IN A " + s.ip)
			ans.Answer = append(ans.Answer, rr)
		}
	}
	w.WriteMsg(ans)
}

func (s *recordingServer) asked() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.names...)
}

func startRecordingServer(t *testing.T, ip string) (*recordingServer, int) {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	handler := &recordingServer{ip: ip}
	started := make(chan struct{})
	server := &dns.Server{PacketConn: pc, Handler: handler, NotifyStartedFunc: func() { close(started) }}
	go server.ActivateAndServe()
	<-started
	t.Cleanup(func() { server.Shutdown() })
	return handler, pc.LocalAddr().(*net.UDPAddr).Port
}

func TestExplainFollowsHostsReplacement(t *testing.T) {
	oldServer, oldPort := startRecordingServer(t, "10.0.0.1")
	newServer, newPort := startRecordingServer(t, "10.0.0.2")

	config, err := serial.LoadJSONConfig(strings.NewReader(fmt.Sprintf(`{
		"dns": {
			"hosts": {"old.test": "new.test", "static.test": "10.9.9.9"},
			"queryStrategy": "UseIPv4",
			"servers": [
				{"address": "udp+local://127.0.0.1:%d", "domains": ["full:old.test"], "tag": "old", "finalQuery": true},
				{"address": "udp+local://127.0.0.1:%d", "domains": ["full:new.test"], "tag": "new", "finalQuery": true}
			]
		}
	}`, oldPort, newPort)))
	if err != nil {
		t.Fatal(err)
	}
	instance, err := core.New(config)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { instance.Close() })
	client := instance.DNS.(*appdns.DNS)

	explanation := client.Explain("old.test")
	if explanation.Domain != "new.test" || explanation.Static {
		t.Fatalf("explanation %+v, want a query for new.test", explanation)
	}
	if len(explanation.NameServers) != 1 || !strings.Contains(explanation.NameServers[0], fmt.Sprint(newPort)) {
		t.Fatalf("explained servers %v, want only the server of new.test on port %d", explanation.NameServers, newPort)
	}
	if len(oldServer.asked())+len(newServer.asked()) != 0 {
		t.Fatal("Explain sent a query")
	}

	ips, _, err := client.LookupIP(context.Background(), "old.test", feature_dns.IPOption{IPv4Enable: true, IPv6Enable: true})
	if err != nil {
		t.Fatal(err)
	}
	if len(ips) != 1 || ips[0].String() != "10.0.0.2" {
		t.Fatalf("LookupIP = %v, want the answer of the new.test server", ips)
	}
	if asked := oldServer.asked(); len(asked) != 0 {
		t.Fatalf("the old.test server was asked %v", asked)
	}
	if asked := newServer.asked(); len(asked) == 0 || asked[0] != "new.test." {
		t.Fatalf("the new.test server was asked %v", asked)
	}

	static := client.Explain("static.test")
	if !static.Static || static.Err != nil || len(static.NameServers) != 0 {
		t.Fatalf("static host explained as %+v", static)
	}
	ips, _, err = client.LookupIP(context.Background(), "static.test", feature_dns.IPOption{IPv4Enable: true})
	if err != nil || len(ips) != 1 || ips[0].String() != "10.9.9.9" {
		t.Fatalf("static host resolved to %v, %v", ips, err)
	}

	// The query strategy leaves no family for an IPv6 query.
	if e := client.Explain("static.test"); e.Err != nil {
		t.Fatalf("both families explained as a failure: %v", e.Err)
	}
	_, _, err = client.LookupIP(context.Background(), "old.test", feature_dns.IPOption{IPv6Enable: true})
	if err == nil {
		t.Fatal("an IPv6 query succeeded with queryStrategy UseIPv4")
	}
}
