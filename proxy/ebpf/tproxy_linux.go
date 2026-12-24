package ebpf

import (
	"fmt"
	"net"
	"os/exec"
	"strconv"
	"time"

	"github.com/coreos/go-iptables/iptables"
	"github.com/xtls/xray-core/common/errors"
)

// Before Linux 5.9 there is no program to pick the socket for a packet, so the TPROXY target of iptables does it, for
// the packets that have the mark and no others.

const (
	tproxyTable = "mangle"
	tproxyChain = "XRAY_EBPF"
	// tproxyInterval is how often to look whether somebody flushed the rules.
	tproxyInterval = 10 * time.Second
)

var tproxyJump = []string{"-m", "mark", "--mark", fmt.Sprintf("%#x", captureMark), "-j", tproxyChain}

// tproxy are the rules of one IP version.
type tproxy struct {
	command *iptables.IPTables
	rules   [][]string
}

// startTPROXY has the rules hand captured packets to the listeners. ipv6 is whether that goes for IPv6 too.
func (c *capture) startTPROXY(ipv6 bool) (_ bool, err error) {
	v4, err := newTPROXY(iptables.ProtocolIPv4, c.listenerAddresses(false))
	if err != nil {
		return false, errors.New("before Linux 5.9, the eBPF inbound needs iptables and its TPROXY target (module xt_TPROXY)").Base(err)
	}
	c.tproxies = []*tproxy{v4}
	c.onClose(v4.remove)
	if ipv6 {
		v6, err := newTPROXY(iptables.ProtocolIPv6, c.listenerAddresses(true))
		if err != nil {
			errors.LogWarningInner(c.ctx, err, "[ebpf] IPv6 is not captured")
			ipv6 = false
		} else {
			c.tproxies = append(c.tproxies, v6)
			c.onClose(v6.remove)
		}
	}

	done, stopped := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(stopped)
		ticker := time.NewTicker(tproxyInterval)
		defer ticker.Stop()
		for {
			select {
			case <-done:
				return
			case <-ticker.C:
				c.restoreTPROXY()
			}
		}
	}()
	c.onClose(func() error {
		close(done)
		<-stopped
		return nil
	})
	return ipv6, nil
}

// restoreTPROXY brings the rules back if they are gone, as after a reload of the firewall: captured packets are lost
// without them.
func (c *capture) restoreTPROXY() {
	for _, t := range c.tproxies {
		// it is an error if the chain is gone too
		if exists, err := t.command.Exists(tproxyTable, "PREROUTING", tproxyJump...); err == nil && exists {
			continue
		}
		errors.LogWarning(c.ctx, "[ebpf] the TPROXY rules are gone, adding them again")
		if err := t.install(); err != nil {
			errors.LogWarningInner(c.ctx, err, "[ebpf] failed to add the TPROXY rules")
		}
	}
}

func (c *capture) listenerAddresses(ipv6 bool) []net.Addr {
	var addresses []net.Addr
	for _, l := range c.tcp {
		if addr := l.Addr().(*net.TCPAddr); (addr.IP.To4() == nil) == ipv6 {
			addresses = append(addresses, addr)
		}
	}
	for _, conn := range c.udp {
		if addr := conn.LocalAddr().(*net.UDPAddr); (addr.IP.To4() == nil) == ipv6 {
			addresses = append(addresses, addr)
		}
	}
	return addresses
}

func newTPROXY(protocol iptables.Protocol, listeners []net.Addr) (*tproxy, error) {
	name := "iptables"
	if protocol == iptables.ProtocolIPv6 {
		name = "ip6tables"
	}
	if _, err := exec.LookPath(name); err != nil && onAndroid {
		// a root shell or service may be without the directory of the system in PATH
		name = "/system/bin/" + name
	}
	command, err := iptables.New(iptables.IPFamily(protocol), iptables.Timeout(5), iptables.Path(name))
	if err != nil {
		return nil, err
	}
	t := &tproxy{command: command}
	for _, addr := range listeners {
		var ip net.IP
		var port int
		switch addr := addr.(type) {
		case *net.TCPAddr:
			ip, port = addr.IP, addr.Port
		case *net.UDPAddr:
			ip, port = addr.IP, addr.Port
		}
		t.rules = append(t.rules, []string{
			"-p", addr.Network(), "-j", "TPROXY", "--on-ip", ip.String(), "--on-port", strconv.Itoa(port), "--tproxy-mark", "0x0/0x0",
		})
	}
	if err := t.install(); err != nil {
		_ = t.remove()
		return nil, err
	}
	return t, nil
}

func (t *tproxy) install() error {
	// there may be one that a killed process left
	if err := t.command.ClearChain(tproxyTable, tproxyChain); err != nil {
		return err
	}
	for _, rule := range t.rules {
		if err := t.command.Append(tproxyTable, tproxyChain, rule...); err != nil {
			return err
		}
	}
	// others may change the mark, so this is the first
	return t.command.InsertUnique(tproxyTable, "PREROUTING", 1, tproxyJump...)
}

func (t *tproxy) remove() error {
	return errors.Combine(
		t.command.DeleteIfExists(tproxyTable, "PREROUTING", tproxyJump...),
		t.command.ClearAndDeleteChain(tproxyTable, tproxyChain),
	)
}
