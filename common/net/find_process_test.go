package net

import (
	"errors"
	stdnet "net"
	"testing"
)

func stubFindProcess(t *testing.T, f func(network, srcIP string, srcPort uint16, destIP string, destPort uint16) (int, string, string, error)) {
	t.Helper()
	saved := findProcessFunc
	findProcessFunc = f
	processCache.Lock()
	clear(processCache.entries)
	processCache.Unlock()
	t.Cleanup(func() {
		findProcessFunc = saved
		processCache.Lock()
		clear(processCache.entries)
		processCache.Unlock()
	})
}

func TestFindProcessCachesAnswers(t *testing.T) {
	calls := 0
	errLookup := errors.New("lookup failed")
	stubFindProcess(t, func(network, srcIP string, srcPort uint16, destIP string, destPort uint16) (int, string, string, error) {
		calls++
		if srcPort == 2 {
			return 0, "", "", errLookup
		}
		return 42, "curl", "/usr/bin/curl", nil
	})

	for range 3 {
		pid, name, path, err := FindProcess("tcp", "127.0.0.1", 1, "127.0.0.1", 443)
		if err != nil || pid != 42 || name != "curl" || path != "/usr/bin/curl" {
			t.Fatalf("FindProcess = %d, %q, %q, %v", pid, name, path, err)
		}
	}
	if calls != 1 {
		t.Fatalf("looked up %d times, want 1", calls)
	}

	// another connection is another lookup
	if _, _, _, err := FindProcess("udp", "127.0.0.1", 1, "127.0.0.1", 443); err != nil {
		t.Fatal(err)
	}
	if calls != 2 {
		t.Fatalf("looked up %d times, want 2", calls)
	}

	// a failure is remembered too, so every rule does not scan again
	for range 2 {
		if _, _, _, err := FindProcess("tcp", "127.0.0.1", 2, "", 0); !errors.Is(err, errLookup) {
			t.Fatalf("FindProcess error = %v, want %v", err, errLookup)
		}
	}
	if calls != 3 {
		t.Fatalf("looked up %d times, want 3", calls)
	}
}

func TestFindProcessUnsupportedNetwork(t *testing.T) {
	stubFindProcess(t, func(string, string, uint16, string, uint16) (int, string, string, error) {
		t.Fatal("the platform lookup was called for an unsupported network")
		return 0, "", "", nil
	})
	if _, _, _, err := FindProcess("icmp", "127.0.0.1", 1, "", 0); err == nil {
		t.Fatal("expected an error")
	}
}

func TestIsLocalLoopback(t *testing.T) {
	for _, ip := range []string{"127.0.0.1", "127.0.0.2", "::1", "::ffff:127.0.0.1"} {
		local, err := IsLocal(stdnet.ParseIP(ip))
		if err != nil || !local {
			t.Errorf("IsLocal(%s) = %v, %v", ip, local, err)
		}
	}
	local, err := IsLocal(stdnet.ParseIP("203.0.113.1"))
	if err != nil || local {
		t.Errorf("IsLocal(203.0.113.1) = %v, %v", local, err)
	}
}

func TestCheckLocalSource(t *testing.T) {
	if err := checkLocalSource("203.0.113.1"); err != ErrNotLocal {
		t.Fatalf("checkLocalSource = %v, want ErrNotLocal", err)
	}
	if err := checkLocalSource("not an ip"); err == nil || err == ErrNotLocal {
		t.Fatalf("checkLocalSource = %v, want an invalid address error", err)
	}
	if err := checkLocalSource("127.0.0.1"); err != nil {
		t.Fatal(err)
	}
}

func TestRegisteredProcessFinder(t *testing.T) {
	stubFindProcess(t, func(network, srcIP string, srcPort uint16, destIP string, destPort uint16) (int, string, string, error) {
		return 1, "system", "/system", nil
	})
	undo := RegisterProcessFinder(func(network, srcIP string, srcPort uint16, destIP string, destPort uint16) (int, string, string, bool) {
		return 2, "registered", "/registered", srcPort == 2 || srcPort == 3
	})
	check := func(port uint16, want string) {
		t.Helper()
		if _, name, _, err := FindProcess("tcp", "127.0.0.1", port, "", 0); err != nil || name != want {
			t.Errorf("port %d: got %q, %v, want %q", port, name, err, want)
		}
	}
	check(1, "system") // which the other does not know
	check(2, "registered")
	if err := undo(); err != nil {
		t.Fatal(err)
	}
	check(3, "system")
}
