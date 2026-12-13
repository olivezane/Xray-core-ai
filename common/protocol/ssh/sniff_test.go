package ssh

import (
	"strings"
	"testing"

	"github.com/xtls/xray-core/common"
)

func TestSniffSSH(t *testing.T) {
	// A KEXINIT packet follows the identification string at once.
	kexinit := "\x00\x00\x05\xdc\x07\x14"

	cases := []struct {
		name    string
		payload string
		err     error
	}{
		{"openssh", "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.5\r\n" + kexinit, nil},
		{"no comments", "SSH-2.0-Go\r\n", nil},
		{"bare LF", "SSH-2.0-dropbear_2022.83\n", nil},
		{"compat version", "SSH-1.99-Cisco-1.25\r\n", nil},
		{"ssh-1", "SSH-1.5-OpenSSH_3.9p1\r\n", nil},
		{"minus in software version", "SSH-2.0-JSCH-0.1.54\r\n", nil},
		{"empty", "", common.ErrNoClue},
		{"prefix only", "SSH", common.ErrNoClue},
		{"no line end yet", "SSH-2.0-OpenSSH_9.6", common.ErrNoClue},
		{"not ssh", "GET / HTTP/1.1\r\n", errNotSSH},
		{"short and not ssh", "GE", errNotSSH},
		{"lower case", "ssh-2.0-OpenSSH_9.6\r\n", errNotSSH},
		{"unknown protocol version", "SSH-3.0-OpenSSH_9.6\r\n", errNotSSH},
		{"no software version", "SSH-2.0-\r\n", errNotSSH},
		{"no software separator", "SSH-2.0\r\n", errNotSSH},
		{"NUL in comments", "SSH-2.0-OpenSSH_9.6 a\x00b\r\n", errNotSSH},
		{"too long", "SSH-2.0-" + strings.Repeat("a", 250) + "\r\n", errNotSSH},
		{"too long without line end", "SSH-2.0-" + strings.Repeat("a", 250), errNotSSH},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			h, err := SniffSSH([]byte(c.payload))
			if err != c.err {
				t.Fatalf("expected error %v, got %v", c.err, err)
			}
			if err == nil && h == nil {
				t.Fatal("expected a sniff header, got nil")
			}
		})
	}
}
