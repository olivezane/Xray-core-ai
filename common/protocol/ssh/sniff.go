package ssh

import (
	"bytes"
	"errors"

	"github.com/xtls/xray-core/common"
)

type SniffHeader struct{}

func (h *SniffHeader) Protocol() string {
	return "ssh"
}

func (h *SniffHeader) Domain() string {
	return ""
}

var errNotSSH = errors.New("not ssh identification string")

// maxIdentLen is the longest identification string allowed, CR LF included.
// https://datatracker.ietf.org/doc/html/rfc4253#section-4.2
const maxIdentLen = 255

var identPrefix = []byte("SSH-")

// SniffSSH matches the identification string a client sends first:
//
//	SSH-protoversion-softwareversion SP comments CR LF
//
// RFC 4253 §4.2. Only the server may send other lines before it, so a
// client's first bytes are the identification string itself.
func SniffSSH(b []byte) (*SniffHeader, error) {
	if len(b) < len(identPrefix) {
		if bytes.HasPrefix(identPrefix, b) {
			return nil, common.ErrNoClue
		}
		return nil, errNotSSH
	}
	if !bytes.HasPrefix(b, identPrefix) {
		return nil, errNotSSH
	}

	end := bytes.IndexByte(b, '\n')
	if end < 0 {
		if len(b) < maxIdentLen {
			return nil, common.ErrNoClue
		}
		return nil, errNotSSH
	}
	if end+1 > maxIdentLen {
		return nil, errNotSSH
	}
	// RFC 4253 §4.2 asks for CR LF, but allows taking a bare LF from older
	// implementations.
	line := bytes.TrimSuffix(b[len(identPrefix):end], []byte{'\r'})

	proto, rest, ok := bytes.Cut(line, []byte{'-'})
	if !ok || !validProtoVersion(proto) {
		return nil, errNotSSH
	}
	software, _, _ := bytes.Cut(rest, []byte{' '})
	if !validSoftwareVersion(software) {
		return nil, errNotSSH
	}
	// The comments may hold any printable US-ASCII, but never NUL.
	for _, c := range rest[len(software):] {
		if c < 0x20 || c > 0x7e {
			return nil, errNotSSH
		}
	}

	return &SniffHeader{}, nil
}

// validProtoVersion takes "2.0", and the "1.x" of SSH-1 (with "1.99" for a
// server that speaks both, RFC 4253 §5.1).
func validProtoVersion(v []byte) bool {
	if string(v) == "2.0" {
		return true
	}
	minor, ok := bytes.CutPrefix(v, []byte("1."))
	if !ok || len(minor) == 0 {
		return false
	}
	for _, c := range minor {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}

// validSoftwareVersion checks the softwareversion of RFC 4253 §4.2: printable
// US-ASCII without whitespace. The RFC also rules out the minus sign, but
// clients such as JSch send "SSH-2.0-JSCH-0.1.54", so it is let through.
func validSoftwareVersion(v []byte) bool {
	if len(v) == 0 {
		return false
	}
	for _, c := range v {
		if c <= 0x20 || c > 0x7e {
			return false
		}
	}
	return true
}
