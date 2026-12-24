package tun

// packetRoom is what a tun may need in front of a packet in the buffer that it is read into
const packetRoom = 16

// Tun interface implements tun interface interaction
type Tun interface {
	Start() error
	Close() error
	Name() (string, error)
	Index() (int, error)
	queue
}

// queue is a way of packets between the stack and the system: a tun, or one of the queues of a tun that has several
type queue interface {
	// ReadPacket waits for a packet, reads it into b and returns it
	ReadPacket(b []byte) ([]byte, error)
	// WritePacket writes a packet that is in two parts, the second of which may be empty
	WritePacket(header, payload []byte) error
}

// multiqueue is a tun with more queues than its own, each with a reader of its own, so that the packets of many
// flows are taken on several cores at once. The system hands the packets of a flow to the queue that the flow was
// last written to, so the stack writes every flow to one of them, and its packets come on that one
type multiqueue interface {
	// Queues returns the queues of the tun besides itself. They are closed with it
	Queues() []queue
}

// segmenter is a tun whose other side takes TCP segments that are larger than the MTU,
// splits them only if it has to send them on, and completes their checksum then.
// What it sends comes as it is too, not split to the MTU, and the UDP datagrams that an app sends at once in one packet
type segmenter interface {
	// Segments reports whether ReadParts and WriteSegment can be used
	Segments() bool
	// ReadParts waits for a packet, reads it into parts, one after the other, and returns its size. If datagram is not
	// zero, it is a UDP packet whose payload is that of several datagrams of that size, the last of which may be shorter
	ReadParts(parts [][]byte) (n, datagram int, err error)
	// WriteSegment writes a packet with a TCP segment whose payload is in parts, to be sent on with mss bytes
	// of it at most in one. Its checksum is that of the pseudo-header only, not inverted
	WriteSegment(header []byte, payload [][]byte, mss int) error
}
