package utils

import "net/http"

// H2PriorKnowledge returns the Protocols that make an http.Transport speak
// HTTP/2 with prior knowledge on the conns its DialTLSContext returns, as
// x/net/http2.Transport did.
//
// net/http reads the ALPN result only from a conn whose ConnectionState
// returns a crypto/tls.ConnectionState. A uTLS or REALITY conn returns its own
// state type, so net/http sees no TLS state. With HTTP/1 left out, it then
// treats the conn as HTTP/2 right away, with no ALPN check and no HTTP/1.1
// fallback. ("Unencrypted" only means that net/http did not do the TLS itself.)
//
// Keep the request URL https: for an http URL the Transport would dial
// through its own DialContext instead.
func H2PriorKnowledge() *http.Protocols {
	p := new(http.Protocols)
	p.SetUnencryptedHTTP2(true)
	return p
}
