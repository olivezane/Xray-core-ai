package tls_test

import (
	"crypto/x509"
	"testing"

	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol/tls/cert"
	. "github.com/xtls/xray-core/transport/internet/tls"
)

// BenchmarkGetTLSConfigCustomCA is what a client pays per dial when it trusts
// a CA of its own (a self-signed server), which is the common case for
// "certificates" on the client side.
func BenchmarkGetTLSConfigCustomCA(b *testing.B) {
	ca, _ := cert.MustGenerate(nil, cert.Authority(true), cert.KeyUsage(x509.KeyUsageCertSign))
	verify := ParseCertificate(ca)
	verify.Usage = Certificate_AUTHORITY_VERIFY
	verify.OneTimeLoading = true
	c := &Config{
		Certificate:  []*Certificate{verify},
		CipherSuites: "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256:TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
	}
	dest := net.TCPDestination(net.DomainAddress("example.com"), 443)
	b.ReportAllocs()
	for b.Loop() {
		_ = c.GetTLSConfig(WithDestination(dest))
	}
}
