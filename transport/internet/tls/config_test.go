package tls_test

import (
	gotls "crypto/tls"
	"crypto/x509"
	"path/filepath"
	"slices"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/protocol/tls/cert"
	. "github.com/xtls/xray-core/transport/internet/tls"
)

func TestCertificateIssuing(t *testing.T) {
	ct, _ := cert.MustGenerate(nil, cert.Authority(true), cert.KeyUsage(x509.KeyUsageCertSign))
	certificate := ParseCertificate(ct)
	certificate.Usage = Certificate_AUTHORITY_ISSUE

	c := &Config{
		Certificate: []*Certificate{
			certificate,
		},
	}

	tlsConfig := c.GetTLSConfig()
	xrayCert, err := tlsConfig.GetCertificate(&gotls.ClientHelloInfo{
		ServerName: "www.example.com",
	})
	common.Must(err)

	x509Cert, err := x509.ParseCertificate(xrayCert.Certificate[0])
	common.Must(err)
	if !x509Cert.NotAfter.After(time.Now()) {
		t.Error("NotAfter: ", x509Cert.NotAfter)
	}
}

func TestExpiredCertificate(t *testing.T) {
	caCert, _ := cert.MustGenerate(nil, cert.Authority(true), cert.KeyUsage(x509.KeyUsageCertSign))
	expiredCert, _ := cert.MustGenerate(caCert, cert.NotAfter(time.Now().Add(time.Minute*-2)), cert.CommonName("www.example.com"), cert.DNSNames("www.example.com"))

	certificate := ParseCertificate(caCert)
	certificate.Usage = Certificate_AUTHORITY_ISSUE

	certificate2 := ParseCertificate(expiredCert)

	c := &Config{
		Certificate: []*Certificate{
			certificate,
			certificate2,
		},
	}

	tlsConfig := c.GetTLSConfig()
	xrayCert, err := tlsConfig.GetCertificate(&gotls.ClientHelloInfo{
		ServerName: "www.example.com",
	})
	common.Must(err)

	x509Cert, err := x509.ParseCertificate(xrayCert.Certificate[0])
	common.Must(err)
	if !x509Cert.NotAfter.After(time.Now()) {
		t.Error("NotAfter: ", x509Cert.NotAfter)
	}
}

func TestInsecureCertificates(t *testing.T) {
	c := &Config{}

	tlsConfig := c.GetTLSConfig()
	if len(tlsConfig.CipherSuites) > 0 {
		t.Fatal("Unexpected tls cipher suites list: ", tlsConfig.CipherSuites)
	}
}

func BenchmarkCertificateIssuing(b *testing.B) {
	ct, _ := cert.MustGenerate(nil, cert.Authority(true), cert.KeyUsage(x509.KeyUsageCertSign))
	certificate := ParseCertificate(ct)
	certificate.Usage = Certificate_AUTHORITY_ISSUE

	c := &Config{
		Certificate: []*Certificate{
			certificate,
		},
	}

	tlsConfig := c.GetTLSConfig()

	// A new name each time, so that each GetCertificate issues one.
	i := 0
	for b.Loop() {
		i++
		_, _ = tlsConfig.GetCertificate(&gotls.ClientHelloInfo{
			ServerName: "www" + strconv.Itoa(i) + ".example.com",
		})
	}
}

// TestCertificateIssuingOnce checks that concurrent handshakes for one name get
// one certificate between them, and that later ones reuse it.
func TestCertificateIssuingOnce(t *testing.T) {
	ct, _ := cert.MustGenerate(nil, cert.Authority(true), cert.KeyUsage(x509.KeyUsageCertSign))
	certificate := ParseCertificate(ct)
	certificate.Usage = Certificate_AUTHORITY_ISSUE
	certificate.OneTimeLoading = true
	tlsConfig := (&Config{Certificate: []*Certificate{certificate}}).GetTLSConfig()

	const n = 16
	got := make([]*gotls.Certificate, n)
	var wg sync.WaitGroup
	for i := range n {
		wg.Go(func() {
			c, err := tlsConfig.GetCertificate(&gotls.ClientHelloInfo{ServerName: "www.example.com"})
			if err != nil {
				t.Error(err)
			}
			got[i] = c
		})
	}
	wg.Wait()
	for i := range got {
		if got[i] != got[0] {
			t.Fatalf("handshake %d got a certificate of its own", i)
		}
	}
	other, err := tlsConfig.GetCertificate(&gotls.ClientHelloInfo{ServerName: "other.example.com"})
	common.Must(err)
	if other == got[0] {
		t.Fatal("another name got the same certificate")
	}
}

// TestKeyLogWriterUnopenable checks that a key log that cannot be opened is no
// writer at all, rather than a nil *os.File that fails every handshake.
func TestKeyLogWriterUnopenable(t *testing.T) {
	for _, path := range []string{"", "none", filepath.Join(t.TempDir(), "missing", "keys.log")} {
		if w := KeyLogWriter(path); w != nil {
			t.Fatalf("KeyLogWriter(%q) = %#v, want nil", path, w)
		}
	}
	if w := (&Config{MasterKeyLog: filepath.Join(t.TempDir(), "missing", "keys.log")}).GetTLSConfig().KeyLogWriter; w != nil {
		t.Fatalf("KeyLogWriter = %#v, want nil", w)
	}
}

// TestRootCAsReused checks that the root pool is built once per config and
// again when a certificate of it is reloaded.
func TestRootCAsReused(t *testing.T) {
	ca, _ := cert.MustGenerate(nil, cert.Authority(true), cert.KeyUsage(x509.KeyUsageCertSign))
	verify := ParseCertificate(ca)
	verify.Usage = Certificate_AUTHORITY_VERIFY
	verify.OneTimeLoading = true
	c := &Config{Certificate: []*Certificate{verify}}

	first := c.GetTLSConfig().RootCAs
	if first == nil || c.GetTLSConfig().RootCAs != first {
		t.Fatal("the root pool was built again for an unchanged config")
	}
	verify.Certificate = slices.Clone(verify.Certificate) // as a reload from its file does
	if c.GetTLSConfig().RootCAs == first {
		t.Fatal("the root pool was not rebuilt after a certificate changed")
	}
}
