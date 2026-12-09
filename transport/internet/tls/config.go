package tls

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"math"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/ocsp"
	"github.com/xtls/xray-core/common/platform/filesystem"
	"github.com/xtls/xray-core/common/protocol/tls/cert"
	"github.com/xtls/xray-core/transport/internet"
	"golang.org/x/crypto/x509roots/fallback/bundle"
)

var globalSessionCache = tls.NewLRUClientSessionCache(128)

// ParseCertificate converts a cert.Certificate to Certificate.
func ParseCertificate(c *cert.Certificate) *Certificate {
	if c != nil {
		certPEM, keyPEM := c.ToPEM()
		return &Certificate{
			Certificate: certPEM,
			Key:         keyPEM,
		}
	}
	return nil
}

func (c *Config) loadSelfCertPool() (*x509.CertPool, error) {
	root := x509.NewCertPool()
	for _, cert := range c.Certificate {
		if !root.AppendCertsFromPEM(cert.Certificate) {
			return nil, errors.New("failed to append cert")
		}
	}
	return root, nil
}

// BuildCertificates builds the TLS certificates of the config that are used
// for encipherment, as they are now.
func (c *Config) BuildCertificates() []*tls.Certificate {
	slots := c.buildCertificates()
	certs := make([]*tls.Certificate, len(slots))
	for i, s := range slots {
		certs[i] = s.Load()
	}
	return certs
}

// buildCertificates builds the certificates used for encipherment, each in a
// slot that a reload from its files or a new OCSP staple replaces. A
// certificate is never changed once stored, since a handshake may be using it.
func (c *Config) buildCertificates() []*atomic.Pointer[tls.Certificate] {
	certs := make([]*atomic.Pointer[tls.Certificate], 0, len(c.Certificate))
	for _, entry := range c.Certificate {
		if entry.Usage != Certificate_ENCIPHERMENT {
			continue
		}
		getX509KeyPair := func() *tls.Certificate {
			keyPair, err := tls.X509KeyPair(entry.Certificate, entry.Key)
			if err != nil {
				errors.LogWarningInner(context.Background(), err, "ignoring invalid X509 key pair")
				return nil
			}
			keyPair.Leaf, err = x509.ParseCertificate(keyPair.Certificate[0])
			if err != nil {
				errors.LogWarningInner(context.Background(), err, "ignoring invalid certificate")
				return nil
			}
			return &keyPair
		}
		keyPair := getX509KeyPair()
		if keyPair == nil {
			continue
		}
		slot := new(atomic.Pointer[tls.Certificate])
		slot.Store(keyPair)
		certs = append(certs, slot)
		setupOcspTicker(entry, func(isReloaded, isOcspstapling bool) {
			cert := slot.Load()
			if isReloaded {
				if cert = getX509KeyPair(); cert == nil {
					return
				}
			}
			if isOcspstapling {
				ctx, cancel := context.WithTimeout(context.Background(), ocspTimeout)
				newOCSPData, err := ocsp.GetOCSPForCert(ctx, cert.Certificate)
				cancel()
				if err != nil {
					errors.LogWarningInner(context.Background(), err, "ignoring invalid OCSP")
				} else if !bytes.Equal(newOCSPData, cert.OCSPStaple) {
					stapled := *cert
					stapled.OCSPStaple = newOCSPData
					cert = &stapled
				}
			}
			slot.Store(cert)
		})
	}
	return certs
}

// ocspTimeout bounds one OCSP refresh: two requests to the CA, from a ticker
// callback that runs on a goroutine nobody waits for.
const ocspTimeout = 30 * time.Second

func setupOcspTicker(entry *Certificate, callback func(isReloaded, isOcspstapling bool)) {
	go func() {
		if entry.OneTimeLoading {
			return
		}
		var isOcspstapling bool
		hotReloadCertInterval := uint64(3600)
		if entry.OcspStapling != 0 {
			hotReloadCertInterval = entry.OcspStapling
			isOcspstapling = true
		}
		t := time.NewTicker(time.Duration(hotReloadCertInterval) * time.Second)
		for {
			var isReloaded bool
			if entry.CertificatePath != "" && entry.KeyPath != "" {
				newCert, err := filesystem.ReadCert(entry.CertificatePath)
				if err != nil {
					errors.LogErrorInner(context.Background(), err, "failed to parse certificate")
					return
				}
				newKey, err := filesystem.ReadCert(entry.KeyPath)
				if err != nil {
					errors.LogErrorInner(context.Background(), err, "failed to parse key")
					return
				}
				if string(newCert) != string(entry.Certificate) || string(newKey) != string(entry.Key) {
					entry.Certificate = newCert
					entry.Key = newKey
					isReloaded = true
				}
			}
			callback(isReloaded, isOcspstapling)
			<-t.C
		}
	}()
}

// expiresSoon says whether c expires within two minutes. A certificate without
// a parsed Leaf is trusted to be valid. It only reads c, so that any number of
// handshakes can ask at once.
func expiresSoon(c *tls.Certificate) bool {
	return c.Leaf != nil && c.Leaf.NotAfter.Before(time.Now().Add(2*time.Minute))
}

func issueCertificate(rawCA *Certificate, domain string) (*tls.Certificate, error) {
	parent, err := cert.ParseCertificate(rawCA.Certificate, rawCA.Key)
	if err != nil {
		return nil, errors.New("failed to parse raw certificate").Base(err)
	}
	newCert, err := cert.Generate(parent, cert.CommonName(domain), cert.DNSNames(domain))
	if err != nil {
		return nil, errors.New("failed to generate new certificate for ", domain).Base(err)
	}
	newCertPEM, newKeyPEM := newCert.ToPEM()
	if rawCA.BuildChain {
		newCertPEM = bytes.Join([][]byte{newCertPEM, rawCA.Certificate}, []byte("\n"))
	}
	cert, err := tls.X509KeyPair(newCertPEM, newKeyPEM)
	return &cert, err
}

func (c *Config) getCustomCA() []*Certificate {
	certs := make([]*Certificate, 0, len(c.Certificate))
	for _, certificate := range c.Certificate {
		if certificate.Usage == Certificate_AUTHORITY_ISSUE {
			certs = append(certs, certificate)
			setupOcspTicker(certificate, func(isReloaded, isOcspstapling bool) {})
		}
	}
	return certs
}

// getGetCertificateFunc issues a certificate for each server name from the
// first CA in ca that can, and serves it until it is about to expire.
//
// Issued certificates are kept by server name. Looking one up takes a read
// lock only; issuing takes a lock of its own, so that handshakes for names that
// already have a certificate never wait behind one being issued, and so that
// concurrent handshakes for a new name get one certificate between them.
func getGetCertificateFunc(ca []*Certificate) func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
	var (
		mu      sync.RWMutex
		issued  = map[string]*tls.Certificate{}
		issueMu sync.Mutex
	)
	lookup := func(domain string) *tls.Certificate {
		mu.RLock()
		defer mu.RUnlock()
		if c := issued[domain]; c != nil && !expiresSoon(c) {
			return c
		}
		return nil
	}

	return func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
		domain := hello.ServerName
		if c := lookup(domain); c != nil {
			return c, nil
		}

		issueMu.Lock()
		defer issueMu.Unlock()
		if c := lookup(domain); c != nil {
			return c, nil // issued while this handshake waited
		}

		mu.Lock()
		if old := issued[domain]; old != nil {
			delete(issued, domain)
			if old.Leaf != nil {
				errors.LogInfo(context.Background(), "old certificate for ", domain, " (expire on ", old.Leaf.NotAfter.Format(time.RFC3339), ") discarded")
			}
		}
		mu.Unlock()

		for _, rawCert := range ca {
			if rawCert.Usage != Certificate_AUTHORITY_ISSUE {
				continue
			}
			newCert, err := issueCertificate(rawCert, domain)
			if err != nil {
				errors.LogInfoInner(context.Background(), err, "failed to issue new certificate for ", domain)
				continue
			}
			if parsed, err := x509.ParseCertificate(newCert.Certificate[0]); err == nil {
				newCert.Leaf = parsed
				errors.LogInfo(context.Background(), "new certificate for ", domain, " (expire on ", parsed.NotAfter.Format(time.RFC3339), ") issued")
			} else {
				errors.LogInfoInner(context.Background(), err, "failed to parse new certificate for ", domain)
			}
			mu.Lock()
			issued[domain] = newCert
			mu.Unlock()
			return newCert, nil
		}
		return nil, errors.New("failed to create a new certificate for ", domain)
	}
}

func getNewGetCertificateFunc(certs []*atomic.Pointer[tls.Certificate], rejectUnknownSNI bool) func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
	return func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
		if len(certs) == 0 {
			return nil, errNoCertificates
		}
		sni := strings.ToLower(hello.ServerName)
		if !rejectUnknownSNI && (len(certs) == 1 || sni == "") {
			return certs[0].Load(), nil
		}
		gsni := "*"
		if index := strings.IndexByte(sni, '.'); index != -1 {
			gsni += sni[index:]
		}
		for _, slot := range certs {
			keyPair := slot.Load()
			if keyPair.Leaf.Subject.CommonName == sni || keyPair.Leaf.Subject.CommonName == gsni {
				return keyPair, nil
			}
			for _, name := range keyPair.Leaf.DNSNames {
				if name == sni || name == gsni {
					return keyPair, nil
				}
			}
		}
		if rejectUnknownSNI {
			return nil, errNoCertificates
		}
		return certs[0].Load(), nil
	}
}

func (c *Config) parseServerName() string {
	if IsFromMitm(c.ServerName) {
		return ""
	}
	return c.ServerName
}

func (r *RandCarrier) verifyPeerCert(rawCerts [][]byte, verifiedChains [][]*x509.Certificate) (err error) {
	// extract x509 certificates from rawCerts (verifiedChains will be nil if InsecureSkipVerify is true)
	certs := make([]*x509.Certificate, len(rawCerts))
	for i, asn1Data := range rawCerts {
		certs[i], _ = x509.ParseCertificate(asn1Data)
	}
	if len(certs) == 0 {
		return errors.New("unexpected certs")
	}

	// directly return success if pinned cert is leaf
	// or replace RootCAs if pinned cert is CA (and can be used in VerifyPeerCertByName)
	CAs := r.RootCAs
	var verifyResult verifyResult
	var verifiedCert *x509.Certificate
	if r.PinnedPeerCertSha256 != nil {
		verifyResult, verifiedCert = verifyChain(certs, r.PinnedPeerCertSha256)
		switch verifyResult {
		case certNotFound:
			return errors.New("peer cert is unrecognized (against pinnedPeerCertSha256)")
		case foundLeaf:
			return nil
		case foundCA:
			CAs = x509.NewCertPool()
			CAs.AddCert(verifiedCert)
		default:
			panic("impossible pinnedPeerCertSha256 verify result")
		}
	}

	if r.VerifyPeerCertByName != nil { // RAW's Dial() may make it empty but not nil
		opts := x509.VerifyOptions{
			Roots:         CAs,
			CurrentTime:   time.Now(),
			Intermediates: x509.NewCertPool(),
		}
		for _, cert := range certs[1:] {
			opts.Intermediates.AddCert(cert)
		}
		for _, opts.DNSName = range r.VerifyPeerCertByName {
			if _, err := certs[0].Verify(opts); err == nil {
				return nil
			}
		}
		if verifyResult == foundCA {
			_ = errors.New("peer cert is invalid (against pinned CA and verifyPeerCertByName)")
		}
		return errors.New("peer cert is invalid (against root CAs and verifyPeerCertByName)")
	}

	if verifyResult == foundCA { // if found CA, we need to verify here
		if len(r.Config.ServerName) == 0 {
			return errors.New("Pinning CA needs a valid ServerName")
		}
		opts := x509.VerifyOptions{
			Roots:         CAs,
			CurrentTime:   time.Now(),
			Intermediates: x509.NewCertPool(),
			DNSName:       r.Config.ServerName,
		}
		for _, cert := range certs[1:] {
			opts.Intermediates.AddCert(cert)
		}
		if _, err := certs[0].Verify(opts); err == nil {
			return nil
		}
		return errors.New("peer cert is invalid (against pinned CA and serverName)")
	}

	return nil // r.PinnedPeerCertSha256==nil && r.verifyPeerCertByName==nil
}

type RandCarrier struct {
	Config               *tls.Config
	RootCAs              *x509.CertPool
	VerifyPeerCertByName []string
	PinnedPeerCertSha256 [][]byte
}

func (r *RandCarrier) Read(p []byte) (n int, err error) {
	return rand.Read(p)
}

// GetTLSConfig converts this Config into tls.Config.
func (c *Config) GetTLSConfig(opts ...Option) *tls.Config {
	root, err := c.rootCAs()
	if err != nil {
		errors.LogErrorInner(context.Background(), err, "failed to load system root certificate")
	}

	if c == nil {
		return &tls.Config{
			ClientSessionCache:     globalSessionCache,
			RootCAs:                root,
			SessionTicketsDisabled: true,
		}
	}

	randCarrier := &RandCarrier{
		RootCAs:              root,
		VerifyPeerCertByName: slices.Clone(c.VerifyPeerCertByName),
		PinnedPeerCertSha256: c.PinnedPeerCertSha256,
	}
	config := &tls.Config{
		Rand:                   randCarrier, //nolint:staticcheck // SA1019: Rand carries RandCarrier (verification state), not randomness
		ClientSessionCache:     globalSessionCache,
		RootCAs:                root,
		NextProtos:             slices.Clone(c.NextProtocol),
		SessionTicketsDisabled: !c.EnableSessionResumption,
		VerifyPeerCertificate:  randCarrier.verifyPeerCert,
	}
	randCarrier.Config = config
	if len(c.VerifyPeerCertByName) > 0 {
		config.InsecureSkipVerify = true
	} else {
		randCarrier.VerifyPeerCertByName = nil
	}
	if len(c.PinnedPeerCertSha256) > 0 {
		config.InsecureSkipVerify = true
	} else {
		randCarrier.PinnedPeerCertSha256 = nil
	}

	for _, opt := range opts {
		opt(config)
	}

	caCerts := c.getCustomCA()
	if len(caCerts) > 0 {
		config.GetCertificate = getGetCertificateFunc(caCerts)
	} else {
		config.GetCertificate = getNewGetCertificateFunc(c.buildCertificates(), c.RejectUnknownSni)
	}

	if sn := c.parseServerName(); len(sn) > 0 {
		config.ServerName = sn
	}

	if len(c.CurvePreferences) > 0 {
		config.CurvePreferences = ParseCurveName(c.CurvePreferences)
	}

	if len(config.NextProtos) == 0 {
		config.NextProtos = []string{"h2", "http/1.1"}
	}

	switch c.MinVersion {
	case "1.0":
		config.MinVersion = tls.VersionTLS10
	case "1.1":
		config.MinVersion = tls.VersionTLS11
	case "1.2":
		config.MinVersion = tls.VersionTLS12
	case "1.3":
		config.MinVersion = tls.VersionTLS13
	}

	switch c.MaxVersion {
	case "1.0":
		config.MaxVersion = tls.VersionTLS10
	case "1.1":
		config.MaxVersion = tls.VersionTLS11
	case "1.2":
		config.MaxVersion = tls.VersionTLS12
	case "1.3":
		config.MaxVersion = tls.VersionTLS13
	}

	if len(c.CipherSuites) > 0 {
		id := cipherSuiteIDs()
		for n := range strings.SplitSeq(c.CipherSuites, ":") {
			if v, ok := id[strings.TrimSpace(n)]; ok {
				config.CipherSuites = append(config.CipherSuites, v)
			}
		}
	}

	config.KeyLogWriter = KeyLogWriter(c.MasterKeyLog)
	if len(c.EchConfigList) > 0 || len(c.EchServerKeys) > 0 {
		err := ApplyECH(c, config)
		if err != nil {
			errors.LogError(context.Background(), err)
		}
	}

	return config
}

// Option for building TLS config.
type Option func(*tls.Config)

// WithDestination sets the server name in TLS config.
// Due to the incorrect structure of GetTLSConfig(), the config.ServerName will always be empty.
// So the real logic for SNI is:
// set it to dest -> overwrite it with servername(if it's len>0).
func WithDestination(dest net.Destination) Option {
	return func(config *tls.Config) {
		if config.ServerName == "" {
			config.ServerName = dest.Address.String()
		}
	}
}

func WithOverrideName(serverName string) Option {
	return func(config *tls.Config) {
		config.ServerName = serverName
	}
}

// WithNextProto sets the ALPN values in TLS config.
func WithNextProto(protocol ...string) Option {
	return func(config *tls.Config) {
		if len(config.NextProtos) == 0 {
			config.NextProtos = protocol
		}
	}
}

// ConfigFromStreamSettings fetches Config from stream settings. Nil if not found.
func ConfigFromStreamSettings(settings *internet.MemoryStreamConfig) *Config {
	if settings == nil {
		return nil
	}
	config, ok := settings.SecuritySettings.(*Config)
	if !ok {
		return nil
	}
	return config
}

// CurveMap maps the lowercase names crypto/tls gives its curves to their IDs.
// It asks crypto/tls for the name of every possible ID, so that a curve a newer
// Go adds is known without a list here; that is a few milliseconds, once, and a
// plain loop is faster at it than fanning out to goroutines behind one lock.
var CurveMap = sync.OnceValue(func() map[string]tls.CurveID {
	CurveIDs := make(map[string]tls.CurveID)
	for i := range math.MaxUint16 + 1 {
		curveID := tls.CurveID(i)
		if str := curveID.String(); !strings.HasPrefix(str, "CurveID(") {
			CurveIDs[strings.ToLower(str)] = curveID
		}
	}
	return CurveIDs
})

func ParseCurveName(curveNames []string) []tls.CurveID {
	var curveIDs []tls.CurveID
	for _, name := range curveNames {
		if curveID, ok := CurveMap()[strings.ToLower(name)]; ok {
			curveIDs = append(curveIDs, curveID)
		} else {
			errors.LogWarning(context.Background(), "unsupported curve name: "+name)
		}
	}
	return curveIDs
}

func IsFromMitm(str string) bool {
	return strings.ToLower(str) == "frommitm"
}

type verifyResult int

const (
	certNotFound verifyResult = iota
	foundLeaf
	foundCA
)

func verifyChain(certs []*x509.Certificate, pinnedPeerCertSha256 [][]byte) (verifyResult, *x509.Certificate) {
	leafHash := GenerateCertHash(certs[0])
	for _, c := range pinnedPeerCertSha256 {
		if hmac.Equal(leafHash, c) {
			return foundLeaf, nil
		}
	}
	certs = certs[1:] // skip leaf
	for _, cert := range certs {
		certHash := GenerateCertHash(cert)
		for _, c := range pinnedPeerCertSha256 {
			if hmac.Equal(certHash, c) {
				if cert.IsCA {
					return foundCA, cert
				}
			}
		}
	}
	return certNotFound, nil
}

var bundleCertPool = sync.OnceValue(func() *x509.CertPool {
	pool := x509.NewCertPool()
	for r := range bundle.Roots() {
		cert, err := x509.ParseCertificate(r.Certificate)
		if err != nil {
			continue
		}
		if r.Constraint != nil {
			pool.AddCertWithConstraint(cert, r.Constraint)
		} else {
			pool.AddCert(cert)
		}
	}
	return pool
})

var systemCertPool = sync.OnceValue(func() *x509.CertPool {
	pool, err := x509.SystemCertPool()
	if err != nil {
		// use bundle cert pool as fallback
		pool = bundleCertPool()
	}
	return pool
})

// pool should not be modified directly, use CertPool.Clone() if needed.
func loadCA(useSystem bool) *x509.CertPool {
	var pool *x509.CertPool
	if useSystem {
		pool = systemCertPool()
	} else {
		pool = bundleCertPool()
	}
	return pool
}
