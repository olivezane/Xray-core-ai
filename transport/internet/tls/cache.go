package tls

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"io"
	"os"
	"runtime"
	"sync"
	"unsafe"
	"weak"

	"github.com/xtls/xray-core/common/errors"
)

// GetTLSConfig runs on every dial of a client, so what it derives from a Config
// that does not change between dials is built once and shared: the root pool,
// the cipher suite names and the master key log.

// rootPoolEntry is a root pool and the certificate bytes it was built from.
// A certificate reloaded from its file is a new slice, so comparing the slices
// by address finds a reload without hashing anything.
type rootPoolEntry struct {
	certs []certIdentity
	pool  *x509.CertPool
	err   error
}

type certIdentity struct {
	data *byte
	n    int
}

func (e *rootPoolEntry) builtFrom(certs []*Certificate) bool {
	if len(e.certs) != len(certs) {
		return false
	}
	for i, c := range certs {
		if e.certs[i] != (certIdentity{unsafe.SliceData(c.Certificate), len(c.Certificate)}) {
			return false
		}
	}
	return true
}

// rootPools holds the root pool GetTLSConfig last built for each Config,
// keyed weakly so that the cache does not keep a Config alive: the entry of a
// Config is removed once the Config is collected. Config is a protobuf
// message, so the pool is kept here instead of on it.
var rootPools sync.Map // weak.Pointer[Config] -> *rootPoolEntry

// rootCAs returns the pool that verifies the peer: getCertPool's, built again
// only when a certificate of the config has changed. The pool is shared by
// every tls.Config made from c, which only ever read it.
func (c *Config) rootCAs() (*x509.CertPool, error) {
	if c == nil {
		return loadCA(false), nil
	}
	key := weak.Make(c)
	if v, ok := rootPools.Load(key); ok {
		if e := v.(*rootPoolEntry); e.builtFrom(c.Certificate) {
			return e.pool, e.err
		}
	}
	e := &rootPoolEntry{certs: make([]certIdentity, len(c.Certificate))}
	for i, cert := range c.Certificate {
		e.certs[i] = certIdentity{unsafe.SliceData(cert.Certificate), len(cert.Certificate)}
	}
	e.pool, e.err = c.getCertPool()
	// Two dials racing here both build a pool; either one is right to keep.
	if _, loaded := rootPools.Swap(key, e); !loaded {
		runtime.AddCleanup(c, func(key weak.Pointer[Config]) { rootPools.Delete(key) }, key)
	}
	return e.pool, e.err
}

// cipherSuiteIDs maps the names crypto/tls gives its cipher suites, secure or
// not, to their IDs.
var cipherSuiteIDs = sync.OnceValue(func() map[string]uint16 {
	id := make(map[string]uint16)
	for _, s := range tls.CipherSuites() {
		id[s.Name] = s.ID
	}
	for _, s := range tls.InsecureCipherSuites() {
		id[s.Name] = s.ID
	}
	return id
})

var (
	keyLogsMu sync.Mutex
	keyLogs   = map[string]io.Writer{}
)

// KeyLogWriter returns the writer of the master key log at path, or nil when
// path is empty or "none" or the file cannot be opened. Each file is opened
// once and shared, so that a client does not leave a file open per connection;
// crypto/tls serializes the writes of every connection into it.
func KeyLogWriter(path string) io.Writer {
	if path == "" || path == "none" {
		return nil
	}
	keyLogsMu.Lock()
	defer keyLogsMu.Unlock()
	if w, ok := keyLogs[path]; ok {
		return w
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR|os.O_APPEND, 0o600)
	if err != nil {
		// Not remembered, so that the next connection tries again. A nil
		// *os.File must not become a non-nil io.Writer: writing to it fails
		// every handshake.
		errors.LogErrorInner(context.Background(), err, "failed to open ", path, " as master key log")
		return nil
	}
	keyLogs[path] = f
	return f
}
