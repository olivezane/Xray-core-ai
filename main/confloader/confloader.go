// Package confloader is kept for compatibility. Config sources are read by
// github.com/xtls/xray-core/infra/conf/source, under a policy the caller
// sets with source.SetDefaultPolicy.
package confloader

import (
	"io"

	"github.com/xtls/xray-core/infra/conf/source"
)

// LoadConfig reads from a path, URL, or stdin under the default source policy.
//
// Deprecated: use source.Open.
func LoadConfig(file string) (io.Reader, error) {
	return source.Open(file)
}

// ConfigLoader is LoadConfig.
//
// Deprecated: use source.Open.
func ConfigLoader(arg string) (io.Reader, error) {
	return source.Open(arg)
}

// FetchHTTPContent issues an HTTP GET against an HTTP(S) URL or a Unix socket
// HTTP endpoint.
//
// Deprecated: use source.FetchHTTPContent.
func FetchHTTPContent(target string) ([]byte, error) {
	return source.FetchHTTPContent(target)
}
