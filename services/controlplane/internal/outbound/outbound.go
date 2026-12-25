// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

// Package outbound builds the HTTP transport of the control plane's calls
// to the vendor: the daily contact (ADR-0162), the check for a newer
// release (ADR-0107) and the download of the Enterprise archive. An
// installation that reaches the Internet through a proxy only names it in
// BASTION_OUTBOUND_PROXY, with the proxy's own authority in
// BASTION_OUTBOUND_CA_FILE when it inspects TLS. No other call uses them:
// OpenBao, the storage, the modules and the targets are inside.
package outbound

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net/http"
	"net/url"
)

// Transport goes through proxy (http:// or https://, credentials allowed),
// or through HTTPS_PROXY and NO_PROXY when it is empty. caPEM, when not
// empty, is added to the system's roots.
func Transport(proxy string, caPEM []byte) (*http.Transport, error) {
	t := &http.Transport{Proxy: http.ProxyFromEnvironment, ForceAttemptHTTP2: true,
		TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12}}
	if proxy != "" {
		u, err := url.Parse(proxy)
		// The error never repeats the value: it may hold a password.
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" || (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" {
			return nil, errors.New("an address such as http://proxy.example.com:3128 is needed")
		}
		t.Proxy = http.ProxyURL(u)
	}
	if len(caPEM) > 0 {
		roots, err := x509.SystemCertPool()
		if err != nil {
			roots = x509.NewCertPool()
		}
		if !roots.AppendCertsFromPEM(caPEM) {
			return nil, errors.New("no PEM certificate in the file")
		}
		t.TLSClientConfig.RootCAs = roots
	}
	return t, nil
}
