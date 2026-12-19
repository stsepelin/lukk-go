package main

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func testListenerKeyPair(t *testing.T) (string, string, *x509.CertPool) {
	t.Helper()
	fixture := httptest.NewTLSServer(http.NotFoundHandler())
	defer fixture.Close()
	roots := x509.NewCertPool()
	roots.AddCert(fixture.Certificate())
	key, err := x509.MarshalPKCS8PrivateKey(fixture.TLS.Certificates[0].PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	write := func(name, kind string, data []byte) string {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: data}), 0600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	return write("cert.pem", "CERTIFICATE", fixture.Certificate().Raw), write("key.pem", "PRIVATE KEY", key), roots
}

func TestListenerTLSSettings(t *testing.T) {
	cert, key, _ := testListenerKeyPair(t)
	for _, tc := range []struct {
		name, mode, certificate, key string
	}{
		{"missing pair", "require-hybrid", "", ""},
		{"missing cert", "", "", key},
		{"missing key", "", cert, ""},
		{"unknown policy", "disabled", cert, key},
		{"invalid key", "prefer-hybrid", cert, cert},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("LUKK_TLS_MODE", tc.mode)
			t.Setenv("LUKK_TLS_CERT_FILE", tc.certificate)
			t.Setenv("LUKK_TLS_KEY_FILE", tc.key)
			if cfg, err := listenerTLS(); err == nil || cfg != nil {
				t.Fatal("invalid TLS settings must fail startup")
			} else if (tc.key == "" || tc.certificate == "") && err.Error() != "TLS requires both LUKK_TLS_CERT_FILE and LUKK_TLS_KEY_FILE" {
				t.Fatal("missing certificate or key should fail before loading files", err)
			}
		})
	}
	t.Setenv("LUKK_TLS_MODE", "")
	t.Setenv("LUKK_TLS_CERT_FILE", "")
	t.Setenv("LUKK_TLS_KEY_FILE", "")
	if cfg, err := listenerTLS(); err != nil || cfg != nil {
		t.Fatal("local HTTP should be unchanged", err)
	}
}

func TestListenerTLSHandshake(t *testing.T) {
	cert, key, roots := testListenerKeyPair(t)
	t.Setenv("LUKK_TLS_CERT_FILE", cert)
	t.Setenv("LUKK_TLS_KEY_FILE", key)
	for _, mode := range []string{"", "prefer-hybrid", "require-hybrid"} {
		t.Run("mode="+mode, func(t *testing.T) {
			t.Setenv("LUKK_TLS_MODE", mode)
			config, err := listenerTLS()
			if err != nil {
				t.Fatal(err)
			}
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			srv := &http.Server{
				Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
					w.WriteHeader(http.StatusNoContent)
				}),
				TLSConfig: config,
				ErrorLog:  log.New(io.Discard, "", 0),
			}
			done := make(chan error, 1)
			go func() { done <- serveHTTP(srv, ln) }()
			defer func() {
				srv.Close()
				if err := <-done; !errors.Is(err, http.ErrServerClosed) {
					t.Error(err)
				}
			}()
			for _, tc := range []struct {
				name   string
				groups []tls.CurveID
				want   tls.CurveID
				legacy bool
			}{
				{"defaults", nil, tls.X25519MLKEM768, false},
				{"P256 hybrid", []tls.CurveID{tls.SecP256r1MLKEM768}, tls.SecP256r1MLKEM768, false},
				{"P384 hybrid", []tls.CurveID{tls.SecP384r1MLKEM1024}, tls.SecP384r1MLKEM1024, false},
				{"classical", []tls.CurveID{tls.CurveP384}, tls.CurveP384, false},
				{"TLS 1.2", []tls.CurveID{tls.CurveP384}, 0, true},
			} {
				t.Run(tc.name, func(t *testing.T) {
					clientTLS := &tls.Config{
						RootCAs: roots, MinVersion: tls.VersionTLS12, CurvePreferences: tc.groups,
						ClientSessionCache: tls.NewLRUClientSessionCache(1),
					}
					if tc.legacy {
						clientTLS.MaxVersion = tls.VersionTLS12
					}
					client := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{
						TLSClientConfig: clientTLS, DisableKeepAlives: true,
					}}
					for _, resumed := range []bool{false, true} {
						res, err := client.Get("https://" + ln.Addr().String())
						if tc.legacy || (mode == "require-hybrid" && tc.want == tls.CurveP384) {
							if err == nil {
								res.Body.Close()
								t.Fatal("handshake should have failed")
							}
							return
						}
						if err != nil {
							t.Fatal(err)
						}
						res.Body.Close()
						if res.StatusCode != http.StatusNoContent || res.TLS.Version != tls.VersionTLS13 || res.TLS.CurveID != tc.want || res.TLS.DidResume != resumed {
							t.Fatalf("status %d, TLS %x, group %s, resumed %t", res.StatusCode, res.TLS.Version, res.TLS.CurveID, res.TLS.DidResume)
						}
					}
				})
			}
		})
	}
}
