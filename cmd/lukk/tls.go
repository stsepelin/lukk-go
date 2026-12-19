package main

import (
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"os"
)

// listenerTLS affects only the standalone listener. Hosted applications and
// outgoing connections (including SMTP) keep their own transport policies.
func listenerTLS() (*tls.Config, error) {
	certFile := os.Getenv("LUKK_TLS_CERT_FILE")
	keyFile := os.Getenv("LUKK_TLS_KEY_FILE")
	mode := os.Getenv("LUKK_TLS_MODE")
	if certFile == "" && keyFile == "" && mode == "" {
		return nil, nil
	}
	if certFile == "" || keyFile == "" {
		return nil, errors.New("TLS requires both LUKK_TLS_CERT_FILE and LUKK_TLS_KEY_FILE")
	}

	cfg := &tls.Config{MinVersion: tls.VersionTLS13}
	switch mode {
	case "", "prefer-hybrid":
		// Inherit Go's evolving TLS 1.3 group preferences.
	case "require-hybrid":
		// Permit only hybrid groups, including on resumed connections.
		cfg.CurvePreferences = []tls.CurveID{
			tls.X25519MLKEM768, tls.SecP256r1MLKEM768, tls.SecP384r1MLKEM1024,
		}
	default:
		return nil, errors.New("LUKK_TLS_MODE must be prefer-hybrid or require-hybrid")
	}
	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return nil, errors.New("cannot load matching PEM files from LUKK_TLS_CERT_FILE and LUKK_TLS_KEY_FILE")
	}
	cfg.Certificates = []tls.Certificate{cert}
	return cfg, nil
}

func serveHTTP(srv *http.Server, listener net.Listener) error {
	if srv.TLSConfig != nil {
		return srv.ServeTLS(listener, "", "")
	}
	return srv.Serve(listener)
}
