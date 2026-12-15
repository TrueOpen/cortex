package auditmat

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// KeyServiceTLS is the TLS identity of the AuditKeyService: the certificate it
// serves and the SHA-256 of its leaf (DER) that the Worker signs into every
// upload confirmation, so a Task Builder pins it when it fetches a key back.
type KeyServiceTLS struct {
	Certificate tls.Certificate
	LeafSHA256  [32]byte
}

// keyServiceTLSDir holds the self-signed identity inside the key directory
// (ramfs): it lives exactly as long as the keys it protects. The name is not
// a task directory, so the key store never lists or counts it.
const keyServiceTLSDir = ".tls"

// selfSignedValidity is long on purpose: the certificate is pinned by hash,
// not checked against a CA, and it is regenerated whenever the ramfs is lost.
const selfSignedValidity = 10 * 365 * 24 * time.Hour

// ParseKeyServiceEndpoint checks that the endpoint is an https URL with a host
// and returns the host name (without port).
func ParseKeyServiceEndpoint(endpoint string) (string, error) {
	u, err := url.Parse(strings.TrimSpace(endpoint))
	if err != nil {
		return "", fmt.Errorf("key service endpoint: %w", err)
	}
	if u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return "", fmt.Errorf("key service endpoint %q must be an https URL with a host and nothing after the path", endpoint)
	}
	return u.Hostname(), nil
}

// LoadKeyServiceTLS returns the key service's TLS identity. With certFile and
// keyFile it loads the operator's certificate. Otherwise it uses the
// self-signed certificate kept (0600, in a 0700 directory) in the key
// directory, creating one for the endpoint's host when none exists or the one
// there does not name that host.
func LoadKeyServiceTLS(keyDir, endpoint, certFile, keyFile string) (KeyServiceTLS, error) {
	host, err := ParseKeyServiceEndpoint(endpoint)
	if err != nil {
		return KeyServiceTLS{}, err
	}
	if certFile != "" || keyFile != "" {
		if certFile == "" || keyFile == "" {
			return KeyServiceTLS{}, errors.New("key service TLS needs both the certificate and the key file")
		}
		cert, err := tls.LoadX509KeyPair(certFile, keyFile)
		if err != nil {
			return KeyServiceTLS{}, fmt.Errorf("key service TLS: %w", err)
		}
		return keyServiceTLS(cert)
	}
	dir := filepath.Join(keyDir, keyServiceTLSDir)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return KeyServiceTLS{}, err
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		return KeyServiceTLS{}, err
	}
	certPath, keyPath := filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
	if cert, err := tls.LoadX509KeyPair(certPath, keyPath); err == nil {
		if leaf, err := x509.ParseCertificate(cert.Certificate[0]); err == nil && leaf.VerifyHostname(host) == nil &&
			time.Now().Before(leaf.NotAfter) {
			return keyServiceTLS(cert)
		}
	}
	certPEM, keyPEM, err := selfSigned(host)
	if err != nil {
		return KeyServiceTLS{}, err
	}
	if err := writeReplace(keyPath, keyPEM); err != nil {
		return KeyServiceTLS{}, err
	}
	if err := writeReplace(certPath, certPEM); err != nil {
		return KeyServiceTLS{}, err
	}
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return KeyServiceTLS{}, err
	}
	return keyServiceTLS(cert)
}

func keyServiceTLS(cert tls.Certificate) (KeyServiceTLS, error) {
	if len(cert.Certificate) == 0 {
		return KeyServiceTLS{}, errors.New("key service TLS certificate is empty")
	}
	return KeyServiceTLS{Certificate: cert, LeafSHA256: sha256.Sum256(cert.Certificate[0])}, nil
}

func selfSigned(host string) (certPEM, keyPEM []byte, err error) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		return nil, nil, err
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: host},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(selfSignedValidity),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	if ip := net.ParseIP(host); ip != nil {
		tmpl.IPAddresses = []net.IP{ip}
	} else {
		tmpl.DNSNames = []string{host}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		return nil, nil, err
	}
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		return nil, nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), nil
}
