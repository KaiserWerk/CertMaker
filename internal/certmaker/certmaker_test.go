package certmaker

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"math/big"
	"sync/atomic"
	"testing"
	"time"

	"github.com/KaiserWerk/CertMaker/internal/configuration"
	"github.com/KaiserWerk/CertMaker/internal/entity"
)

var legacyHardcodedSKI = []byte{1, 2, 3, 4, 6}

type seqSerialGenerator struct {
	next atomic.Int64
}

func (g *seqSerialGenerator) Next() (int64, error) {
	return g.next.Add(1), nil
}

func newTestCertMaker() *CertMaker {
	return &CertMaker{
		config: &configuration.AppConfig{
			App: configuration.App{
				ServerHost: "http://localhost:8880",
			},
		},
		serialNumberGenerator: &seqSerialGenerator{},
	}
}

func newTestIssuer(t *testing.T, algo Algo) *entity.Issuer {
	t.Helper()

	var (
		privKey crypto.Signer
		sigAlgo x509.SignatureAlgorithm
		err     error
	)

	switch algo {
	case RSA:
		privKey, err = rsa.GenerateKey(rand.Reader, 2048)
		sigAlgo = x509.SHA256WithRSA
	case ECDSA:
		privKey, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		sigAlgo = x509.ECDSAWithSHA256
	case ED25519:
		_, privKey, err = ed25519.GenerateKey(rand.Reader)
		sigAlgo = x509.PureEd25519
	default:
		t.Fatalf("unsupported test issuer algo: %s", algo)
	}
	if err != nil {
		t.Fatalf("generate issuer key (%s): %v", algo, err)
	}

	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Test CA " + string(algo)},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		SignatureAlgorithm:    sigAlgo,
	}

	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, privKey.Public(), privKey)
	if err != nil {
		t.Fatalf("create issuer cert (%s): %v", algo, err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse issuer cert (%s): %v", algo, err)
	}

	return &entity.Issuer{
		Certificate: cert,
		PrivateKey:  privKey,
	}
}

func expectedRFC5280SKI(t *testing.T, rawSPKI []byte) []byte {
	t.Helper()

	var spki struct {
		Algorithm pkix.AlgorithmIdentifier
		PublicKey asn1.BitString
	}
	rest, err := asn1.Unmarshal(rawSPKI, &spki)
	if err != nil {
		t.Fatalf("unmarshal SubjectPublicKeyInfo: %v", err)
	}
	if len(rest) != 0 {
		t.Fatalf("unexpected trailing SPKI bytes: %d", len(rest))
	}
	sum := sha1.Sum(spki.PublicKey.RightAlign())
	return sum[:]
}

func parsePEMCert(t *testing.T, certPEM []byte) *x509.Certificate {
	t.Helper()

	block, _ := pem.Decode(certPEM)
	if block == nil {
		t.Fatal("failed to decode certificate PEM")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatalf("parse certificate: %v", err)
	}
	return cert
}

func TestSubjectKeyIDFromPublicKey(t *testing.T) {
	if _, err := subjectKeyIDFromPublicKey(nil); err == nil {
		t.Fatal("expected error for nil public key")
	}

	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate ecdsa key: %v", err)
	}
	edPub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate ed25519 key: %v", err)
	}

	ski1, err := subjectKeyIDFromPublicKey(&ecKey.PublicKey)
	if err != nil {
		t.Fatalf("ecdsa ski: %v", err)
	}
	ski2, err := subjectKeyIDFromPublicKey(edPub)
	if err != nil {
		t.Fatalf("ed25519 ski: %v", err)
	}

	if len(ski1) != sha1.Size || len(ski2) != sha1.Size {
		t.Fatalf("expected 20-byte SKIs, got %d and %d", len(ski1), len(ski2))
	}
	if bytes.Equal(ski1, ski2) {
		t.Fatal("distinct public keys produced identical SKIs")
	}
	if bytes.Equal(ski1, legacyHardcodedSKI) || bytes.Equal(ski2, legacyHardcodedSKI) {
		t.Fatal("SKI matched legacy hardcoded byte sequence")
	}
}

func TestCertificateAndPrivateKeyFromSimpleRequest_SKI(t *testing.T) {
	cm := newTestCertMaker()
	req := entity.SimpleRequest{
		Domains:  []string{"example.local"},
		Subject:  entity.Subject{CommonName: "example.local"},
		Validity: 24 * time.Hour,
	}

	for _, algo := range []Algo{ECDSA, ED25519, RSA} {
		t.Run(string(algo), func(t *testing.T) {
			issuer := newTestIssuer(t, algo)

			certPEM1, _, _, err := cm.CertificateAndPrivateKeyFromSimpleRequest(issuer, req)
			if err != nil {
				t.Fatalf("first cert generation failed: %v", err)
			}
			cert1 := parsePEMCert(t, certPEM1)

			want1 := expectedRFC5280SKI(t, cert1.RawSubjectPublicKeyInfo)
			if !bytes.Equal(cert1.SubjectKeyId, want1) {
				t.Fatalf("cert1 SKI = %x, want RFC 5280 SHA-1(subjectPublicKey) = %x", cert1.SubjectKeyId, want1)
			}
			if bytes.Equal(cert1.SubjectKeyId, legacyHardcodedSKI) {
				t.Fatal("cert1 SKI matched legacy hardcoded value")
			}

			// Re-issuing with the exact same SimpleRequest must produce a distinct SKI
			// because a new key pair is generated.
			certPEM2, _, _, err := cm.CertificateAndPrivateKeyFromSimpleRequest(issuer, req)
			if err != nil {
				t.Fatalf("second cert generation failed: %v", err)
			}
			cert2 := parsePEMCert(t, certPEM2)

			want2 := expectedRFC5280SKI(t, cert2.RawSubjectPublicKeyInfo)
			if !bytes.Equal(cert2.SubjectKeyId, want2) {
				t.Fatalf("cert2 SKI = %x, want %x", cert2.SubjectKeyId, want2)
			}
			if bytes.Equal(cert1.SubjectKeyId, cert2.SubjectKeyId) {
				t.Fatalf("two certificates with distinct keys share identical SKI %x", cert1.SubjectKeyId)
			}
		})
	}
}

func TestCertificateFromCSR_SKI(t *testing.T) {
	cm := newTestCertMaker()
	issuer := newTestIssuer(t, ECDSA)

	makeCSR := func(t *testing.T, priv crypto.Signer) *x509.CertificateRequest {
		t.Helper()
		csrDER, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
			Subject:  pkix.Name{CommonName: "csr.example.local"},
			DNSNames: []string{"csr.example.local"},
		}, priv)
		if err != nil {
			t.Fatalf("create CSR: %v", err)
		}
		csr, err := x509.ParseCertificateRequest(csrDER)
		if err != nil {
			t.Fatalf("parse CSR: %v", err)
		}
		return csr
	}

	key1, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key1: %v", err)
	}
	key2, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key2: %v", err)
	}

	der1, _, err := cm.CertificateFromCSR(issuer, makeCSR(t, key1), 24*time.Hour)
	if err != nil {
		t.Fatalf("CertificateFromCSR(key1): %v", err)
	}
	cert1, err := x509.ParseCertificate(der1)
	if err != nil {
		t.Fatalf("parse cert1: %v", err)
	}

	der2, _, err := cm.CertificateFromCSR(issuer, makeCSR(t, key2), 24*time.Hour)
	if err != nil {
		t.Fatalf("CertificateFromCSR(key2): %v", err)
	}
	cert2, err := x509.ParseCertificate(der2)
	if err != nil {
		t.Fatalf("parse cert2: %v", err)
	}

	want1 := expectedRFC5280SKI(t, cert1.RawSubjectPublicKeyInfo)
	want2 := expectedRFC5280SKI(t, cert2.RawSubjectPublicKeyInfo)

	if !bytes.Equal(cert1.SubjectKeyId, want1) {
		t.Fatalf("cert1 SKI = %x, want %x", cert1.SubjectKeyId, want1)
	}
	if !bytes.Equal(cert2.SubjectKeyId, want2) {
		t.Fatalf("cert2 SKI = %x, want %x", cert2.SubjectKeyId, want2)
	}
	if bytes.Equal(cert1.SubjectKeyId, legacyHardcodedSKI) || bytes.Equal(cert2.SubjectKeyId, legacyHardcodedSKI) {
		t.Fatal("CSR certificate SKI matched legacy hardcoded value")
	}
	if bytes.Equal(cert1.SubjectKeyId, cert2.SubjectKeyId) {
		t.Fatalf("distinct CSR public keys produced identical SKI %x", cert1.SubjectKeyId)
	}
}
