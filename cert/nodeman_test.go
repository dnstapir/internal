package cert

import (
	"cmp"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/lestrrat-go/jwx/v4/jwa"
	"github.com/lestrrat-go/jwx/v4/jwk"
	"github.com/lestrrat-go/jwx/v4/jws"
)

// NOTE: nodeman is by no means a correctly implemented nodeman
// clone. For example, the certificates that it generates are not
// good per se, but sufficient for this test suite. Nor does it
// do sufficient checks before issuing ceritifcates. It should
// not be used for anything else.
type nodeman struct {
	renewalKey jwk.Key

	caKey     crypto.Signer
	caKeyRaw  []byte
	caCert    *x509.Certificate
	caCertPEM string

	mTLSKey      crypto.Signer
	mTLSKeyRaw   []byte
	mTLSCertJSON []byte

	serverCalls atomic.Uint64
}

func NewNodeman(t *testing.T, opts ...options) *nodeman {
	t.Helper()
	n := nodeman{}
	// create new renewal "data" key
	_, renewalKey, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	n.renewalKey, err = jwk.Import[jwk.Key](renewalKey)
	if err != nil {
		t.Fatal(err)
	}
	if err = cmp.Or(
		n.renewalKey.Set(jwk.AlgorithmKey, "EdDSA"),
		n.renewalKey.Set(jwk.KeyIDKey, "unit-test.example.com"),
		n.renewalKey.Set(JWK_KEY_ISS, "https://nodeman.example.com/"),
	); err != nil {
		t.Fatal(err)
	}
	// generate CA
	n.caKey, n.caKeyRaw, err = genKey()
	if err != nil {
		t.Fatal(err)
	}
	n.caCert = &x509.Certificate{
		NotBefore: time.Now().Add(-24 * time.Hour),
		NotAfter:  time.Now().Add(24 * time.Hour),
	}
	caCertRaw, err := x509.CreateCertificate(rand.Reader, n.caCert, n.caCert, n.caKey.Public(), n.caKey)
	if err != nil {
		t.Fatal(err)
	}
	n.caCertPEM = string(pem.EncodeToMemory(&pem.Block{
		Type:  "CERTIFICATE",
		Bytes: caCertRaw,
	}))
	// generate a mTLS key that might be used
	n.mTLSKey, n.mTLSKeyRaw, err = genKey()
	if err != nil {
		t.Fatal(err)
	}
	// generate a certificate for the above key that might be used
	n.mTLSCertJSON = n.IssueCertificate(&testing.T{}, n.mTLSKey.Public())
	// prepare artifacts dir
	n.prepare(t, opts...)
	return &n
}

type options uint8

const (
	RenewalKey options = iota
	PrivateKey
	Cert
)

func (n *nodeman) prepare(t *testing.T, opts ...options) {
	t.Helper()
	var err error
	for _, opt := range opts {
		switch opt {
		case RenewalKey:
			raw, err := json.Marshal(n.renewalKey)
			if err != nil {
				t.Fatal(err)
			}
			err = os.WriteFile(filepath.Join(t.ArtifactDir(), "datakey-priv.json"), raw, 0o660)
			if err != nil {
				t.Fatal(err)
			}
		case PrivateKey:
			err = os.WriteFile(filepath.Join(t.ArtifactDir(), "mTLS.key"), n.mTLSKeyRaw, 0o660)
			if err != nil {
				t.Fatal(err)
			}
		case Cert:
			// generate and write nodeman output
			err = os.WriteFile(filepath.Join(t.ArtifactDir(), "nodeman.json"), n.mTLSCertJSON, 0o660)
			if err != nil {
				t.Fatal(err)
			}
		default:
			t.Fatalf("Unknown option supplied: %v", opt)
		}
	}
}

func (n *nodeman) AssertServerCalls(t *testing.T, serverCalls uint64) {
	t.Helper()
	got := n.serverCalls.Load()
	if got != serverCalls {
		t.Fatalf("The number of server calls are incorrect, expected: %v got: %v", serverCalls, got)
	}
}

type status uint8

const (
	DoesNotExist status = iota
	FileNotChanged
	FileUpdated
)

func (n *nodeman) AssertFile(t *testing.T, file options, status status) {
	t.Helper()
	filename := ""
	contents := ""
	switch file {
	case RenewalKey:
		filename = filepath.Join(t.ArtifactDir(), "datakey-priv.json")
		raw, err := json.Marshal(n.renewalKey)
		if err != nil {
			t.Fatal(err)
		}
		contents = string(raw)
	case PrivateKey:
		filename = filepath.Join(t.ArtifactDir(), "mTLS.key")
		contents = string(n.mTLSKeyRaw)
	case Cert:
		filename = filepath.Join(t.ArtifactDir(), "nodeman.json")
		contents = string(n.mTLSCertJSON)
	default:
		t.Fatalf("Unknown file supplied: %v", file)
	}
	data, err := os.ReadFile(filename)
	switch status {
	case DoesNotExist:
		if !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("file might exist: %v", err)
		}
	case FileNotChanged:
		if err != nil {
			t.Fatalf("issue reading file: %v", err)
		}
		if string(data) != contents {
			t.Fatalf("File contents not as expected: %v got: %v", contents, string(data))
		}
	case FileUpdated:
		if err != nil {
			t.Fatalf("issue reading file: %v", err)
		}
		if string(data) == contents {
			t.Fatalf("File not updated")
		}
	default:
		t.Fatalf("Unknown file status supplied: %v", status)
	}
}

func (n *nodeman) GetClient(t *testing.T) *http.Client {
	ts := httptest.NewTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// keep count of calls to the server
		n.serverCalls.Add(1)
		// check URL
		if r.URL.String() != "/api/v1/node/unit-test.example.com/renew" {
			t.Fatalf("nodeman request to incorrect URL: %v", r.URL)
		}
		// read and run basic varification of jws(nothing fancy) of body
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Fatal(err)
		}
		data, err := jws.Verify(body, jws.WithKey(jwa.EdDSAEd25519(), n.renewalKey))
		if err != nil {
			t.Fatal(err)
		}
		// extract json payload
		payload := renewReqPayload{}
		err = json.Unmarshal(data, &payload)
		if err != nil {
			t.Fatal(err)
		}
		// extract and verify CSR
		block, _ := pem.Decode([]byte(payload.X509CSR))
		if block == nil || block.Type != "CERTIFICATE REQUEST" {
			t.Fatal(err)
		}
		csr, err := x509.ParseCertificateRequest(block.Bytes)
		if err != nil {
			t.Fatal(err)
		}
		if csr.CheckSignature() != nil {
			t.Fatal("CSR not correctly signed")
		}
		// issue cert, create, and send response
		if _, err = w.Write(n.IssueCertificate(t, csr.PublicKey)); err != nil {
			t.Fatal(err)
		}
	}))
	return ts.Client()
}

func (n *nodeman) IssueCertificate(t *testing.T, pub any) []byte {
	t.Helper()
	// create certificate
	cert := x509.Certificate{
		NotBefore: time.Now(),
		NotAfter:  time.Now().Add(1 * time.Hour),
	}
	certRaw, err := x509.CreateCertificate(rand.Reader, &cert, n.caCert, pub, n.caKey)
	if err != nil {
		t.Fatal(err)
	}
	// pack the certificate
	certPEM := string(pem.EncodeToMemory(&pem.Block{
		Type:  "CERTIFICATE",
		Bytes: certRaw,
	}))
	resp := renewRespPayload{
		X509Certificate:              certPEM,
		X509CACertificate:            n.caCertPEM,
		X509CertificateNotValidAfter: cert.NotAfter,
	}
	data, err := json.Marshal(resp)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func genKey() (*ecdsa.PrivateKey, []byte, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), nil)
	if err != nil {
		return nil, nil, err
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, nil, err
	}
	raw := pem.EncodeToMemory(&pem.Block{
		Type:  "PRIVATE KEY",
		Bytes: der,
	})
	return key, raw, nil
}
