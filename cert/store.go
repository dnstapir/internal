package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"sync"
	"time"

	"github.com/lestrrat-go/jwx/v4/jwa"
	"github.com/lestrrat-go/jwx/v4/jwk"
	"github.com/lestrrat-go/jwx/v4/jws"
)

type Store interface {
	TLSClientConfig() *tls.Config
	AppendCACertFile(file string) error
	Renewer(ctx context.Context)
}

// Tapir Certificate Store with automatic renewal
type store struct {
	cert *tls.Certificate // TLS Certificate
	ca   *x509.CertPool   // Root CA Pool

	path       *os.Root          // Path where we use for persistent storeage
	mTLSKey    *ecdsa.PrivateKey // mTLS Private Key
	mTLSKeyRaw []byte            // Serialized mTLS Private Key

	renewalKey jwk.OKPPrivateKey // renewal "data" key
	renewalURL string            // Nodeman URL for renewals
	csr        string            // Our Certificate Signing Request

	lock sync.RWMutex
}

// The default HTTP client used in this module.
// NOTE: Can only be swapped during the init function phase.
var HTTPClient = &http.Client{
	Timeout: 30 * time.Second,
}

const (
	renewalInterval = 300 * time.Second // TODO fix
)

// Create a new Tapir Certificate Store with persistent storage in
// path. Using key as the renewal "data" key, ie. not the TLS key.
//
// NOTE: Path should be a read and writable preexisting directory.
// NOTE: To start the background process that renews the certificate
// you need to launch [Renewer] in a separate go routine.
func NewStore(path string, key string) (*store, error) {
	// construct store
	s := &store{}

	// get system cert pool
	systemCertPool, err := x509.SystemCertPool()
	if err != nil {
		return nil, fmt.Errorf("could not get system cert pool: %w", err)
	}
	s.ca = systemCertPool

	// open path
	root, err := os.OpenRoot(path)
	if err != nil {
		return nil, fmt.Errorf("could not open specified path: %w", err)
	}
	s.path = root

	// try finding the mTLS Private Key on the filesystem
	mTLSKeyRaw, err := root.ReadFile("mTLS.key")
	if err == nil { // no error
		// key exist(no error) => try using it
		block, _ := pem.Decode(mTLSKeyRaw)
		if key, err := x509.ParsePKCS8PrivateKey(block.Bytes); err == nil { // no error
			if mTLSKey, ok := key.(*ecdsa.PrivateKey); ok { // no error
				// all good => add to store
				s.mTLSKey = mTLSKey
				s.mTLSKeyRaw = mTLSKeyRaw
			}
		}
	}
	// if key does not exist(due to some error above) => try generating a new one
	if s.mTLSKey == nil {
		mTLSKey, err := ecdsa.GenerateKey(elliptic.P256(), nil)
		if err != nil {
			return nil, fmt.Errorf("mTLS key could not be generated: %w", err)
		}
		mTLSKeyDER, err := x509.MarshalPKCS8PrivateKey(mTLSKey)
		if err != nil {
			return nil, fmt.Errorf("mTLS key could not be marshaled: %w", err)
		}
		mTLSKeyRaw := pem.EncodeToMemory(&pem.Block{
			Type:  "PRIVATE KEY",
			Bytes: mTLSKeyDER,
		})
		// try storing mTLS Private Key to disk
		_ = s.path.WriteFile("mTLS.key", mTLSKeyRaw, 0o600)
		// and try removoing old nodeman.json since it isn't
		// valid for the newly generated key
		_ = s.path.Remove("nodeman.json")
		// all good => add to store
		s.mTLSKey = mTLSKey
		s.mTLSKeyRaw = mTLSKeyRaw
	}

	// read and parse renewal "data" key from disk and create a CSR
	renewalKeyRaw, err := os.ReadFile(key)
	if err != nil {
		return nil, fmt.Errorf("issue with renewal key: %w", err)
	}
	renewalKey, err := jwk.ParseKeyAs[jwk.OKPPrivateKey](renewalKeyRaw)
	if err != nil {
		return nil, fmt.Errorf("issue with renewal key: %w", err)
	}
	// get nodeman's url from the issuer field
	nodemanURL, err := jwk.Get[string](renewalKey, JWK_KEY_ISS)
	if err != nil {
		return nil, fmt.Errorf("issue with renewal key: unknown nodeman url")
	}
	// get KeyID
	kid, ok := renewalKey.KeyID()
	if !ok {
		return nil, fmt.Errorf("issue with renewal key: invalid kid")
	}
	renewalURL, err := url.JoinPath(nodemanURL, URL_NODEMAN_API_PATH, kid, "renew")
	if err != nil {
		return nil, fmt.Errorf("renewal URL could not be formed: %w", err)
	}
	// generated CSR
	csr, err := genCsr(s.mTLSKey, kid)
	if err != nil {
		return nil, fmt.Errorf("CSR could not be created: %w", err)
	}
	s.renewalKey = renewalKey
	s.renewalURL = renewalURL
	s.csr = csr

	// try finding the latest nodeman response on the filesystem
	nodemanRaw, err := root.ReadFile("nodeman.json")
	if err == nil { // no error
		nodeman := renewRespPayload{}
		err = json.Unmarshal(nodemanRaw, &nodeman)
		if err == nil { // no error
			// if valid for more than 3 renewal intervals, keep it, otherwise ignore it
			if time.Until(nodeman.X509CertificateNotValidAfter) > 3*renewalInterval {
				// append CA Certificate to CA Pool
				err = s.appendCACert([]byte(nodeman.X509CACertificate))
				if err == nil { // no error
					// construct and store the mTLS certificate key pair
					cert, err := tls.X509KeyPair([]byte(nodeman.X509Certificate), s.mTLSKeyRaw)
					if err == nil { // no error
						s.cert = &cert
					}
				}
			}
		}
	}
	// if no cert exist, then an error has occurred above => try renewing
	if s.cert == nil {
		if err = s.renew(); err != nil {
			return nil, fmt.Errorf("issue renewing certificate: %w", err)
		}
	}
	// return
	return s, nil
}

// NOTE: This includes the current RootCAs Pool. You should not
// modify it, if you need to modify it use the Clone() method.
// Store will not update it either, should you need an updated
// version, call this function again.
func (s *store) TLSClientConfig() *tls.Config {
	s.lock.RLock()
	defer s.lock.RUnlock()

	return &tls.Config{
		RootCAs:              s.ca,
		GetClientCertificate: s.GetClientCertificate,
		MinVersion:           tls.VersionTLS13,
	}
}

// Implements tls.Config.GetClientCertificate
func (s *store) GetClientCertificate(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
	s.lock.RLock()
	defer s.lock.RUnlock()

	if s.cert == nil {
		return nil, fmt.Errorf("no certificate available")
	}
	return s.cert, nil
}

// Append PEM Certificate in file to Root CA Pool
func (s *store) AppendCACertFile(file string) error {
	data, err := os.ReadFile(file)
	if err != nil {
		return fmt.Errorf("could not read cert file: %w", err)
	}
	s.lock.Lock()
	defer s.lock.Unlock()
	return s.appendCACert(data)
}

// Append PEM Certificate to Root CA Pool
// NOTE: the caller needs to have a write lock on s
func (s *store) appendCACert(pemCert []byte) error {
	caPool := s.ca.Clone()
	ok := caPool.AppendCertsFromPEM(pemCert)
	if !ok {
		return fmt.Errorf("could not add cert to pool")
	}
	s.ca = caPool
	return nil
}

func (s *store) renew() error {
	s.lock.Lock()
	defer s.lock.Unlock()
	// create and sign request payload
	reqPayload, err := json.Marshal(renewReqPayload{
		Timestamp:    time.Now(),
		X509CSR:      s.csr,
		X509Lifetime: 600, // TODO remove
	})
	if err != nil {
		return fmt.Errorf("payload could not be created: %w", err)
	}
	reqPayloadJWS, err := jws.Sign(reqPayload, jws.WithJSON(), jws.WithKey(jwa.EdDSAEd25519(), s.renewalKey))
	if err != nil {
		return fmt.Errorf("payload could not be signed: %w", err)
	}
	// send request to nodeman
	resp, err := HTTPClient.Post(s.renewalURL, CONTENT_TYPE_NODEMAN_API, bytes.NewReader(reqPayloadJWS))
	if err != nil {
		return fmt.Errorf("issue talking to nodeman: %w", err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 1024*1024))
	if err != nil {
		return fmt.Errorf("issue talking to nodeman: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		log.Printf("body: %s\n", string(body))
		return fmt.Errorf("issue talking to nodeman: HTTP Status %v", resp.StatusCode)
	}
	// unmarshal response
	respPayload := renewRespPayload{}
	err = json.Unmarshal(body, &respPayload)
	if err != nil {
		log.Printf("body: %s\n", string(body))
		return fmt.Errorf("nodeman's response wasn't readable: %w", err)
	}
	// append CA Certificate to CA Pool
	err = s.appendCACert([]byte(respPayload.X509CACertificate))
	if err != nil {
		log.Printf("body: %s\n", string(body))
		return err
	}
	// construct and store the mTLS certificate key pair
	cert, err := tls.X509KeyPair([]byte(respPayload.X509Certificate), s.mTLSKeyRaw)
	if err != nil {
		log.Printf("body: %s\n", string(body))
		return fmt.Errorf("could not construct a valid TLS certificate: %w", err)
	}
	s.cert = &cert

	// try writing certs to disk
	_ = s.path.WriteFile("nodeman.json", body, 0o600)

	// all fine
	return nil
}

// Start the background renewer
func (s *store) Renewer(ctx context.Context) {
	for {
		select {
		case <-time.After(renewalInterval):
			if err := s.renew(); err != nil {
				fmt.Fprintf(os.Stderr, "an issue occurred renewing the certificate: %v", err)
			}
		case <-ctx.Done():
			return
		}
	}
}

// From github.com/dnstapir/tapir/cmd/nodeman.go
const (
	URL_NODEMAN_API_PATH     = "api/v1/node"
	CONTENT_TYPE_NODEMAN_API = "application/json"
	JWK_KEY_ISS              = "iss"
)

type renewReqPayload struct {
	Timestamp    time.Time `json:"timestamp"`
	X509CSR      string    `json:"x509_csr"`
	X509Lifetime uint64    `json:"x509_lifetime"`
}
type renewRespPayload struct {
	X509Certificate              string    `json:"x509_certificate"`
	X509CACertificate            string    `json:"x509_ca_certificate"`
	X509CertificateNotValidAfter time.Time `json:"x509_certificate_not_valid_after"`
}

func genCsr(key *ecdsa.PrivateKey, name string) (string, error) {
	subject := pkix.Name{
		CommonName: name,
	}

	csrDER, err := x509.CreateCertificateRequest(
		rand.Reader,
		&x509.CertificateRequest{
			SignatureAlgorithm: x509.ECDSAWithSHA256,
			Subject:            subject,
			DNSNames:           []string{name},
		},
		key,
	)
	if err != nil {
		return "", err
	}

	csrBlock := &pem.Block{
		Type:  "CERTIFICATE REQUEST",
		Bytes: csrDER,
	}

	return string(pem.EncodeToMemory(csrBlock)), nil
}
