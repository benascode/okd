// Package pki is the internal CA of the cluster: it lives on the helper
// (key never leaves it), signs server and client certificates from
// signing requests made where the keys are, revokes client certificates
// and publishes the revocation list.
package pki

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"
)

// Lifetimes of the certificates.
const (
	CALifetime     = 10 * 365 * 24 * time.Hour
	ServerLifetime = 397 * 24 * time.Hour
	ClientLifetime = 180 * 24 * time.Hour
	// CRLLifetime: every revocation renews the list, a deploy once half
	// of it is used up (CRLRenew); an expired list makes nginx refuse
	// every client certificate.
	CRLLifetime = 365 * 24 * time.Hour
	CRLRenew    = CRLLifetime / 2
)

// Files in the CA directory.
const (
	caKeyFile   = "ca.key"
	CACertFile  = "ca.crt"
	CRLFile     = "crl.pem"
	revokedFile = "revoked.json"
	issuedDir   = "issued"
)

// Kind of certificate a request is signed as.
type Kind string

// The kinds: TLS server, a person's client certificate (browser log-in)
// and a service's client certificate (database). Service certificates
// carry OU=ServiceOU and person certificates never do, so the two can
// never stand in for each other.
const (
	Server  Kind = "server"
	Client  Kind = "client"
	Service Kind = "service"
	// Peer: server and client at once (both ends of an mTLS mesh, e.g.
	// Longhorn's gRPC), DNS names and addresses.
	Peer Kind = "peer"
)

// ServiceOU marks service client certificates.
const ServiceOU = "okd-service"

// nameRE limits client names (common names, file names).
var nameRE = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,62}$`)

// CA is an opened CA directory.
type CA struct {
	dir  string
	key  crypto.Signer
	cert *x509.Certificate
	now  func() time.Time
}

// Init creates the CA in dir unless it exists, then opens it.
func Init(dir, commonName string) (*CA, error) {
	if err := os.MkdirAll(filepath.Join(dir, issuedDir), 0o700); err != nil {
		return nil, err
	}
	unlock, err := Lock(dir)
	if err != nil {
		return nil, err
	}
	defer unlock()
	if _, err := os.Stat(filepath.Join(dir, caKeyFile)); errors.Is(err, os.ErrNotExist) {
		if err := create(dir, commonName, time.Now()); err != nil {
			return nil, err
		}
	} else if err != nil {
		return nil, err
	}
	return Open(dir)
}

func create(dir, commonName string, now time.Time) error {
	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		return err
	}
	tmpl := &x509.Certificate{
		SerialNumber:          serial(),
		Subject:               pkix.Name{CommonName: commonName},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(CALifetime),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLenZero:        true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return err
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return err
	}
	// The key first: a certificate without key is never left behind.
	if err := writeFile(filepath.Join(dir, caKeyFile), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), 0o600); err != nil {
		return err
	}
	return writeFile(filepath.Join(dir, CACertFile), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644)
}

// Open reads the CA in dir.
func Open(dir string) (*CA, error) {
	keyPEM, err := os.ReadFile(filepath.Join(dir, caKeyFile))
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(keyPEM)
	if block == nil || block.Type != "PRIVATE KEY" {
		return nil, fmt.Errorf("%s: no PKCS#8 key", caKeyFile)
	}
	k, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, err
	}
	signer, ok := k.(crypto.Signer)
	if !ok {
		return nil, fmt.Errorf("%s: not a signing key", caKeyFile)
	}
	certPEM, err := os.ReadFile(filepath.Join(dir, CACertFile))
	if err != nil {
		return nil, err
	}
	cert, err := ParseCert(certPEM)
	if err != nil {
		return nil, err
	}
	return &CA{dir: dir, key: signer, cert: cert, now: time.Now}, nil
}

// CertPEM is the CA certificate.
func (ca *CA) CertPEM() []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.cert.Raw})
}

// Request is what the caller asks for; the policy, not the CSR, decides
// names and usage (the CSR only proves the key).
type Request struct {
	Kind Kind
	Name string   // client: common name; server: common name (defaults to the first DNS name)
	DNS  []string // server, peer
	IPs  []net.IP // peer only
}

// Sign signs csrPEM as req and records the certificate.
func (ca *CA) Sign(csrPEM []byte, req Request) ([]byte, error) {
	block, _ := pem.Decode(csrPEM)
	if block == nil || block.Type != "CERTIFICATE REQUEST" {
		return nil, errors.New("no PEM certificate request")
	}
	csr, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil {
		return nil, err
	}
	if err := csr.CheckSignature(); err != nil {
		return nil, fmt.Errorf("signing request: %w", err)
	}
	if err := checkKey(csr.PublicKey); err != nil {
		return nil, err
	}
	now := ca.now()
	tmpl := &x509.Certificate{
		SerialNumber: serial(),
		NotBefore:    now.Add(-5 * time.Minute),
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}
	switch req.Kind {
	case Server, Peer:
		if len(req.DNS) == 0 {
			return nil, errors.New("a server certificate needs at least one DNS name")
		}
		for _, d := range req.DNS {
			if !validDNS(d) {
				return nil, fmt.Errorf("invalid DNS name %q", d)
			}
		}
		cn := req.Name
		if cn == "" {
			cn = req.DNS[0]
		}
		tmpl.Subject = pkix.Name{CommonName: cn}
		tmpl.DNSNames = req.DNS
		tmpl.NotAfter = now.Add(ServerLifetime)
		tmpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
		if req.Kind == Peer {
			// A service, never a person's log-in.
			tmpl.Subject.OrganizationalUnit = []string{ServiceOU}
			tmpl.IPAddresses = req.IPs
			tmpl.ExtKeyUsage = append(tmpl.ExtKeyUsage, x509.ExtKeyUsageClientAuth)
		} else if len(req.IPs) > 0 {
			return nil, errors.New("addresses only in peer certificates")
		}
	case Client, Service:
		if !nameRE.MatchString(req.Name) {
			return nil, fmt.Errorf("invalid client name %q (lower case letters, digits, . _ -)", req.Name)
		}
		tmpl.Subject = pkix.Name{CommonName: req.Name}
		tmpl.NotAfter = now.Add(ClientLifetime)
		if req.Kind == Service {
			tmpl.Subject.OrganizationalUnit = []string{ServiceOU}
			tmpl.NotAfter = now.Add(ServerLifetime)
		}
		tmpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
	default:
		return nil, fmt.Errorf("unknown kind %q (server, client)", req.Kind)
	}
	if tmpl.NotAfter.After(ca.cert.NotAfter) {
		tmpl.NotAfter = ca.cert.NotAfter
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, csr.PublicKey, ca.key)
	if err != nil {
		return nil, err
	}
	out := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	file := filepath.Join(ca.dir, issuedDir, fmt.Sprintf("%s-%s-%x.pem", req.Kind, tmpl.Subject.CommonName, tmpl.SerialNumber))
	if err := writeFile(file, out, 0o600); err != nil {
		return nil, err
	}
	return out, nil
}

func checkKey(pub any) error {
	switch k := pub.(type) {
	case *ecdsa.PublicKey:
		if k.Curve.Params().BitSize < 256 {
			return errors.New("ECDSA keys need at least P-256")
		}
	case interface{ Size() int }: // RSA
		if k.Size()*8 < 3072 {
			return errors.New("RSA keys need at least 3072 bits")
		}
	default:
		// Ed25519: fine for clients, not every browser accepts it.
	}
	return nil
}

func validDNS(name string) bool {
	if len(name) > 253 || net.ParseIP(name) != nil {
		return false
	}
	for _, l := range strings.Split(name, ".") {
		if l == "" || len(l) > 63 || strings.HasPrefix(l, "-") || strings.HasSuffix(l, "-") {
			return false
		}
		for _, r := range l {
			if (r < 'a' || r > 'z') && (r < '0' || r > '9') && r != '-' {
				return false
			}
		}
	}
	return true
}

// Revoked is an entry of the revocation list.
type Revoked struct {
	Serial string    `json:"serial"` // hex
	Name   string    `json:"name"`
	Time   time.Time `json:"time"`
}

type revocations struct {
	Number  int64     `json:"crl_number"`
	Revoked []Revoked `json:"revoked"`
}

func (ca *CA) readRevoked() (revocations, error) {
	var r revocations
	data, err := os.ReadFile(filepath.Join(ca.dir, revokedFile))
	if errors.Is(err, os.ErrNotExist) {
		return r, nil
	} else if err != nil {
		return r, err
	}
	return r, json.Unmarshal(data, &r)
}

// Issued lists the client certificates of name that are not revoked.
func (ca *CA) Issued(name string) ([]*x509.Certificate, error) {
	r, err := ca.readRevoked()
	if err != nil {
		return nil, err
	}
	files, err := filepath.Glob(filepath.Join(ca.dir, issuedDir, "client-"+name+"-*.pem"))
	if err != nil {
		return nil, err
	}
	var out []*x509.Certificate
	for _, f := range files {
		data, err := os.ReadFile(f)
		if err != nil {
			return nil, err
		}
		c, err := ParseCert(data)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", f, err)
		}
		if c.Subject.CommonName != name || slices.ContainsFunc(r.Revoked, func(x Revoked) bool { return x.Serial == hexSerial(c) }) {
			continue
		}
		out = append(out, c)
	}
	return out, nil
}

// Revoke revokes every valid client certificate of name and rewrites the
// revocation list; it returns how many it revoked.
func (ca *CA) Revoke(name string) (int, error) {
	if !nameRE.MatchString(name) {
		return 0, fmt.Errorf("invalid client name %q", name)
	}
	certs, err := ca.Issued(name)
	if err != nil {
		return 0, err
	}
	r, err := ca.readRevoked()
	if err != nil {
		return 0, err
	}
	now := ca.now()
	for _, c := range certs {
		r.Revoked = append(r.Revoked, Revoked{Serial: hexSerial(c), Name: name, Time: now})
	}
	if err := ca.writeCRL(r); err != nil {
		return 0, err
	}
	return len(certs), nil
}

// RenewCRL rewrites the revocation list when it is missing, unreadable,
// not signed by this CA, behind the revocation record (an interrupted
// revoke) or valid for less than CRLRenew; it reports whether it did.
func (ca *CA) RenewCRL() (bool, error) {
	r, err := ca.readRevoked()
	if err != nil {
		return false, err
	}
	data, err := os.ReadFile(filepath.Join(ca.dir, CRLFile))
	if err == nil {
		if b, _ := pem.Decode(data); b != nil {
			if l, err := x509.ParseRevocationList(b.Bytes); err == nil &&
				l.CheckSignatureFrom(ca.cert) == nil && l.Number != nil && l.Number.Int64() == r.Number &&
				l.NextUpdate.Sub(ca.now()) > CRLRenew {
				return false, nil
			}
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return false, err
	}
	return true, ca.writeCRL(r)
}

// CRL rewrites the revocation list (new number, new expiry).
func (ca *CA) CRL() error {
	r, err := ca.readRevoked()
	if err != nil {
		return err
	}
	return ca.writeCRL(r)
}

func (ca *CA) writeCRL(r revocations) error {
	now := ca.now()
	r.Number++
	var entries []x509.RevocationListEntry
	for _, x := range r.Revoked {
		n, ok := new(big.Int).SetString(x.Serial, 16)
		if !ok {
			return fmt.Errorf("revoked serial %q is not hex", x.Serial)
		}
		entries = append(entries, x509.RevocationListEntry{SerialNumber: n, RevocationTime: x.Time})
	}
	der, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{
		Number:                    big.NewInt(r.Number),
		ThisUpdate:                now,
		NextUpdate:                now.Add(CRLLifetime),
		RevokedCertificateEntries: entries,
	}, ca.cert, ca.key)
	if err != nil {
		return err
	}
	data, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return err
	}
	// The record first: a list never names less than the record.
	if err := writeFile(filepath.Join(ca.dir, revokedFile), data, 0o600); err != nil {
		return err
	}
	return writeFile(filepath.Join(ca.dir, CRLFile), pem.EncodeToMemory(&pem.Block{Type: "X509 CRL", Bytes: der}), 0o644)
}

// ParseCert parses the first PEM certificate.
func ParseCert(data []byte) (*x509.Certificate, error) {
	block, _ := pem.Decode(data)
	if block == nil || block.Type != "CERTIFICATE" {
		return nil, errors.New("no PEM certificate")
	}
	return x509.ParseCertificate(block.Bytes)
}

func hexSerial(c *x509.Certificate) string { return fmt.Sprintf("%x", c.SerialNumber) }

// serial is a random positive 127-bit serial number.
func serial() *big.Int {
	n, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		panic(err) // crypto/rand does not fail
	}
	return n.Add(n, big.NewInt(1))
}

// writeFile writes atomically (temporary file, rename).
func writeFile(path string, data []byte, mode os.FileMode) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".tmp-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if err := tmp.Chmod(mode); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}
