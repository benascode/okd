package pki

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func csr(t *testing.T, cn string, dns ...string) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: cn}, DNSNames: dns}, key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der})
}

func TestInitIdempotent(t *testing.T) {
	dir := t.TempDir()
	a, err := Init(dir, "test CA")
	if err != nil {
		t.Fatal(err)
	}
	b, err := Init(dir, "other")
	if err != nil {
		t.Fatal(err)
	}
	if string(a.CertPEM()) != string(b.CertPEM()) {
		t.Fatal("Init replaced an existing CA")
	}
	if st, _ := os.Stat(filepath.Join(dir, caKeyFile)); st.Mode().Perm() != 0o600 {
		t.Fatalf("key mode %v", st.Mode())
	}
	if !a.cert.IsCA || !a.cert.MaxPathLenZero {
		t.Fatal("not a CA with path length 0")
	}
}

func TestSignPolicy(t *testing.T) {
	ca, err := Init(t.TempDir(), "test CA")
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(ca.cert)

	// The CSR asks for other names; the policy decides.
	out, err := ca.Sign(csr(t, "evil", "evil.example.org"), Request{Kind: Server, DNS: []string{"auth.okd.example.com"}})
	if err != nil {
		t.Fatal(err)
	}
	c, _ := ParseCert(out)
	if _, err := c.Verify(x509.VerifyOptions{DNSName: "auth.okd.example.com", Roots: pool}); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Verify(x509.VerifyOptions{DNSName: "evil.example.org", Roots: pool}); err == nil {
		t.Fatal("name from the CSR accepted")
	}
	if _, err := c.Verify(x509.VerifyOptions{Roots: pool, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err == nil {
		t.Fatal("server certificate usable as client certificate")
	}

	out, err = ca.Sign(csr(t, "x"), Request{Kind: Client, Name: "alice"})
	if err != nil {
		t.Fatal(err)
	}
	c, _ = ParseCert(out)
	if c.Subject.CommonName != "alice" || len(c.DNSNames) != 0 {
		t.Fatalf("client certificate %v %v", c.Subject, c.DNSNames)
	}
	if _, err := c.Verify(x509.VerifyOptions{Roots: pool, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err != nil {
		t.Fatal(err)
	}

	out, err = ca.Sign(csr(t, "x"), Request{Kind: Service, Name: "authentik"})
	if err != nil {
		t.Fatal(err)
	}
	if c, _ = ParseCert(out); len(c.Subject.OrganizationalUnit) != 1 || c.Subject.OrganizationalUnit[0] != ServiceOU {
		t.Fatalf("service certificate subject %v", c.Subject)
	}

	out, err = ca.Sign(csr(t, "x"), Request{Kind: Peer, DNS: []string{"longhorn-backend"}, IPs: []net.IP{net.ParseIP("127.0.0.1")}})
	if err != nil {
		t.Fatal(err)
	}
	if c, _ = ParseCert(out); len(c.IPAddresses) != 1 || len(c.ExtKeyUsage) != 2 {
		t.Fatalf("peer certificate %v %v", c.IPAddresses, c.ExtKeyUsage)
	}
	if _, err := ca.Sign(csr(t, "x"), Request{Kind: Server, DNS: []string{"a"}, IPs: []net.IP{net.ParseIP("127.0.0.1")}}); err == nil {
		t.Error("address in a server certificate accepted")
	}

	for name, req := range map[string]Request{
		"no dns":      {Kind: Server},
		"ip as dns":   {Kind: Server, DNS: []string{"192.0.2.1"}},
		"bad client":  {Kind: Client, Name: "../x"},
		"upper case":  {Kind: Client, Name: "Alice"},
		"bad kind":    {Kind: "ca", Name: "x"},
		"wildcard dn": {Kind: Server, DNS: []string{"*.example.com"}},
	} {
		if _, err := ca.Sign(csr(t, "x"), req); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	if _, err := ca.Sign([]byte("junk"), Request{Kind: Client, Name: "a"}); err == nil {
		t.Error("junk CSR accepted")
	}
}

func TestRevoke(t *testing.T) {
	ca, err := Init(t.TempDir(), "test CA")
	if err != nil {
		t.Fatal(err)
	}
	ca.now = func() time.Time { return time.Date(2026, 12, 14, 0, 0, 0, 0, time.UTC) }
	for range 2 {
		if _, err := ca.Sign(csr(t, "x"), Request{Kind: Client, Name: "alice"}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := ca.Sign(csr(t, "x"), Request{Kind: Client, Name: "bob"}); err != nil {
		t.Fatal(err)
	}
	if n, err := ca.Revoke("alice"); err != nil || n != 2 {
		t.Fatalf("revoked %d, %v", n, err)
	}
	if n, err := ca.Revoke("alice"); err != nil || n != 0 {
		t.Fatalf("second revoke: %d, %v", n, err)
	}
	if err := ca.CRL(); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(ca.dir, CRLFile))
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(data)
	crl, err := x509.ParseRevocationList(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	if err := crl.CheckSignatureFrom(ca.cert); err != nil {
		t.Fatal(err)
	}
	if len(crl.RevokedCertificateEntries) != 2 || crl.Number.Int64() != 3 {
		t.Fatalf("entries %d, number %v", len(crl.RevokedCertificateEntries), crl.Number)
	}
	if bob, _ := ca.Issued("bob"); len(bob) != 1 {
		t.Fatal("bob affected")
	}
}

func TestRenewCRL(t *testing.T) {
	dir := t.TempDir()
	ca, err := Init(dir, "test CA")
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	ca.now = func() time.Time { return start }
	if renewed, err := ca.RenewCRL(); err != nil || !renewed {
		t.Fatalf("missing list: renewed=%v err=%v", renewed, err)
	}
	before, err := os.ReadFile(filepath.Join(dir, CRLFile))
	if err != nil {
		t.Fatal(err)
	}
	// Fresh: kept (a deploy changes nothing).
	ca.now = func() time.Time { return start.Add(24 * time.Hour) }
	if renewed, err := ca.RenewCRL(); err != nil || renewed {
		t.Fatalf("fresh list: renewed=%v err=%v", renewed, err)
	}
	if after, _ := os.ReadFile(filepath.Join(dir, CRLFile)); string(after) != string(before) {
		t.Fatal("fresh list rewritten")
	}
	// More than half of its life used up: renewed.
	ca.now = func() time.Time { return start.Add(CRLRenew + time.Hour) }
	if renewed, err := ca.RenewCRL(); err != nil || !renewed {
		t.Fatalf("aging list: renewed=%v err=%v", renewed, err)
	}
}

func TestRenewCRLAfterInterruptedRevoke(t *testing.T) {
	dir := t.TempDir()
	ca, err := Init(dir, "test CA")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ca.RenewCRL(); err != nil {
		t.Fatal(err)
	}
	// The record moved on (a revoke stopped before writing the list).
	r, err := ca.readRevoked()
	if err != nil {
		t.Fatal(err)
	}
	r.Number++
	data, _ := json.Marshal(r)
	if err := os.WriteFile(filepath.Join(dir, revokedFile), data, 0o600); err != nil {
		t.Fatal(err)
	}
	if renewed, err := ca.RenewCRL(); err != nil || !renewed {
		t.Fatalf("list behind the record: renewed=%v err=%v", renewed, err)
	}
}
