package csr

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"net"
	"net/netip"
	"testing"
)

func request(t *testing.T, cn string, org []string, dns []string, ips []string) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.CertificateRequest{Subject: pkix.Name{CommonName: cn, Organization: org}, DNSNames: dns}
	for _, ip := range ips {
		tmpl.IPAddresses = append(tmpl.IPAddresses, net.ParseIP(ip))
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, tmpl, key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der})
}

var policy = Policy{
	Nodes: map[string]netip.Addr{
		"master-1": netip.MustParseAddr("10.10.10.21"),
		"worker-1": netip.MustParseAddr("10.10.10.31"),
	},
	Domain:     "okd.example.com",
	Registered: []string{"master-1"},
}

func TestDecide(t *testing.T) {
	nodes := []string{"system:nodes"}
	cases := []struct {
		name   string
		r      Request
		accept bool
	}{
		{"client from bootstrapper", Request{SignerName: SignerClient, Username: bootstrapper, Pending: true,
			PEM: request(t, "system:node:worker-1", nodes, nil, nil)}, true},
		{"client renewal by node", Request{SignerName: SignerClient, Username: "system:node:worker-1", Pending: true,
			PEM: request(t, "system:node:worker-1", nodes, nil, nil)}, true},
		{"serving", Request{SignerName: SignerServing, Username: "system:node:worker-1", Pending: true,
			PEM: request(t, "system:node:worker-1", nodes, []string{"worker-1", "worker-1.okd.example.com"}, []string{"10.10.10.31"})}, true},
		{"already approved", Request{SignerName: SignerClient, Username: bootstrapper,
			PEM: request(t, "system:node:worker-1", nodes, nil, nil)}, false},
		{"unknown node", Request{SignerName: SignerClient, Username: bootstrapper, Pending: true,
			PEM: request(t, "system:node:evil", nodes, nil, nil)}, false},
		{"wrong organization", Request{SignerName: SignerClient, Username: bootstrapper, Pending: true,
			PEM: request(t, "system:node:worker-1", []string{"system:masters"}, nil, nil)}, false},
		{"client from another user", Request{SignerName: SignerClient, Username: "someone", Pending: true,
			PEM: request(t, "system:node:worker-1", nodes, nil, nil)}, false},
		{"serving for another node", Request{SignerName: SignerServing, Username: "system:node:master-1", Pending: true,
			PEM: request(t, "system:node:worker-1", nodes, []string{"worker-1"}, nil)}, false},
		{"serving with foreign address", Request{SignerName: SignerServing, Username: "system:node:worker-1", Pending: true,
			PEM: request(t, "system:node:worker-1", nodes, nil, []string{"192.0.2.10"})}, false},
		{"serving with another node's address", Request{SignerName: SignerServing, Username: "system:node:worker-1", Pending: true,
			PEM: request(t, "system:node:worker-1", nodes, nil, []string{"10.10.10.21"})}, false},
		{"bootstrap identity for a registered node", Request{SignerName: SignerClient, Username: bootstrapper, Pending: true,
			PEM: request(t, "system:node:master-1", nodes, nil, nil)}, false},
		{"renewal by a registered node", Request{SignerName: SignerClient, Username: "system:node:master-1", Pending: true,
			PEM: request(t, "system:node:master-1", nodes, nil, nil)}, true},
		{"serving with foreign name", Request{SignerName: SignerServing, Username: "system:node:worker-1", Pending: true,
			PEM: request(t, "system:node:worker-1", nodes, []string{"api.okd.example.com"}, nil)}, false},
		{"other signer", Request{SignerName: "kubernetes.io/kube-apiserver-client", Username: bootstrapper, Pending: true,
			PEM: request(t, "system:node:worker-1", nodes, nil, nil)}, false},
		{"garbage", Request{SignerName: SignerClient, Username: bootstrapper, Pending: true, PEM: []byte("x")}, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			ok, why := policy.Decide(c.r)
			if ok != c.accept {
				t.Fatalf("Decide = %v (%s), want %v", ok, why, c.accept)
			}
		})
	}
}

func TestParseList(t *testing.T) {
	pemData := request(t, "system:node:worker-1", []string{"system:nodes"}, nil, nil)
	data := fmt.Sprintf(`{"items":[
	 {"metadata":{"name":"csr-a"},"spec":{"signerName":%q,"username":%q,"request":%q},"status":{}},
	 {"metadata":{"name":"csr-b"},"spec":{"signerName":%q,"username":%q,"request":%q},"status":{"conditions":[{"type":"Approved"}]}}]}`,
		SignerClient, bootstrapper, base64.StdEncoding.EncodeToString(pemData),
		SignerClient, bootstrapper, base64.StdEncoding.EncodeToString(pemData))
	list, err := ParseList([]byte(data))
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 2 || !list[0].Pending || list[1].Pending || string(list[0].PEM) != string(pemData) {
		t.Fatalf("unexpected %+v", list)
	}
	if ok, why := policy.Decide(list[0]); !ok {
		t.Fatal(why)
	}
}

func TestNodes(t *testing.T) {
	data := `{"items":[
	 {"metadata":{"name":"worker-1"},"status":{"conditions":[{"type":"Ready","status":"True"}]}},
	 {"metadata":{"name":"master-1"},"status":{"conditions":[{"type":"Ready","status":"False"}]}},
	 {"metadata":{"name":"master-2"},"status":{"conditions":[{"type":"Ready","status":"True"}]}}]}`
	all, ready, err := Nodes([]byte(data))
	if err != nil {
		t.Fatal(err)
	}
	if fmt.Sprint(ready) != "[master-2 worker-1]" || fmt.Sprint(all) != "[master-1 master-2 worker-1]" {
		t.Fatalf("got %v %v", all, ready)
	}
}

func TestEnrollingNode(t *testing.T) {
	r := Request{SignerName: SignerClient, Username: bootstrapper, PEM: request(t, "system:node:worker-1", []string{"system:nodes"}, nil, nil)}
	if got := EnrollingNode(r); got != "worker-1" {
		t.Fatalf("got %q", got)
	}
	r.Username = "system:node:worker-1"
	if got := EnrollingNode(r); got != "" {
		t.Fatalf("renewal reported as enrollment: %q", got)
	}
}
