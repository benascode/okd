// Package csr decides which certificate signing requests of an OKD
// cluster on platform "none" are approved: only kubelet client
// certificates of expected nodes that are not registered yet (or renewals
// by the node itself) and serving certificates with exactly the node's own
// name and address. Everything else stays pending for a human.
package csr

import (
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/netip"
	"slices"
	"strings"
)

// Signers of the two kubelet certificates.
const (
	SignerClient  = "kubernetes.io/kube-apiserver-client-kubelet"
	SignerServing = "kubernetes.io/kubelet-serving"
	// bootstrapper is the identity a new node uses for its first client
	// certificate (machine config operator bootstrap kubeconfig).
	bootstrapper = "system:serviceaccount:openshift-machine-config-operator:node-bootstrapper"
	nodePrefix   = "system:node:"
)

// Request is one CertificateSigningRequest.
type Request struct {
	Name       string
	SignerName string
	Username   string
	PEM        []byte
	Pending    bool // no Approved/Denied/Failed condition yet
}

// Policy describes the nodes whose certificates may be approved.
type Policy struct {
	// Nodes maps each expected node name (host name from DHCP) to its
	// address: the only IP a serving certificate of that node may carry.
	Nodes  map[string]netip.Addr
	Domain string // cluster domain ("okd.example.com"): DNS SANs may be name.Domain
	// Registered are the nodes that exist in the cluster already: the
	// shared bootstrap identity may only enroll nodes that do not.
	Registered []string
}

// Decide returns whether r may be approved, and why not.
func (p Policy) Decide(r Request) (bool, string) {
	if !r.Pending {
		return false, "not pending"
	}
	block, _ := pem.Decode(r.PEM)
	if block == nil || block.Type != "CERTIFICATE REQUEST" {
		return false, "request is not a PEM certificate request"
	}
	req, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil {
		return false, "request does not parse: " + err.Error()
	}
	if err := req.CheckSignature(); err != nil {
		return false, "bad request signature"
	}
	cn := req.Subject.CommonName
	node, ok := strings.CutPrefix(cn, nodePrefix)
	addr, known := p.Nodes[node]
	if !ok || !known {
		return false, fmt.Sprintf("common name %q is not an expected node", cn)
	}
	if !slices.Equal(req.Subject.Organization, []string{"system:nodes"}) {
		return false, "organization is not system:nodes"
	}
	switch r.SignerName {
	case SignerClient:
		switch r.Username {
		case cn: // renewal by the node itself
		case bootstrapper:
			if slices.Contains(p.Registered, node) {
				return false, fmt.Sprintf("node %s is registered already: not re-enrolled through the bootstrap identity", node)
			}
		default:
			return false, fmt.Sprintf("client certificate requested by %q", r.Username)
		}
		if len(req.DNSNames)+len(req.IPAddresses)+len(req.EmailAddresses)+len(req.URIs) > 0 {
			return false, "client certificate with subject alternative names"
		}
		return true, ""
	case SignerServing:
		// Only the node itself renews or requests its serving certificate.
		if r.Username != cn {
			return false, fmt.Sprintf("serving certificate for %s requested by %q", node, r.Username)
		}
		if len(req.EmailAddresses)+len(req.URIs) > 0 {
			return false, "serving certificate with e-mail or URI names"
		}
		for _, d := range req.DNSNames {
			if d != node && (p.Domain == "" || d != node+"."+p.Domain) {
				return false, fmt.Sprintf("DNS name %q does not belong to %s", d, node)
			}
		}
		for _, ip := range req.IPAddresses {
			a, ok := netip.AddrFromSlice(ip)
			if !ok || a.Unmap() != addr {
				return false, fmt.Sprintf("address %s is not the address of %s (%s)", ip, node, addr)
			}
		}
		return true, ""
	}
	return false, fmt.Sprintf("signer %q is not a kubelet signer", r.SignerName)
}

// EnrollingNode returns the node a first client certificate through the
// shared bootstrap identity is for ("" for every other request).
func EnrollingNode(r Request) string {
	if r.SignerName != SignerClient || r.Username != bootstrapper {
		return ""
	}
	block, _ := pem.Decode(r.PEM)
	if block == nil {
		return ""
	}
	req, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil {
		return ""
	}
	node, _ := strings.CutPrefix(req.Subject.CommonName, nodePrefix)
	return node
}

// ParseList reads the JSON of "oc get csr -o json".
func ParseList(data []byte) ([]Request, error) {
	var list struct {
		Items []struct {
			Metadata struct {
				Name string `json:"name"`
			} `json:"metadata"`
			Spec struct {
				SignerName string `json:"signerName"`
				Username   string `json:"username"`
				Request    []byte `json:"request"` // base64 in JSON
			} `json:"spec"`
			Status struct {
				Conditions []struct {
					Type string `json:"type"`
				} `json:"conditions"`
			} `json:"status"`
		} `json:"items"`
	}
	if err := json.Unmarshal(data, &list); err != nil {
		return nil, err
	}
	out := make([]Request, 0, len(list.Items))
	for _, it := range list.Items {
		out = append(out, Request{
			Name:       it.Metadata.Name,
			SignerName: it.Spec.SignerName,
			Username:   it.Spec.Username,
			PEM:        it.Spec.Request,
			Pending:    len(it.Status.Conditions) == 0,
		})
	}
	return out, nil
}

// Nodes returns the names of all nodes and of the nodes with condition
// Ready=True from the JSON of "oc get nodes -o json".
func Nodes(data []byte) (all, ready []string, err error) {
	var list struct {
		Items []struct {
			Metadata struct {
				Name string `json:"name"`
			} `json:"metadata"`
			Status struct {
				Conditions []struct {
					Type   string `json:"type"`
					Status string `json:"status"`
				} `json:"conditions"`
			} `json:"status"`
		} `json:"items"`
	}
	if err := json.Unmarshal(data, &list); err != nil {
		return nil, nil, err
	}
	for _, it := range list.Items {
		all = append(all, it.Metadata.Name)
		for _, c := range it.Status.Conditions {
			if c.Type == "Ready" && c.Status == "True" {
				ready = append(ready, it.Metadata.Name)
			}
		}
	}
	slices.Sort(all)
	slices.Sort(ready)
	return all, ready, nil
}
