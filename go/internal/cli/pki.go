package cli

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/spf13/cobra"
	"software.sslmate.com/src/go-pkcs12"

	"github.com/benascode/okd/go/internal/pki"
)

// Guests of the internal CA (tofu/locals.tf, tofu/authentik.tf).
const (
	helperVMID     = 10010
	helperHostname = "okd-helper"
	authHostname   = "okd-auth"
	// pkiDir is the CA on the helper; authCRL the copy nginx checks.
	pkiDir  = "/opt/okd-ca"
	authCRL = "/opt/authentik/tls/crl.pem"
)

// pkiCommand runs on the helper (the CA key never leaves it); Ansible and
// "okdctl auth" call it there.
func (a *app) pkiCommand() *cobra.Command {
	cmd := &cobra.Command{
		Use:    "pki",
		Short:  "Internal CA on the helper (called by Ansible and okdctl auth)",
		Hidden: true,
	}
	dir := pkiDir
	cmd.PersistentFlags().StringVar(&dir, "dir", dir, "CA directory")

	var cn string
	initCmd := &cobra.Command{
		Use:   "init",
		Short: "Create the CA unless it exists; renew the revocation list when due",
		Args:  cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			ca, err := pki.Init(dir, cn)
			if err != nil {
				return err
			}
			return locked(dir, func() error {
				renewed, err := ca.RenewCRL()
				if renewed {
					fmt.Println("revocation list renewed")
				}
				return err
			})
		},
	}
	initCmd.Flags().StringVar(&cn, "name", "okd internal CA", "common name of a new CA")

	var req pki.Request
	var kind string
	sign := &cobra.Command{
		Use:   "sign",
		Short: "Sign the request on stdin; print the certificate",
		Args:  cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			ca, err := pki.Open(dir)
			if err != nil {
				return err
			}
			csr, err := io.ReadAll(io.LimitReader(a.in, 64<<10))
			if err != nil {
				return err
			}
			req.Kind = pki.Kind(kind)
			var out []byte
			if err := locked(dir, func() (err error) { out, err = ca.Sign(csr, req); return err }); err != nil {
				return err
			}
			_, err = a.out.Write(out)
			return err
		},
	}
	sign.Flags().StringVar(&kind, "kind", "", "server, client (a person), service (a service's client certificate) or peer (server and client)")
	sign.Flags().StringVar(&req.Name, "name", "", "common name (client: required)")
	sign.Flags().StringSliceVar(&req.DNS, "dns", nil, "DNS names (server, peer)")
	sign.Flags().IPSliceVar(&req.IPs, "ip", nil, "addresses (peer)")
	_ = sign.MarkFlagRequired("kind")

	revoke := &cobra.Command{
		Use:   "revoke NAME",
		Short: "Revoke every client certificate of NAME; rewrite the revocation list",
		Args:  cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, args []string) error {
			ca, err := pki.Open(dir)
			if err != nil {
				return err
			}
			var n int
			if err := locked(dir, func() (err error) { n, err = ca.Revoke(args[0]); return err }); err != nil {
				return err
			}
			fmt.Fprintf(a.errOut, "revoked %d certificate(s) of %s\n", n, args[0])
			return nil
		},
	}
	crl := &cobra.Command{
		Use:   "crl",
		Short: "Rewrite the revocation list (new expiry)",
		Args:  cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			ca, err := pki.Open(dir)
			if err != nil {
				return err
			}
			return locked(dir, func() error {
				renewed, err := ca.RenewCRL()
				if renewed {
					fmt.Println("revocation list renewed")
				}
				return err
			})
		},
	}
	cmd.AddCommand(initCmd, sign, revoke, crl)
	return cmd
}

// locked runs fn while holding the lock of the CA directory.
func locked(dir string, fn func() error) error {
	unlock, err := pki.Lock(dir)
	if err != nil {
		return err
	}
	defer unlock()
	return fn()
}

// authCommand issues and revokes the client certificates of the admins
// (log-in at Authentik): the key is made here and never leaves this
// machine; only the signing request goes to the CA on the helper.
func (a *app) authCommand() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "auth",
		Short: "Client certificates for the log-in (Authentik, OKD console)",
	}
	var out string
	issue := &cobra.Command{
		Use:   "client-cert NAME",
		Short: "Issue a client certificate for NAME as PKCS#12 for the browser",
		Long: `Creates a key on this machine, has the CA on the helper sign it
(180 days) and writes NAME.p12 (key, certificate, CA; by default in the
user's config directory, e.g. ~/.config/okdctl) protected by a
password (P12_PASSWORD or asked). Import it into the browser; import the
CA certificate in it as trusted for websites, too.`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			defer a.closeSession()
			if out == "" {
				cfg, err := os.UserConfigDir()
				if err != nil {
					return err
				}
				dir := filepath.Join(cfg, "okdctl")
				if err := os.MkdirAll(dir, 0o700); err != nil {
					return err
				}
				out = filepath.Join(dir, args[0]+".p12")
			}
			return a.issueClientCert(cmd.Context(), args[0], out)
		},
	}
	issue.Flags().StringVar(&out, "out", "", "PKCS#12 file (default <user config dir>/okdctl/NAME.p12, outside any checkout)")
	revoke := &cobra.Command{
		Use:   "revoke NAME",
		Short: "Revoke the client certificates of NAME (effective at once)",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			defer a.closeSession()
			return a.revokeClientCert(cmd.Context(), args[0])
		},
	}
	cmd.AddCommand(issue, revoke)
	return cmd
}

// helperOkdctl is okdctl on the helper (helper_base installs it there):
// pct exec keeps the PATH of the SSH session, which lacks /usr/local/bin.
const helperOkdctl = "/usr/local/bin/okdctl"

// pkiGuest returns the container vmid, checked to be the expected guest
// on the node of the session (pct exec works only there).
func (a *app) pkiGuest(ctx context.Context, s *session, vmid int, name string) (ctr, error) {
	g, err := s.api.FindGuest(ctx, vmid)
	if err != nil {
		return ctr{}, err
	}
	if g == nil || g.Type != "lxc" || g.Name != name || g.Node != s.node || !g.HasTag(guestTag) {
		return ctr{}, fmt.Errorf("container %d (%s) not found on %s - run the deploy first", vmid, name, s.node)
	}
	return s.ctr(vmid), nil
}

func (a *app) issueClientCert(ctx context.Context, name, out string) error {
	if _, err := os.Stat(out); err == nil {
		return fmt.Errorf("%s exists", out)
	}
	pass, err := a.secret("P12_PASSWORD", "Password for "+out)
	if err != nil {
		return err
	}
	s, err := a.session(ctx)
	if err != nil {
		return err
	}
	helper, err := a.pkiGuest(ctx, s, helperVMID, helperHostname)
	if err != nil {
		return err
	}
	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		return err
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: name}}, key)
	if err != nil {
		return err
	}
	a.step("Signing a client certificate for %s on the helper", name)
	certPEM, err := helper.exec(ctx, bytes.NewReader(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der})), nil,
		[]string{helperOkdctl, "pki", "sign", "--kind", "client", "--name", name})
	if err != nil {
		return err
	}
	cert, err := pki.ParseCert(certPEM)
	if err != nil {
		return err
	}
	caPEM, err := helper.output(ctx, "cat", pkiDir+"/"+pki.CACertFile)
	if err != nil {
		return err
	}
	caCert, err := pki.ParseCert([]byte(caPEM))
	if err != nil {
		return err
	}
	p12, err := pkcs12.Modern.Encode(key, cert, []*x509.Certificate{caCert}, pass)
	if err != nil {
		return err
	}
	if err := os.WriteFile(out, p12, 0o600); err != nil {
		return err
	}
	a.ok("%s written (valid until %s); serial %x", out, cert.NotAfter.Format("2006-01-02"), cert.SerialNumber)
	return nil
}

func (a *app) revokeClientCert(ctx context.Context, name string) error {
	s, err := a.session(ctx)
	if err != nil {
		return err
	}
	helper, err := a.pkiGuest(ctx, s, helperVMID, helperHostname)
	if err != nil {
		return err
	}
	auth, err := a.pkiGuest(ctx, s, authentikVMID, authHostname)
	if err != nil {
		return err
	}
	a.step("Revoking the client certificates of %s", name)
	if err := helper.run(ctx, helperOkdctl, "pki", "revoke", name); err != nil {
		return err
	}
	crl, err := helper.output(ctx, "cat", pkiDir+"/"+pki.CRLFile)
	if err != nil {
		return err
	}
	if !strings.Contains(crl, "BEGIN X509 CRL") {
		return fmt.Errorf("%s/%s is not a PEM revocation list", pkiDir, pki.CRLFile)
	}
	if err := auth.writeFile(ctx, authCRL, []byte(crl+"\n"), 0o644); err != nil {
		return err
	}
	if err := auth.quiet(ctx, "systemctl", "reload", "nginx"); err != nil {
		return err
	}
	a.ok("revoked; nginx on %s checks the new list", authHostname)
	return nil
}
