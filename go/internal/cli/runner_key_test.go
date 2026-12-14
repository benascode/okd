package cli

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

func TestReadAnsibleKey(t *testing.T) {
	dir := t.TempDir()
	write := func(name string, b *pem.Block) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, pem.EncodeToMemory(b), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	pubKey, priv, _ := ed25519.GenerateKey(rand.Reader)
	blk, err := ssh.MarshalPrivateKey(priv, "")
	if err != nil {
		t.Fatal(err)
	}
	_, pub, err := readAnsibleKey(write("ed", blk))
	if err != nil {
		t.Fatal(err)
	}
	sp, _ := ssh.NewPublicKey(pubKey)
	if !strings.HasPrefix(string(pub), strings.TrimSpace(string(ssh.MarshalAuthorizedKey(sp)))) || !strings.HasSuffix(string(pub), " ansible\n") {
		t.Fatalf("public key %q", pub)
	}

	enc, _ := ssh.MarshalPrivateKeyWithPassphrase(priv, "", []byte("pw"))
	if _, _, err := readAnsibleKey(write("enc", enc)); err == nil {
		t.Error("encrypted key accepted")
	}
	ec, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	ecb, _ := ssh.MarshalPrivateKey(ec, "")
	if _, _, err := readAnsibleKey(write("ec", ecb)); err == nil {
		t.Error("ecdsa key accepted")
	}
}
