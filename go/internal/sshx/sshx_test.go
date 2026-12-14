package sshx

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

func TestQuote(t *testing.T) {
	cases := map[string]string{
		"plain":           "plain",
		"/var/tmp/a.img":  "/var/tmp/a.img",
		"with space":      "'with space'",
		"it's":            `'it'"'"'s'`,
		"":                "''",
		"$(rm -rf /)":     "'$(rm -rf /)'",
		"local:iso/x.iso": "local:iso/x.iso",
	}
	for in, want := range cases {
		if got := Quote(in); got != want {
			t.Errorf("Quote(%q) = %s, want %s", in, got, want)
		}
	}
}

func TestEnsureKey(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sub", "iac")
	pub, created, err := EnsureKey(path, "iac")
	if err != nil || !created {
		t.Fatalf("EnsureKey = %v, %v", created, err)
	}
	if !strings.HasPrefix(pub, "ssh-ed25519 ") || !strings.HasSuffix(pub, " iac") {
		t.Fatalf("unexpected public key %q", pub)
	}
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("private key mode: %v %v", info.Mode(), err)
	}
	data, _ := os.ReadFile(path)
	if _, err := ssh.ParsePrivateKey(data); err != nil {
		t.Fatalf("private key unreadable: %v", err)
	}
	pub2, created, err := EnsureKey(path, "iac")
	if err != nil || created || pub2 != pub {
		t.Fatalf("second EnsureKey must reuse the key: %v %v", created, err)
	}
	// A missing .pub is derived from the private key, never regenerated.
	if err := os.Remove(path + ".pub"); err != nil {
		t.Fatal(err)
	}
	pub3, created, err := EnsureKey(path, "iac")
	if err != nil || created || pub3 != pub {
		t.Fatalf("derived key %q (created=%v, %v), want %q", pub3, created, err, pub)
	}
}

func TestEnsureKeyRejectsForeignPub(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "iac")
	if _, _, err := EnsureKey(path, "iac"); err != nil {
		t.Fatal(err)
	}
	other := filepath.Join(dir, "other")
	otherPub, _, err := EnsureKey(other, "other")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path+".pub", []byte(otherPub+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := EnsureKey(path, "iac"); err == nil || !strings.Contains(err.Error(), "exactly the public key") {
		t.Fatalf("want mismatch error, got %v", err)
	}
}

func TestEnsureKeyRejectsExtraPubLines(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "iac")
	pub, _, err := EnsureKey(path, "iac")
	if err != nil {
		t.Fatal(err)
	}
	otherPub, _, err := EnsureKey(filepath.Join(dir, "other"), "other")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path+".pub", []byte(pub+"\n"+otherPub+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := EnsureKey(path, "iac"); err == nil {
		t.Fatal("a second key in the .pub file must be rejected")
	}
}
