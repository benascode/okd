package tools

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"testing"
)

func TestVerify(t *testing.T) {
	data := []byte("hello")
	sum := sha256.Sum256(data)
	if err := Verify(data, hex.EncodeToString(sum[:])); err != nil {
		t.Fatal(err)
	}
	if err := Verify(data, "00"); err == nil {
		t.Fatal("expected mismatch")
	}
}

func TestArchives(t *testing.T) {
	var zb bytes.Buffer
	zw := zip.NewWriter(&zb)
	f, _ := zw.Create("terraform")
	_, _ = f.Write([]byte("bin"))
	_ = zw.Close()
	if got, err := fromZip(zb.Bytes(), "terraform"); err != nil || string(got) != "bin" {
		t.Fatalf("zip: %q %v", got, err)
	}
	if _, err := fromZip(zb.Bytes(), "missing"); err == nil {
		t.Fatal("expected missing member error")
	}

	var tb bytes.Buffer
	gz := gzip.NewWriter(&tb)
	tw := tar.NewWriter(gz)
	_ = tw.WriteHeader(&tar.Header{Name: "dir/golangci-lint", Mode: 0o755, Size: 3})
	_, _ = tw.Write([]byte("bin"))
	_ = tw.Close()
	_ = gz.Close()
	if got, err := fromTarGz(tb.Bytes(), "dir/golangci-lint"); err != nil || string(got) != "bin" {
		t.Fatalf("tar: %q %v", got, err)
	}
}

func TestPinnedComplete(t *testing.T) {
	for _, tool := range Pinned {
		for _, arch := range []string{"amd64", "arm64"} {
			if len(tool.SHA256[arch]) != 64 {
				t.Errorf("%s: missing %s checksum", tool.Name, arch)
			}
		}
		if expand(tool.URL, tool, "amd64") == tool.URL {
			t.Errorf("%s: URL has no placeholders", tool.Name)
		}
	}
}

func TestHasVersion(t *testing.T) {
	cases := map[string]bool{
		"Terraform v1.17.2":                      true,
		"Terraform v1.17.20":                     false,
		"TFLint version 0.66.0":                  true,
		"golangci-lint has version 2.16.0 built": true,
		"golangci-lint has version 2.16.01":      false,
	}
	for line, want := range cases {
		if got := hasVersion(line, pick(line)); got != want {
			t.Errorf("hasVersion(%q) = %v, want %v", line, got, want)
		}
	}
}

func pick(line string) string {
	switch {
	case strings.HasPrefix(line, "Terraform"):
		return "1.17.2"
	case strings.HasPrefix(line, "TFLint"):
		return "0.66.0"
	default:
		return "2.16.0"
	}
}
