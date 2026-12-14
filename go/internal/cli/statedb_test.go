package cli

import (
	"strings"
	"testing"
)

func TestStateDumpUnits(t *testing.T) {
	for _, want := range []string{
		"Environment=PGCLUSTER=19/main",
		"ExecStart=/usr/bin/pg_dump -Fc -f /var/backups/tofu-state/tofu_state-%i.dump.new tofu_state",
		"ExecStartPost=/usr/bin/mv -f /var/backups/tofu-state/tofu_state-%i.dump.new /var/backups/tofu-state/tofu_state-%i.dump",
		"-name tofu_state-????-??-??.dump -mtime +14 -delete",
	} {
		if !strings.Contains(stateDumpService, want) {
			t.Errorf("service lacks %q", want)
		}
	}
	if strings.Contains(stateDumpService, "/bin/sh") {
		t.Error("service runs a shell")
	}
	if len(stateDumpDays) != 7 {
		t.Fatalf("%d days", len(stateDumpDays))
	}
	tm := stateDumpTimer("Wed")
	for _, want := range []string{"OnCalendar=Wed *-*-* 02:00", "Unit=tofu-state-backup@Wed.service"} {
		if !strings.Contains(tm, want) {
			t.Errorf("timer lacks %q", want)
		}
	}
	if !strings.HasSuffix(pgdgSources, "Signed-By: /etc/apt/keyrings/pgdg.asc\n") {
		t.Errorf("sources: %q", pgdgSources)
	}
}

func TestGPGFingerprint(t *testing.T) {
	out := "pub:-:4096:1:7FCC7D46ACCC4CF8:1:::-:::scESC::::::23::0:\nfpr:::::::::" + pgdgFingerprint + ":\nuid:-::::1::x::PostgreSQL::::::::::0:\n"
	if got := gpgFingerprint(out); got != pgdgFingerprint {
		t.Fatalf("got %q", got)
	}
	if got := gpgFingerprint("pub:x\n"); got != "" {
		t.Fatalf("got %q without fpr", got)
	}
}

func TestPGDGKeyEmbedded(t *testing.T) {
	if !strings.Contains(string(pgdgKey), "BEGIN PGP PUBLIC KEY BLOCK") {
		t.Fatal("PGDG key not embedded")
	}
}
