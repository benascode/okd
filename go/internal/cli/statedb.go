package cli

import (
	"context"
	_ "embed"
	"fmt"
	"strings"
)

// PostgreSQL for the OpenTofu state on the runner container.
const (
	pgMajor = "19"
	// stateDB is the database of the OpenTofu pg backend; the backend
	// creates its schema ("okd", see tofu/versions.tf) in it.
	stateDB = "tofu_state"
	// stateRole owns the database; the CI users act as this role.
	stateRole = "tofu"
	// pgdgFingerprint is the signing key of apt.postgresql.org.
	pgdgFingerprint = "B97B0AFCAA1A47F044F244A07FCC7D46ACCC4CF8"
)

// pgdgKey is the apt.postgresql.org signing key, built in so that the
// runner does not trust a key it downloads itself.
//
//go:embed files/pgdg.asc
var pgdgKey []byte

// stateDumpService dumps the state database (the state is encrypted by
// OpenTofu) into one file per weekday (instance %i), so the container
// keeps the last seven days without a script; the vzdump backups of the
// container (vzdump, if configured) keep older ones.
const stateDumpService = `[Unit]
Description=Dump the OpenTofu state database (%i)

[Service]
Type=oneshot
User=postgres
UMask=0077
Environment=PGCLUSTER=` + pgMajor + `/main
# Dated dumps of the former daily unit expire after 14 days.
ExecStartPre=/usr/bin/find ` + stateDumpDir + ` -name ` + stateDB + `-????-??-??.dump -mtime +14 -delete
ExecStart=/usr/bin/pg_dump -Fc -f ` + stateDumpDir + `/` + stateDB + `-%i.dump.new ` + stateDB + `
ExecStartPost=/usr/bin/mv -f ` + stateDumpDir + `/` + stateDB + `-%i.dump.new ` + stateDumpDir + `/` + stateDB + `-%i.dump
`

// stateDumpDays are the instances of the dump service, one timer each.
var stateDumpDays = []string{"Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"}

func stateDumpTimer(day string) string {
	return `[Unit]
Description=Weekly dump of the OpenTofu state database on ` + day + `

[Timer]
OnCalendar=` + day + ` *-*-* 02:00
RandomizedDelaySec=1h
Persistent=true
Unit=tofu-state-backup@` + day + `.service

[Install]
WantedBy=timers.target
`
}

const (
	stateDumpDir = "/var/backups/tofu-state"
	pgdgKeyFile  = "/etc/apt/keyrings/pgdg.asc"
	pgdgSources  = "Types: deb\nURIs: https://apt.postgresql.org/pub/repos/apt\nSuites: trixie-pgdg\nComponents: main\nSigned-By: " + pgdgKeyFile + "\n"
)

// gpgFingerprint returns the fingerprint of the first key in the output
// of "gpg --show-keys --with-colons".
func gpgFingerprint(colons string) string {
	for _, l := range strings.Split(colons, "\n") {
		if f := strings.Split(l, ":"); len(f) > 9 && f[0] == "fpr" {
			return f[9]
		}
	}
	return ""
}

// StateConnString is PG_CONN_STR for the pg backend on the runner.
const StateConnString = "postgres:///" + stateDB + "?host=/var/run/postgresql&sslmode=disable"

// ensureStateDB installs PostgreSQL from apt.postgresql.org (deb822, key
// only for this repository) in the runner container, keeps it on the Unix
// socket, creates the state database and a daily dump. Idempotent.
func (a *app) ensureStateDB(ctx context.Context, s *session, vmid int) error {
	a.step("PostgreSQL %s for the OpenTofu state in container %d", pgMajor, vmid)
	c := s.ctr(vmid, "DEBIAN_FRONTEND=noninteractive")
	if err := c.quiet(ctx, "install", "-d", "-m", "0755", "/etc/apt/keyrings"); err != nil {
		return err
	}
	if err := c.writeFile(ctx, pgdgKeyFile, pgdgKey, 0o644); err != nil {
		return fmt.Errorf("PGDG key: %w", err)
	}
	if err := c.quiet(ctx, "apt-get", "install", "-y", "-q", "--no-install-recommends", "gpg"); err != nil {
		return err
	}
	colons, err := c.output(ctx, "gpg", "--show-keys", "--with-colons", pgdgKeyFile)
	if err != nil {
		return err
	}
	if fp := gpgFingerprint(colons); fp != pgdgFingerprint {
		return fmt.Errorf("unexpected PGDG key fingerprint %q", fp)
	}
	if err := c.writeFile(ctx, "/etc/apt/sources.list.d/pgdg.sources", []byte(pgdgSources), 0o644); err != nil {
		return err
	}
	if err := c.quiet(ctx, "apt-get", "update", "-q"); err != nil {
		return err
	}
	if err := c.quiet(ctx, "apt-get", "install", "-y", "-q", "--no-install-recommends", "postgresql-"+pgMajor); err != nil {
		return err
	}

	// The connection string and all tools below use the default port: the
	// cluster must own it (Debian picks another one if 5432 is taken).
	if port, err := c.output(ctx, "pg_conftool", "-s", pgMajor, "main", "show", "port"); err != nil {
		return err
	} else if port != "5432" {
		return fmt.Errorf("cluster %s/main uses port %s, expected 5432", pgMajor, port)
	}
	pg := s.ctr(vmid, "PGCLUSTER="+pgMajor+"/main")
	unit := "postgresql@" + pgMajor + "-main"
	// Unix socket only: the runner is the only client. Restart only if the
	// running server still listens on TCP.
	if err := pg.quiet(ctx, "pg_conftool", pgMajor, "main", "set", "listen_addresses", ""); err != nil {
		return err
	}
	if err := pg.quiet(ctx, "systemctl", "enable", "--now", unit); err != nil {
		return err
	}
	psql := func(sql string) (string, error) {
		return pg.output(ctx, "runuser", "-u", "postgres", "--", "psql", "-X", "-v", "ON_ERROR_STOP=1", "-tAq", "-c", sql)
	}
	if listen, err := psql("SHOW listen_addresses"); err != nil {
		return err
	} else if listen != "" {
		if err := pg.quiet(ctx, "systemctl", "restart", unit); err != nil {
			return err
		}
	}
	ensure := func(check, create string) error {
		if got, err := psql(check); err != nil || got == "1" {
			return err
		}
		_, err := psql(create)
		return err
	}
	if err := ensure("SELECT 1 FROM pg_roles WHERE rolname = '"+stateRole+"'", "CREATE ROLE "+stateRole+" NOLOGIN"); err != nil {
		return err
	}
	if got, err := psql("SELECT 1 FROM pg_database WHERE datname = '" + stateDB + "'"); err != nil {
		return err
	} else if got != "1" {
		if err := pg.quiet(ctx, "runuser", "-u", "postgres", "--", "createdb", "-O", stateRole, stateDB); err != nil {
			return err
		}
	}
	if _, err := psql("REVOKE ALL ON DATABASE " + stateDB + " FROM PUBLIC"); err != nil {
		return err
	}
	// Every CI user logs in by peer authentication (OS user = role, no
	// password) and acts as the state role, so all objects belong to it.
	for _, u := range []string{"runner", "gitlab-runner"} {
		if ok, err := c.test(ctx, "id", u); err != nil {
			return err
		} else if !ok {
			continue
		}
		if err := ensure("SELECT 1 FROM pg_roles WHERE rolname = '"+u+"'", `CREATE ROLE "`+u+`" LOGIN`); err != nil {
			return err
		}
		for _, sql := range []string{`GRANT ` + stateRole + ` TO "` + u + `"`, `ALTER ROLE "` + u + `" SET role = '` + stateRole + `'`} {
			if _, err := psql(sql); err != nil {
				return err
			}
		}
		// Check the login the CI jobs use (peer auth, role switch).
		who, err := s.ctr(vmid).output(ctx, "runuser", "-u", u, "--", "psql", "-X", "-tA", "-h", "/var/run/postgresql", "-p", "5432",
			"-d", stateDB, "-c", "SELECT current_user || chr(32) || system_user")
		if err != nil {
			return err
		}
		if who != stateRole+" peer:"+u {
			return fmt.Errorf("peer login as %s failed: %s", u, who)
		}
		a.info("state access for %s", u)
	}

	if err := c.quiet(ctx, "install", "-d", "-m", "0700", "-o", "postgres", "-g", "postgres", stateDumpDir); err != nil {
		return err
	}
	// Replaces the former single daily unit (dated dumps).
	if ok, err := c.test(ctx, "test", "-e", "/etc/systemd/system/tofu-state-backup.timer"); err != nil {
		return err
	} else if ok {
		if err := c.quiet(ctx, "systemctl", "disable", "--now", "tofu-state-backup.timer"); err != nil {
			return err
		}
		if err := c.quiet(ctx, "rm", "-f", "/etc/systemd/system/tofu-state-backup.timer", "/etc/systemd/system/tofu-state-backup.service"); err != nil {
			return err
		}
	}
	units := map[string]string{"tofu-state-backup@.service": stateDumpService}
	timers := []string{}
	for _, d := range stateDumpDays {
		name := "tofu-state-backup-" + d + ".timer"
		units[name] = stateDumpTimer(d)
		timers = append(timers, name)
	}
	for name, content := range units {
		if err := c.writeFile(ctx, "/etc/systemd/system/"+name, []byte(content), 0o644); err != nil {
			return err
		}
	}
	if err := c.quiet(ctx, "systemctl", "daemon-reload"); err != nil {
		return err
	}
	if err := c.quiet(ctx, append([]string{"systemctl", "enable", "--now"}, timers...)...); err != nil {
		return err
	}
	version, err := psql("SHOW server_version")
	if err != nil {
		return err
	}
	a.ok("PostgreSQL %s ready, database %s; CI jobs use PG_CONN_STR=%s", version, stateDB, StateConnString)
	a.info("daily dumps %s/%s-<weekday>.dump stay in this container: back the container up (vzdump)", stateDumpDir, stateDB)
	return nil
}
