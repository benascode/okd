package cli

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

// fakeRunner records the commands and plays site.yml's state report.
type fakeRunner struct {
	calls     []string
	state     string // written by site.yml
	file      string
	bootstrap bool   // bootstrap node in the OpenTofu state
	plan      string // JSON of tofu show
}

func (f *fakeRunner) Run(_ context.Context, _ string, _ []string, name string, args ...string) ([]byte, error) {
	f.calls = append(f.calls, filepath.Base(name)+" "+strings.Join(args, " "))
	if name == "ansible-playbook" && slices.Contains(args, "playbooks/site.yml") {
		return nil, os.WriteFile(f.file, []byte(f.state+"\n"), 0o600)
	}
	if name == "tofu" && slices.Contains(args, "list") {
		if f.state == "" && !f.bootstrap {
			return nil, errors.New("exit status 1: " + noState + "!")
		}
		if f.bootstrap {
			return []byte("proxmox_virtual_environment_vm.node[\"okd-master-01\"]\n" + bootstrapResource + "\n"), nil
		}
		return []byte("proxmox_virtual_environment_vm.node[\"okd-master-01\"]\n"), nil
	}
	if name == "tofu" && slices.Contains(args, "show") {
		if f.plan == "" {
			return []byte(`{"resource_changes":[]}`), nil
		}
		return []byte(f.plan), nil
	}
	if name == "tofu" && slices.Contains(args, "output") {
		return []byte(`[]`), nil
	}
	return nil, nil
}

func runFake(t *testing.T, f *fakeRunner, action string) ([]string, error) {
	return runFakeTopology(t, f, action, true)
}

func runFakeTopology(t *testing.T, f *fakeRunner, action string, ha bool) ([]string, error) {
	t.Helper()
	dir := t.TempDir()
	f.file = filepath.Join(dir, "state")
	if err := os.MkdirAll(filepath.Join(dir, "ansible", "inventory"), 0o700); err != nil {
		t.Fatal(err)
	}
	p := deployPaths{root: dir, varFile: filepath.Join(dir, "v.json"), stateFile: f.file, plan: filepath.Join(dir, "plan"), okdctl: "/bin/okdctl", ha: ha}
	err := deploy(context.Background(), f, p, action, func(context.Context) error {
		f.calls = append(f.calls, "keyctl")
		return nil
	})
	var short []string
	for _, c := range f.calls {
		switch {
		case strings.Contains(c, " plan ") && strings.Contains(c, "bootstrap=true"):
			short = append(short, "plan+bootstrap")
		case strings.Contains(c, " apply -auto-approve") && strings.Contains(c, "bootstrap=true"):
			short = append(short, "apply+bootstrap")
		case strings.Contains(c, " apply -auto-approve"):
			short = append(short, "apply-bootstrap")
		case strings.HasPrefix(c, "tofu"):
			short = append(short, strings.Fields(c)[2])
		case strings.HasPrefix(c, "ansible-playbook"):
			s := strings.TrimPrefix(strings.TrimSuffix(strings.Fields(c)[3], ".yml"), "playbooks/")
			if strings.Contains(c, "okd_phase=") {
				s += ":" + strings.SplitN(c, "okd_phase=", 2)[1]
			}
			short = append(short, s)
		case strings.HasPrefix(c, "okdctl"):
			short = append(short, "start")
		case strings.HasPrefix(c, "ansible-galaxy"):
			short = append(short, "galaxy")
		default:
			short = append(short, strings.Fields(c)[0])
		}
	}
	return short, err
}

func TestDeploySequence(t *testing.T) {
	const pre = "init state galaxy "
	cases := map[string]struct {
		action, state string
		bootstrap     bool
		want          string
	}{
		"plan":    {"plan", "", false, "init state plan"},
		"destroy": {"destroy", "", false, "init state destroy"},
		"new cluster": {"apply", "new", false, pre + "plan show apply keyctl site plan+bootstrap show apply site output start " +
			"install:bootstrap plan show apply site install:finish post-install"},
		// Stopped while waiting for the bootstrap: the node stays.
		"resume bootstrap": {"apply", "new", true, pre + "plan+bootstrap show apply keyctl site output start " +
			"install:bootstrap plan show apply site install:finish post-install"},
		// Stopped after the bootstrap: remove the node, never recreate it.
		"resume after bootstrap": {"apply", "bootstrapped", true, pre + "plan+bootstrap show apply keyctl site " +
			"plan show apply site output start install:finish post-install"},
		"installed": {"apply", "installed", false, pre + "plan show apply keyctl site output start install:finish post-install"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			got, err := runFake(t, &fakeRunner{state: c.state, bootstrap: c.bootstrap}, c.action)
			if err != nil {
				t.Fatal(err)
			}
			if s := strings.Join(got, " "); s != c.want {
				t.Fatalf("sequence\n got %s\nwant %s", s, c.want)
			}
		})
	}
}

func TestDeploySNONewCluster(t *testing.T) {
	got, err := runFakeTopology(t, &fakeRunner{state: "new"}, "apply", false)
	if err != nil {
		t.Fatal(err)
	}
	want := "init state galaxy plan show apply keyctl site output start install:bootstrap install:finish post-install"
	if s := strings.Join(got, " "); s != want {
		t.Fatalf("sequence\n got %s\nwant %s", s, want)
	}
}

func TestDeployRefusesContainerReplacement(t *testing.T) {
	f := &fakeRunner{state: "installed", plan: `{"resource_changes":[
		{"address":"proxmox_virtual_environment_container.helper","type":"proxmox_virtual_environment_container","change":{"actions":["delete","create"]}}]}`}
	if _, err := runFake(t, f, "apply"); err == nil || !strings.Contains(err.Error(), "container") {
		t.Fatalf("err = %v", err)
	}
}

func TestDeployDrainsLeavingWorker(t *testing.T) {
	f := &fakeRunner{state: "installed", plan: `{"resource_changes":[
		{"type":"proxmox_virtual_environment_vm","index":"okd-worker-03","change":{"actions":["delete"],"before":{"name":"okd-worker-03"}}},
		{"type":"proxmox_virtual_environment_vm","index":"okd-bootstrap","change":{"actions":["delete"],"before":{"name":"okd-bootstrap"}}}]}`}
	got, err := runFake(t, f, "apply")
	if err != nil {
		t.Fatal(err)
	}
	s := strings.Join(got, " ")
	if !strings.Contains(s, "show output decommission apply") {
		t.Fatalf("worker not drained before the apply: %s", s)
	}
	if !strings.Contains(strings.Join(f.calls, "\n"), `{"decommission":["okd-worker-03"]}`) {
		t.Fatalf("wrong node list:\n%s", strings.Join(f.calls, "\n"))
	}
}

func TestDeployRefusesControlPlaneChange(t *testing.T) {
	f := &fakeRunner{state: "installed", plan: `{"resource_changes":[
		{"type":"proxmox_virtual_environment_vm","index":"okd-master-02","change":{"actions":["delete","create"],"before":{"name":"okd-master-02"}}}]}`}
	got, err := runFake(t, f, "apply")
	if err == nil || !strings.Contains(err.Error(), "okd-master-02") {
		t.Fatalf("err = %v", err)
	}
	if slices.Contains(got, "apply") {
		t.Fatalf("applied anyway: %v", got)
	}
}

func TestDeployRefusesUnknownVMChange(t *testing.T) {
	f := &fakeRunner{state: "installed", plan: `{"resource_changes":[
		{"type":"proxmox_virtual_environment_vm","index":"master-2","change":{"actions":["delete","create"],"before":{"name":"master-2"}}}]}`}
	got, err := runFake(t, f, "apply")
	if err == nil || !strings.Contains(err.Error(), "master-2") {
		t.Fatalf("err = %v", err)
	}
	if slices.Contains(got, "apply") {
		t.Fatalf("applied anyway: %v", got)
	}
}

func TestReadDeployEnv(t *testing.T) {
	t.Setenv("BASE_DOMAIN", "example.com")
	t.Setenv("OKD_ADMIN_USER", "admin")
	t.Setenv("OKD_ADMIN_PASSWORD", "test-password-not-a-secret")
	t.Setenv("OKD_TOPOLOGY", "")
	t.Setenv("OKD_WORKERS", "")
	e, err := readDeployEnv()
	if err != nil || e.Topology != "ha" || e.Workers != 2 || e.ClusterName != "okd" {
		t.Fatalf("%+v %v", e, err)
	}
	t.Setenv("OKD_TOPOLOGY", "sno")
	t.Setenv("OKD_WORKERS", "3")
	if e, err = readDeployEnv(); err != nil || e.Topology != "sno" || e.Workers != 3 {
		t.Fatalf("%+v %v", e, err)
	}
	for k, v := range map[string]string{"OKD_TOPOLOGY": "compact", "OKD_WORKERS": "1"} {
		t.Run(k, func(t *testing.T) {
			t.Setenv(k, v)
			if _, err := readDeployEnv(); err == nil {
				t.Fatalf("%s=%s accepted", k, v)
			}
		})
	}
	t.Setenv("BASE_DOMAIN", "")
	if _, err := readDeployEnv(); err == nil || !strings.Contains(err.Error(), "BASE_DOMAIN") {
		t.Fatalf("missing BASE_DOMAIN: %v", err)
	}
}

func TestCheckAdminUser(t *testing.T) {
	if err := checkAdminUser("ops.admin", "test-password-not-a-secret"); err != nil {
		t.Fatal(err)
	}
	for _, c := range [][2]string{{"", "test-password-not-a-secret"}, {"admin", ""}, {"Admin", "test-password-not-a-secret"},
		{"akadmin", "test-password-not-a-secret"}, {"kubeadmin", "test-password-not-a-secret"}, {"system-x", "test-password-not-a-secret"}, {"admin", "short"}} {
		if err := checkAdminUser(c[0], c[1]); err == nil {
			t.Fatalf("%q accepted", c[0])
		}
	}
}

func TestParseAdminKeys(t *testing.T) {
	k1, k2 := testPubKey(t)+" a", testPubKey(t)+" b"
	keys, err := parseAdminKeys(k1 + "\n\n" + k2 + "\n")
	if err != nil || len(keys) != 2 {
		t.Fatalf("%v %v", keys, err)
	}
	for _, bad := range []string{"not a key", "ssh-ed25519 AAAA truncated", `from="x" ` + k1} {
		if _, err := parseAdminKeys(bad); err == nil {
			t.Fatalf("%q accepted", bad)
		}
	}
}

func TestTfvars(t *testing.T) {
	n, err := parseNetworks("172.16.50.0/24", "172.16.60.0/24", "10.255.0.0/24")
	if err != nil {
		t.Fatal(err)
	}
	a := &app{infra: newLayout("", n)}
	a.opts.storage = "fast"
	data, err := a.tfvars(deployEnv{Topology: "sno", Workers: 2}, []string{"pve-a", "pve-b"})
	if err != nil {
		t.Fatal(err)
	}
	for _, w := range []string{`"okd_network": "172.16.50.0/24"`, `"topology": "sno"`, `"vm_storage": "fast"`, `"pve-b"`} {
		if !strings.Contains(string(data), w) {
			t.Errorf("missing %s in\n%s", w, data)
		}
	}
}

func testPubKey(t *testing.T) string {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	k, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(k)))
}

func TestLeavingNodesRefusesRenamedState(t *testing.T) {
	plan := `{"resource_changes":[{"address":"x","type":"proxmox_virtual_environment_vm","index":"okd-bootstrap","change":{"actions":["delete"],"before":{"name":"okd-master-01"}}}]}`
	if _, err := leavingNodes([]byte(plan)); err == nil {
		t.Fatal("a VM whose state name differs from its key was accepted")
	}
}
