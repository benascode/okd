package pve

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestDecodePveshOutput(t *testing.T) {
	var upid string
	out := []byte("downloading...\nprogress 50%\n\"UPID:n1:0001:task:\"\n")
	if err := decodePveshOutput(out, &upid); err != nil || upid != "UPID:n1:0001:task:" {
		t.Fatalf("got %q, %v", upid, err)
	}
	var v struct{ Version string }
	if err := decodePveshOutput([]byte(`{"version":"9.3.1"}`), &v); err != nil || v.Version != "9.3.1" {
		t.Fatalf("plain JSON: %+v %v", v, err)
	}
}

func TestCommandUnescapesPath(t *testing.T) {
	cmd, err := Command("DELETE", "/nodes/n1/storage/local/content/"+url.PathEscape("local:iso/x.iso"), nil)
	if err != nil || !strings.Contains(cmd, "/content/local:iso/x.iso ") {
		t.Fatalf("got %s, %v", cmd, err)
	}
}

func TestCommandQuoting(t *testing.T) {
	cmd, err := Command("POST", "/nodes/n1/qemu", url.Values{
		"name":    {"x"},
		"sshkeys": {"ssh-ed25519 AAA iac"},
		"net0":    {"virtio,bridge=vmbr1"},
	})
	if err != nil {
		t.Fatal(err)
	}
	want := `pvesh create /nodes/n1/qemu --output-format json --name x --net0 virtio,bridge=vmbr1 --sshkeys 'ssh-ed25519 AAA iac'`
	if cmd != want {
		t.Fatalf("got  %s\nwant %s", cmd, want)
	}
	if _, err := Command("PATCH", "/x", nil); err == nil {
		t.Fatal("expected error for unsupported method")
	}
}

func TestNotFound(t *testing.T) {
	cases := map[error]bool{
		&APIError{Status: 404, Message: "x"}:                               true,
		&APIError{Status: 500, Message: "role 'X' does not exist"}:         true,
		&APIError{Status: 500, Message: "No such user ('a@pve')"}:          true,
		&APIError{Status: 400, Message: "iface: interface does not exist"}: true,
		&APIError{Status: 500, Message: "permission denied"}:               false,
		errors.New("does not exist"):                                       false,
		nil:                                                                false,
	}
	for err, want := range cases {
		if got := NotFound(err); got != want {
			t.Errorf("NotFound(%v) = %v, want %v", err, got, want)
		}
	}
}

type fakeTransport struct {
	name  string
	err   error
	calls int
}

func (f *fakeTransport) Name() string     { return f.name }
func (f *fakeTransport) RetryReads() bool { return f.name == "api" }
func (f *fakeTransport) Do(_ context.Context, _, _ string, _ url.Values, _ any) error {
	f.calls++
	return f.err
}

func TestClientFallback(t *testing.T) {
	primary := &fakeTransport{name: "api", err: &TransportError{Err: errors.New("down")}}
	fallback := &fakeTransport{name: "ssh"}
	var log strings.Builder
	c := NewClient(primary, fallback, &log)
	c.retries = []time.Duration{0, 0}
	for range 2 {
		if err := c.Get(context.Background(), "/version", nil, nil); err != nil {
			t.Fatal(err)
		}
	}
	if primary.calls != 3 || fallback.calls != 2 { // 1 try + 2 retries
		t.Fatalf("calls primary=%d fallback=%d", primary.calls, fallback.calls)
	}
	if !strings.Contains(log.String(), "falling back") {
		t.Errorf("no fallback notice: %q", log.String())
	}
}

func TestClientNoFallbackForWrites(t *testing.T) {
	primary := &fakeTransport{name: "api", err: &TransportError{Err: errors.New("timeout")}}
	fallback := &fakeTransport{name: "ssh"}
	c := NewClient(primary, fallback, nil)
	c.retries = []time.Duration{0, 0}
	if err := c.Post(context.Background(), "/access/users", nil, nil); err == nil {
		t.Fatal("expected the transport error for a write")
	}
	if primary.calls != 1 || fallback.calls != 0 {
		t.Fatal("writes must not be replayed over the fallback")
	}
}

// flakyTransport fails with a TransportError for the first n calls.
type flakyTransport struct {
	fakeTransport
	failures int
}

func (f *flakyTransport) Do(_ context.Context, _, _ string, _ url.Values, _ any) error {
	f.calls++
	if f.calls <= f.failures {
		return &TransportError{Err: errors.New("EOF")}
	}
	return nil
}

func TestClientRetriesBeforeFallback(t *testing.T) {
	primary := &flakyTransport{fakeTransport: fakeTransport{name: "api"}, failures: 1}
	fallback := &fakeTransport{name: "ssh"}
	var log strings.Builder
	c := NewClient(primary, fallback, &log)
	c.retries = []time.Duration{0, 0}
	if err := c.Get(context.Background(), "/cluster/tasks", nil, nil); err != nil {
		t.Fatal(err)
	}
	if primary.calls != 2 || fallback.calls != 0 || log.Len() != 0 {
		t.Fatalf("calls primary=%d fallback=%d log=%q", primary.calls, fallback.calls, log.String())
	}
	// Still on the primary afterwards.
	if err := c.Get(context.Background(), "/version", nil, nil); err != nil || primary.calls != 3 {
		t.Fatalf("second call: err=%v primary=%d", err, primary.calls)
	}
}

func TestClientNoRetryOnPermanent(t *testing.T) {
	primary := &fakeTransport{name: "api", err: &TransportError{Err: errors.New("401"), Permanent: true}}
	fallback := &fakeTransport{name: "ssh"}
	c := NewClient(primary, fallback, nil)
	c.retries = []time.Duration{0, 0}
	if err := c.Get(context.Background(), "/version", nil, nil); err != nil {
		t.Fatal(err)
	}
	if primary.calls != 1 || fallback.calls != 1 {
		t.Fatalf("calls primary=%d fallback=%d", primary.calls, fallback.calls)
	}
}

func TestClientNoRetryOnSSH(t *testing.T) {
	ssh := &fakeTransport{name: "ssh", err: &TransportError{Err: errors.New("no key")}}
	c := NewClient(ssh, nil, nil)
	c.retries = []time.Duration{0, 0}
	_ = c.Get(context.Background(), "/version", nil, nil)
	if ssh.calls != 1 {
		t.Fatalf("ssh calls = %d, want 1", ssh.calls)
	}
}

// cancelOnCall cancels the context during its call and fails like an
// interrupted request.
type cancelOnCall struct {
	fakeTransport
	cancel context.CancelFunc
}

func (f *cancelOnCall) Do(_ context.Context, _, _ string, _ url.Values, _ any) error {
	f.calls++
	if f.calls == 1 {
		f.cancel()
		return &TransportError{Err: context.Canceled}
	}
	return nil
}

func TestClientCancelKeepsPrimary(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	primary := &cancelOnCall{fakeTransport: fakeTransport{name: "api"}, cancel: cancel}
	fallback := &fakeTransport{name: "ssh"}
	c := NewClient(primary, fallback, nil)
	c.retries = []time.Duration{0}
	if err := c.Get(ctx, "/version", nil, nil); !errors.Is(err, context.Canceled) {
		t.Fatalf("want context.Canceled, got %v", err)
	}
	if err := c.Get(context.Background(), "/version", nil, nil); err != nil || fallback.calls != 0 || primary.calls != 2 {
		t.Fatalf("session moved to fallback: err=%v primary=%d fallback=%d", err, primary.calls, fallback.calls)
	}
}

func TestClientRetryHonoursContext(t *testing.T) {
	primary := &fakeTransport{name: "api", err: &TransportError{Err: errors.New("EOF")}}
	c := NewClient(primary, &fakeTransport{name: "ssh"}, nil)
	c.retries = []time.Duration{time.Hour}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := c.Get(ctx, "/version", nil, nil); !errors.Is(err, context.Canceled) {
		t.Fatalf("want context.Canceled, got %v", err)
	}
}

func TestClientNoFallbackOnAPIError(t *testing.T) {
	primary := &fakeTransport{name: "api", err: &APIError{Status: 500, Message: "bad"}}
	fallback := &fakeTransport{name: "ssh"}
	c := NewClient(primary, fallback, nil)
	if err := c.Get(context.Background(), "/x", nil, nil); err == nil {
		t.Fatal("expected API error")
	}
	if fallback.calls != 0 {
		t.Fatal("API errors must not trigger the fallback")
	}
}

func TestHTTPSTokenAndErrors(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "PVEAPIToken=u@pve!t=s" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		switch r.URL.Path {
		case "/api2/json/version":
			_, _ = w.Write([]byte(`{"data":{"version":"9.3.1"}}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	h, err := NewHTTPS(srv.URL+"/api2/json", HTTPSOptions{})
	if err != nil {
		t.Fatal(err)
	}
	h.UseToken("u@pve!t", "s")
	c := NewClient(h, nil, nil)
	var v struct {
		Version string `json:"version"`
	}
	if err := c.Get(context.Background(), "/version", nil, &v); err != nil || v.Version != "9.3.1" {
		t.Fatalf("version = %q, %v", v.Version, err)
	}

	h.UseToken("u@pve!t", "wrong")
	var terr *TransportError
	if err := c.Get(context.Background(), "/version", nil, nil); !errors.As(err, &terr) {
		t.Fatalf("expected TransportError for 401, got %v", err)
	}
}

func TestHTTPSFingerprint(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"data":{"version":"9"}}`))
	}))
	defer srv.Close()
	h, err := NewHTTPS(srv.URL+"/api2/json", HTTPSOptions{Fingerprint: strings.Repeat("00", 32)})
	if err != nil {
		t.Fatal(err)
	}
	var terr *TransportError
	if err := h.Do(context.Background(), "GET", "/version", nil, nil); !errors.As(err, &terr) || !terr.Permanent {
		t.Fatalf("expected permanent fingerprint mismatch, got %v", err)
	}
}

// scripted answers calls with fn and records them as "METHOD path".
type scripted struct {
	calls []string
	fn    func(method, path string, out any) error
}

func (s *scripted) Name() string { return "api" }
func (s *scripted) Do(_ context.Context, method, path string, _ url.Values, out any) error {
	s.calls = append(s.calls, method+" "+path)
	return s.fn(method, path, out)
}

func TestEnsureUser(t *testing.T) {
	for _, tc := range []struct {
		name, user string // user: "", "ok", "disabled"
		wantErr    bool
		want       string
	}{
		{name: "fresh", want: "POST /access/users"},
		{name: "existing", user: "ok", want: "PUT /access/acl"},
		{name: "disabled user", user: "disabled", wantErr: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tr := &scripted{fn: func(method, path string, out any) error {
				switch {
				case method == "GET" && path == "/access/users/iac@pve":
					if tc.user == "" {
						return &APIError{Status: 500, Message: "no such user ('iac@pve')"}
					}
					if tc.user == "disabled" {
						return decodeData([]byte(`{"data":{"enable":0}}`), out)
					}
				case method == "GET" && path == "/access/acl":
					return decodeData([]byte(`{"data":[]}`), out)
				}
				return nil
			}}
			err := NewClient(tr, nil, nil).EnsureUser(context.Background(), "iac@pve", []Grant{{Path: "/pool/p", Role: "IaCRole"}})
			calls := strings.Join(tr.calls, "\n")
			if tc.wantErr != (err != nil) {
				t.Fatalf("err=%v\n%s", err, calls)
			}
			if !tc.wantErr && !strings.Contains(calls, tc.want) {
				t.Fatalf("missing %q\n%s", tc.want, calls)
			}
		})
	}
}

func TestEnsureACLs(t *testing.T) {
	var changes []string
	tr := &scripted{fn: func(method, path string, out any) error {
		if method == "GET" && path == "/access/acl" {
			return decodeData([]byte(`{"data":[
				{"path":"/","type":"user","ugid":"iac@pve","roleid":"IaCRole"},
				{"path":"/","type":"token","ugid":"iac@pve!run1","roleid":"IaCRole"},
				{"path":"/pool/p","type":"token","ugid":"iac@pve!run1","roleid":"IaCRole"},
				{"path":"/","type":"user","ugid":"other@pve","roleid":"IaCRole"}]}`), out)
		}
		return nil
	}}
	c := NewClient(&paramRecorder{scripted: tr, changes: &changes}, nil, nil)
	grants := []Grant{{Path: "/pool/p", Role: "IaCRole"}, {Path: "/", Role: "Audit"}}
	if err := c.ensureACLs(context.Background(), "tokens", "iac@pve!run1", grants); err != nil {
		t.Fatal(err)
	}
	// The broad grant goes, the scoped one stays, the missing one comes.
	if got := strings.Join(changes, ","); got != "delete tokens=iac@pve!run1 / IaCRole,add tokens=iac@pve!run1 / Audit" {
		t.Fatalf("changes %s", got)
	}
}

func TestCreateRunToken(t *testing.T) {
	tr := &scripted{fn: func(method, path string, out any) error {
		switch {
		case method == "GET" && path == "/access/users/iac@pve/token":
			return decodeData([]byte(`{"data":[{"tokenid":"run-1","expire":1},{"tokenid":"run-2","expire":0},{"tokenid":"manual","expire":1}]}`), out)
		case method == "GET" && path == "/access/acl":
			return decodeData([]byte(`{"data":[]}`), out)
		case method == "POST" && strings.HasPrefix(path, "/access/users/iac@pve/token/run-"):
			*(out.(*Token)) = Token{ID: "iac@pve!" + strings.TrimPrefix(path, "/access/users/iac@pve/token/"), Secret: "s"}
		}
		return nil
	}}
	tok, name, err := NewClient(tr, nil, nil).CreateRunToken(context.Background(), "iac@pve", "run-", time.Hour, []Grant{{Path: "/", Role: "Audit"}})
	if err != nil || tok.Secret != "s" || !strings.HasPrefix(name, "run-") {
		t.Fatalf("%v %v %v", tok, name, err)
	}
	calls := strings.Join(tr.calls, "\n")
	// Only expired tokens with the prefix are pruned.
	if !strings.Contains(calls, "DELETE /access/users/iac@pve/token/run-1") ||
		strings.Contains(calls, "token/run-2\n") || strings.Contains(calls, "token/manual") {
		t.Fatalf("pruning wrong:\n%s", calls)
	}
}

// paramRecorder records the ACL changes of a scripted transport.
type paramRecorder struct {
	*scripted
	changes *[]string
}

func (p *paramRecorder) Do(ctx context.Context, method, path string, params url.Values, out any) error {
	if method == "PUT" && path == "/access/acl" {
		op := "add"
		if params.Get("delete") == "1" {
			op = "delete"
		}
		for _, k := range []string{"users", "tokens"} {
			if v := params.Get(k); v != "" {
				*p.changes = append(*p.changes, op+" "+k+"="+v+" "+params.Get("path")+" "+params.Get("roles"))
			}
		}
	}
	return p.scripted.Do(ctx, method, path, params, out)
}

func TestFingerprintValidated(t *testing.T) {
	for _, fp := range []string{" ", "abc", strings.Repeat("zz", 32)} {
		if _, err := NewHTTPS("pve.example.com", HTTPSOptions{Fingerprint: fp}); err == nil {
			t.Errorf("fingerprint %q accepted", fp)
		}
	}
	if _, err := NewHTTPS("pve.example.com", HTTPSOptions{Fingerprint: strings.Repeat("AB:", 31) + "AB"}); err != nil {
		t.Fatal(err)
	}
}
