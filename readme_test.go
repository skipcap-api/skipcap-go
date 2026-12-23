package skipcap

// Every ```go block of README.md is formatted, built and run against a fake
// API. A block with "package main" is a program of its own; the others run
// in one program with the client of the quick start and a ctx.

import (
	"fmt"
	"go/format"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
)

const snippetPrelude = `package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	skipcap "github.com/skipcap-api/skipcap-go"
)

var (
	_ = errors.New
	_ = fmt.Sprint
	_ = url.Values{}
	_ = os.Getenv
	_ = time.Second
	_ sync.WaitGroup
)

// targetSite stands for the site the examples send their tokens to.
type targetSite struct{}

func (targetSite) RoundTrip(r *http.Request) (*http.Response, error) {
	return &http.Response{StatusCode: 200, Header: http.Header{}, Body: io.NopCloser(strings.NewReader("ok")), Request: r}, nil
}
`

func readmeBlocks(t *testing.T) []string {
	t.Helper()
	data, err := os.ReadFile("README.md")
	if err != nil {
		t.Fatal(err)
	}
	var blocks []string
	for _, m := range regexp.MustCompile("(?s)```go\n(.*?)```").FindAllStringSubmatch(string(data), -1) {
		blocks = append(blocks, m[1])
	}
	if len(blocks) < 12 {
		t.Fatalf("only %d examples in README.md", len(blocks))
	}
	return blocks
}

func indent(code string) string {
	lines := strings.Split(strings.TrimRight(code, "\n"), "\n")
	for i, line := range lines {
		if line != "" {
			lines[i] = "\t" + line
		}
	}
	return strings.Join(lines, "\n")
}

func TestReadmeIsFormatted(t *testing.T) {
	for i, block := range readmeBlocks(t) {
		source := block
		if !strings.Contains(block, "package main") {
			source = "package p\n\nfunc f() {\n" + indent(block) + "\n}\n"
		}
		formatted, err := format.Source([]byte(source))
		if err != nil {
			t.Fatalf("example %d: %v", i+1, err)
		}
		if string(formatted) != source {
			t.Fatalf("example %d is not gofmt-formatted:\n%s", i+1, formatted)
		}
	}
}

func TestReadmeExamplesRun(t *testing.T) {
	if testing.Short() {
		t.Skip("builds programs")
	}
	goTool, err := exec.LookPath("go")
	if err != nil {
		t.Skip("no go tool")
	}
	module, err := filepath.Abs(".")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	write := func(path, content string) {
		t.Helper()
		path = filepath.Join(dir, path)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("go.mod", "module readme\n\ngo 1.26\n\nrequire github.com/skipcap-api/skipcap-go v0.0.0\n\n"+
		"replace github.com/skipcap-api/skipcap-go => "+module+"\n")
	write("captcha.png", "PNG captcha")
	write("grid.png", "PNG grid")

	var programs []string
	snippets := snippetPrelude
	main := "\nfunc main() {\n\thttp.DefaultTransport = targetSite{}\n\tctx := context.Background()\n" +
		"\tclient, err := skipcap.NewClient()\n\tif err != nil {\n\t\tlog.Fatal(err)\n\t}\n"
	for i, block := range readmeBlocks(t) {
		if strings.Contains(block, "package main") {
			name := fmt.Sprintf("example%d", i+1)
			write(filepath.Join(name, "main.go"), block)
			programs = append(programs, name)
			continue
		}
		snippets += fmt.Sprintf("\nfunc example%d(ctx context.Context, client *skipcap.Client) {\n%s\n}\n", i+1, indent(block))
		main += fmt.Sprintf("\texample%d(ctx, client)\n", i+1)
	}
	write(filepath.Join("snippets", "main.go"), snippets+main+"}\n")
	programs = append(programs, "snippets")

	api := &readmeAPI{paths: map[string]int{}}
	server := httptest.NewServer(api)
	defer server.Close()

	env := append(os.Environ(), "GOWORK=off", "GOFLAGS=-mod=mod", "GOPROXY=off", "GOTOOLCHAIN=local")
	build := exec.Command(goTool, "build", "-o", filepath.Join(dir, "bin")+string(filepath.Separator), "./...")
	build.Dir, build.Env = dir, env
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build: %v\n%s", err, out)
	}
	for _, name := range programs {
		run := exec.Command(filepath.Join(dir, "bin", name))
		run.Dir = dir
		run.Env = append(env, "SKIPCAP_API_KEY=sk_readme", "MY_SKIPCAP_KEY=sk_readme", "SKIPCAP_BASE_URL="+server.URL)
		if out, err := run.CombinedOutput(); err != nil {
			t.Fatalf("%s: %v\n%s", name, err, out)
		}
	}
	for _, path := range []string{"/api/solve", "/api/submit", "/api/result", "/api/report", "/api/balance"} {
		if api.count(path) == 0 {
			t.Fatalf("no example calls %s", path)
		}
	}
}

type readmeAPI struct {
	mu    sync.Mutex
	paths map[string]int
}

func (api *readmeAPI) count(path string) int {
	api.mu.Lock()
	defer api.mu.Unlock()
	return api.paths[path]
}

func (api *readmeAPI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	api.mu.Lock()
	api.paths[r.URL.Path]++
	api.mu.Unlock()
	if r.Header.Get("Authorization") != "Bearer sk_readme" {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	switch r.URL.Path {
	case "/api/submit":
		fmt.Fprintf(w, `{"task_id":"task_01HREADME","status":"processing"}`)
	case "/api/report":
		fmt.Fprintf(w, `{"task_id":"task_01HREADME","result":"good","status":"recorded"}`)
	case "/api/balance":
		fmt.Fprintf(w, `{"currency":"USD","limited":true,"real":"9.4820","bonus":"0.6000","frozen":"0.0000",`+
			`"available":"10.0700","bonus_expires_at":"2027-11-27T10:00:00Z","bonus_expiring":"0.6000"}`)
	default:
		fmt.Fprintf(w, `{"task_id":"task_01HREADME","status":"completed","answer":"ANSWER",`+
			`"metadata":{"solve_time_ms":210,"user_agent":"Mozilla/5.0"}}`)
	}
}
