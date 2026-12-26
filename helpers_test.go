package skipcap

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"sync"
	"syscall"
	"testing"
	"time"
)

const (
	testKey   = "sk_test_9f8e7d6c5b4a_secret"
	testTask  = "task_01HTESTTASK"
	testReqID = "req_0123456789abcdef0123456789abcdef"
)

var (
	v2Site        = RecaptchaV2Task{SiteKey: "6Le-test-key", PageURL: "https://example.com/login"}
	turnstileSite = TurnstileTask{SiteKey: "0x4AAAAAAAtest", PageURL: "https://example.com/"}
)

// answer is what the fake API does with one request.
type answer struct {
	status int
	body   string
	header map[string]string
	// refuse fails to connect; drop closes the connection without an answer;
	// hang answers nothing until the request ends.
	refuse, drop, hang bool
	// cut sends the status and a part of the body, then closes the connection.
	cut bool
	// advance moves the fake clock before the answer.
	advance time.Duration
}

func respond(status int, body string) answer { return answer{status: status, body: body} }

func completed(answerText string) answer {
	return respond(200, fmt.Sprintf(`{"task_id":%q,"status":"completed","answer":%q,"metadata":{"solve_time_ms":210},"billing":{"charged":true}}`, testTask, answerText))
}

func completedWith(answerText, metadata string) answer {
	return respond(200, fmt.Sprintf(`{"task_id":%q,"status":"completed","answer":%q,"metadata":%s}`,
		testTask, answerText, metadata))
}

func failed(reason string) answer {
	return failedCode("solver_error", reason)
}

func failedCode(code, message string) answer {
	return respond(200, fmt.Sprintf(`{"task_id":%q,"status":"failed","error":{"code":%q,"message":%q}}`,
		testTask, code, message))
}

func processing() answer {
	return respond(200, fmt.Sprintf(`{"task_id":%q,"status":"processing"}`, testTask))
}

func apiErr(status int, code string) answer {
	return respond(status, fmt.Sprintf(`{"error":{"code":%q,"message":"%s message"}}`, code, code))
}

func limited(retryAfter string) answer {
	a := apiErr(429, CodeErrorRateLimit)
	a.header = map[string]string{"Retry-After": retryAfter}
	return a
}

func solveTimeout() answer {
	return respond(504, fmt.Sprintf(`{"task_id":%q,"error":{"code":"solve_timeout","message":"not ready"}}`, testTask))
}

type call struct {
	method string
	path   string
	query  url.Values
	header http.Header
	body   []byte
	at     time.Duration
}

func (c call) target() string { return c.method + " " + c.path }

// fakeClock replaces time in the client: pauses pass at once.
type fakeClock struct {
	mu     sync.Mutex
	start  time.Time
	t      time.Time
	sleeps []time.Duration
	// onSleep, if set, runs before each pause returns.
	onSleep func()
}

func newClock() *fakeClock {
	start := time.Now()
	return &fakeClock{start: start, t: start}
}

func (f *fakeClock) now() time.Time {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.t
}

func (f *fakeClock) advance(d time.Duration) {
	f.mu.Lock()
	f.t = f.t.Add(d)
	f.mu.Unlock()
}

func (f *fakeClock) sleep(ctx context.Context, d time.Duration) error {
	f.mu.Lock()
	f.sleeps = append(f.sleeps, d)
	f.t = f.t.Add(d)
	hook := f.onSleep
	f.mu.Unlock()
	if hook != nil {
		hook()
	}
	return ctx.Err()
}

func (f *fakeClock) pauses() []time.Duration {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]time.Duration(nil), f.sleeps...)
}

func (f *fakeClock) since() time.Duration {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.t.Sub(f.start)
}

// fakeAPI is an httptest server; its client transport records each call and
// picks the answer for it.
type fakeAPI struct {
	t      *testing.T
	server *httptest.Server
	clock  *fakeClock
	pick   func(call) answer

	mu      sync.Mutex
	calls   []call
	answers map[string]answer
}

// newAPI answers the calls in order; the last answer repeats.
func newAPI(t *testing.T, answers ...answer) *fakeAPI {
	var api *fakeAPI
	api = newAPIFunc(t, func(call) answer {
		api.mu.Lock()
		n := len(api.calls)
		api.mu.Unlock()
		return answers[min(n, len(answers)-1)]
	})
	return api
}

func newAPIFunc(t *testing.T, pick func(call) answer) *fakeAPI {
	api := &fakeAPI{t: t, clock: newClock(), pick: pick, answers: map[string]answer{}}
	api.server = httptest.NewServer(http.HandlerFunc(api.serve))
	t.Cleanup(api.server.Close)
	return api
}

func (api *fakeAPI) serve(w http.ResponseWriter, r *http.Request) {
	api.mu.Lock()
	a := api.answers[r.Header.Get("X-Test-Call")]
	api.mu.Unlock()
	switch {
	case a.drop:
		conn, _, err := w.(http.Hijacker).Hijack()
		if err == nil {
			_ = conn.Close()
		}
		return
	case a.hang:
		// The server notices a closed connection only once the body is read.
		_, _ = io.Copy(io.Discard, r.Body)
		<-r.Context().Done()
		return
	}
	api.clock.advance(a.advance + serverWait(r, a))
	w.Header().Set("X-Request-ID", testReqID)
	for name, value := range a.header {
		w.Header().Set(name, value)
	}
	status := a.status
	if status == 0 {
		status = 200
	}
	if a.cut {
		w.Header().Set("Content-Length", strconv.Itoa(len(a.body)+100))
	}
	w.WriteHeader(status)
	_, _ = io.WriteString(w, a.body)
}

// serverWait is the time the real API would spend before this answer.
func serverWait(r *http.Request, a answer) time.Duration {
	if a.status == 504 {
		return 60 * time.Second
	}
	wait, _ := strconv.Atoi(r.URL.Query().Get("wait"))
	if wait > 0 && bytes.Contains([]byte(a.body), []byte(`"processing"`)) {
		return time.Duration(wait) * time.Second
	}
	return 0
}

func (api *fakeAPI) RoundTrip(req *http.Request) (*http.Response, error) {
	var body []byte
	if req.Body != nil {
		body, _ = io.ReadAll(req.Body)
		req.Body = io.NopCloser(bytes.NewReader(body))
	}
	c := call{
		method: req.Method,
		path:   req.URL.Path,
		query:  req.URL.Query(),
		header: req.Header.Clone(),
		body:   body,
		at:     api.clock.since(),
	}
	a := api.pick(c)
	api.mu.Lock()
	api.calls = append(api.calls, c)
	id := strconv.Itoa(len(api.calls))
	api.answers[id] = a
	api.mu.Unlock()
	if a.refuse {
		return nil, &net.OpError{Op: "dial", Net: "tcp", Err: syscall.ECONNREFUSED}
	}
	req = req.Clone(req.Context())
	req.Header.Set("X-Test-Call", id)
	return transport.RoundTrip(req)
}

// Without keep-alive no connection is reused, so the transport never repeats
// a request by itself.
var transport = &http.Transport{DisableKeepAlives: true}

func (api *fakeAPI) httpClient() *http.Client { return &http.Client{Transport: api} }

// client is a client of the fake API on the fake clock.
func (api *fakeAPI) client(opts ...Option) *Client {
	c := api.realClient(opts...)
	c.now = api.clock.now
	c.sleep = api.clock.sleep
	return c
}

// realClient is a client of the fake API on real time.
func (api *fakeAPI) realClient(opts ...Option) *Client {
	api.t.Helper()
	base := []Option{WithAPIKey(testKey), WithBaseURL(api.server.URL), WithHTTPClient(api.httpClient())}
	c, err := NewClient(append(base, opts...)...)
	if err != nil {
		api.t.Fatal(err)
	}
	return c
}

func (api *fakeAPI) all() []call {
	api.mu.Lock()
	defer api.mu.Unlock()
	return append([]call(nil), api.calls...)
}

func (api *fakeAPI) count(target string) int {
	n := 0
	for _, c := range api.all() {
		if c.target() == target {
			n++
		}
	}
	return n
}

// fields decodes a JSON object into its keys and compact raw values.
func fields(t *testing.T, raw []byte) map[string]string {
	t.Helper()
	var object map[string]json.RawMessage
	if err := json.Unmarshal(raw, &object); err != nil {
		t.Fatalf("not a JSON object: %s", raw)
	}
	out := make(map[string]string, len(object))
	for key, value := range object {
		var compact bytes.Buffer
		if err := json.Compact(&compact, value); err != nil {
			t.Fatal(err)
		}
		out[key] = compact.String()
	}
	return out
}

// skipcapError returns err as *Error of the given kind or fails the test.
func skipcapError(t *testing.T, err error, kind Kind) *Error {
	t.Helper()
	var e *Error
	if !errors.As(err, &e) {
		t.Fatalf("want *skipcap.Error of kind %s, got %v", kind.String(), err)
	}
	if e.Kind != kind {
		t.Fatalf("want kind %s, got %s: %v", kind.String(), e.Kind.String(), err)
	}
	return e
}
