package skipcap

import (
	"context"
	"io"
	"net/http"
	"reflect"
	"strings"
	"testing"
	"time"
)

// roundTrip answers every request with a completed task, without a network.
type roundTrip struct {
	requests []*http.Request
	budgets  []time.Duration
}

func (rt *roundTrip) RoundTrip(req *http.Request) (*http.Response, error) {
	rt.requests = append(rt.requests, req)
	if deadline, ok := req.Context().Deadline(); ok {
		rt.budgets = append(rt.budgets, time.Until(deadline))
	}
	body := `{"task_id":"` + testTask + `","status":"completed","answer":"ok"}`
	return &http.Response{
		StatusCode: 200,
		Header:     http.Header{},
		Body:       io.NopCloser(strings.NewReader(body)),
		Request:    req,
	}, nil
}

func TestKeyFromTheEnvironment(t *testing.T) {
	t.Setenv("SKIPCAP_API_KEY", "")
	if _, err := NewClient(); err == nil || !strings.Contains(err.Error(), "SKIPCAP_API_KEY") {
		t.Fatalf("want an error about the key, got %v", err)
	}
	t.Setenv("SKIPCAP_API_KEY", "from-env")
	rt := &roundTrip{}
	client, err := NewClient(WithHTTPClient(&http.Client{Transport: rt}))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.Text(context.Background(), TextTask{Text: "2 + 2"}); err != nil {
		t.Fatal(err)
	}
	if got := rt.requests[0].Header.Get("Authorization"); got != "Bearer from-env" {
		t.Fatalf("Authorization %q", got)
	}
}

func TestDefaultBaseURLAndHeaders(t *testing.T) {
	t.Setenv("SKIPCAP_BASE_URL", "")
	rt := &roundTrip{}
	client, err := NewClient(WithAPIKey(testKey), WithHTTPClient(&http.Client{Transport: rt}))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.Text(context.Background(), TextTask{Text: "2 + 2"}); err != nil {
		t.Fatal(err)
	}
	req := rt.requests[0]
	if req.URL.String() != "https://api.skipcap.io/api/solve" || req.Header.Get("User-Agent") != "skipcap-go/"+Version ||
		req.Header.Get("Accept") != "application/json" || req.Header.Get("X-Request-ID") != "" {
		t.Fatalf("%s %v", req.URL, req.Header)
	}
}

func TestBaseURL(t *testing.T) {
	t.Setenv("SKIPCAP_BASE_URL", "https://env.example/")
	rt := &roundTrip{}
	client, err := NewClient(WithAPIKey(testKey), WithHTTPClient(&http.Client{Transport: rt}))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.Result(context.Background(), testTask, 0); err != nil {
		t.Fatal(err)
	}
	if _, err := client.Result(context.Background(), testTask, 0, WithBaseURL("https://gateway.example/skipcap/")); err != nil {
		t.Fatal(err)
	}
	got := []string{rt.requests[0].URL.String(), rt.requests[1].URL.String()}
	want := []string{
		"https://env.example/api/result?task_id=" + testTask,
		"https://gateway.example/skipcap/api/result?task_id=" + testTask,
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("URLs %v", got)
	}
}

func TestInvalidSettings(t *testing.T) {
	invalid := map[string][]Option{
		"attempts":        {WithAPIKey("k"), WithAttempts(0)},
		"base URL":        {WithAPIKey("k"), WithBaseURL("api.skipcap.io")},
		"idempotency key": {WithAPIKey("k"), WithIdempotencyKey("order-42")},
	}
	for name, opts := range invalid {
		if _, err := NewClient(opts...); err == nil {
			t.Fatalf("%s: no error", name)
		}
	}
	api := newAPI(t, completed("ok"))
	if _, err := api.client().RecaptchaV2(context.Background(), v2Site, WithAttempts(0)); err == nil {
		t.Fatal("attempts 0 in a call: no error")
	}
	if _, err := api.client().Wait(context.Background(), testTask, -time.Second); err == nil {
		t.Fatal("a negative interval: no error")
	}
	if len(api.all()) != 0 {
		t.Fatal("nothing may be sent with wrong settings")
	}
}

func TestTimeoutsPerRequest(t *testing.T) {
	rt := &roundTrip{}
	client, err := NewClient(WithAPIKey(testKey), WithHTTPClient(&http.Client{Transport: rt}))
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if _, err := client.Text(ctx, TextTask{Text: "2 + 2"}); err != nil {
		t.Fatal(err)
	}
	if _, err := client.Result(ctx, testTask, 0, WithTimeouts(Timeouts{Request: 9 * time.Second})); err != nil {
		t.Fatal(err)
	}
	if _, err := client.Result(ctx, testTask, 10*time.Second); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	if _, err := client.RecaptchaV2(ctx, v2Site); err != nil {
		t.Fatal(err)
	}
	// The solve request of a text task gets the rest of its 70 s deadline.
	want := []time.Duration{70 * time.Second, 9 * time.Second, 75 * time.Second, 20 * time.Second}
	if len(rt.budgets) != len(want) {
		t.Fatalf("timeouts %v", rt.budgets)
	}
	for i, budget := range rt.budgets {
		if budget > want[i] || budget < want[i]-time.Second {
			t.Fatalf("request %d: timeout %v, want %v", i, budget, want[i])
		}
	}
}

func TestOwnHTTPClientIsUsedAsGiven(t *testing.T) {
	rt := &roundTrip{}
	own := &http.Client{Transport: rt}
	client, err := NewClient(WithAPIKey(testKey), WithHTTPClient(own))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.Text(context.Background(), TextTask{Text: "2 + 2"}); err != nil {
		t.Fatal(err)
	}
	if len(rt.requests) != 1 || own.Transport != rt || own.Timeout != 0 {
		t.Fatal("the own client must be used and left unchanged")
	}
	if http.DefaultClient.Transport != nil {
		t.Fatal("http.DefaultClient must stay unchanged")
	}
}

func TestReport(t *testing.T) {
	for _, verdict := range []Verdict{Good, Bad} {
		api := newAPI(t, respond(200, `{"task_id":"`+testTask+`","result":"`+string(verdict)+`","status":"recorded"}`))
		if err := api.client().Report(context.Background(), testTask, verdict); err != nil {
			t.Fatal(err)
		}
		c := api.all()[0]
		want := map[string]string{"task_id": `"` + testTask + `"`, "result": `"` + string(verdict) + `"`}
		if c.target() != "POST /api/report" || !reflect.DeepEqual(fields(t, c.body), want) {
			t.Fatalf("%s %s", c.target(), c.body)
		}
	}
	api := newAPI(t, completed("ok"))
	if err := api.client().Report(context.Background(), testTask, "fine"); err == nil || len(api.all()) != 0 {
		t.Fatal("only good and bad may be sent")
	}
}

func TestReportIsNeverSentAutomatically(t *testing.T) {
	api := newAPI(t, failed(CodeErrorCaptchaUnsolvable))
	_, _ = api.client().RecaptchaV2(context.Background(), v2Site)
	_, _ = api.client().Wait(context.Background(), testTask, 5*time.Second)
	if api.count("POST /api/report") != 0 {
		t.Fatal("the client sent a report by itself")
	}
}

func TestNilOptionIsIgnored(t *testing.T) {
	rt := &roundTrip{}
	client, err := NewClient(WithAPIKey(testKey), WithHTTPClient(&http.Client{Transport: rt}), nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.Text(context.Background(), TextTask{Text: "2 + 2"}, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := client.Result(context.Background(), testTask, 0, nil); err != nil {
		t.Fatal(err)
	}
	if len(rt.requests) != 2 {
		t.Fatalf("got %d requests, want 2", len(rt.requests))
	}
}
