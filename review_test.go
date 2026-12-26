package skipcap

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"
)

// Items of the total review 2026-11-24 (sdk-behavior.md §7).

func TestC1PollingWaitsAsLongAsTheLastAnswerAsked(t *testing.T) {
	busy := respond(429, "ERROR_RATE_LIMIT")
	api := newAPI(t, busy, busy, busy, completed("token"))
	if _, err := api.client().Wait(context.Background(), testTask, 5*time.Second); err != nil {
		t.Fatal(err)
	}
	if got := api.clock.pauses(); !slices.Equal(got, []time.Duration{15 * time.Second, 15 * time.Second, 15 * time.Second}) {
		t.Fatalf("pauses %v", got)
	}

	late := newAPI(t, limited("20"))
	_, err := late.client(WithTimeouts(Timeouts{PollDeadline: 50 * time.Second})).Wait(context.Background(), testTask, 5*time.Second)
	skipcapError(t, err, KindDeadlineExceeded)
	if got := late.clock.pauses(); !slices.Equal(got, []time.Duration{20 * time.Second, 20 * time.Second}) {
		t.Fatalf("pauses %v", got)
	}
}

func TestC3KindsNeedStatusAndCode(t *testing.T) {
	cases := []struct {
		status int
		code   string
		kind   Kind
	}{
		{429, CodeErrorRateLimit, KindRateLimit},
		{429, CodeQuotaExceeded, KindQuotaExceeded},
		{429, "", KindAPI},
		{429, "something_else", KindAPI},
		{409, CodeIdempotencyConflict, KindInvalidRequest},
		{409, CodeTaskNotCompleted, KindAPI},
		{403, CodeIdempotencyConflict, KindAPI},
		{500, CodeQuotaExceeded, KindServer},
		{503, CodeErrorRateLimit, KindServer},
	}
	for _, c := range cases {
		if got := errorKind(c.status, c.code); got != c.kind {
			t.Fatalf("%d %s: %s, want %s", c.status, c.code, got.String(), c.kind.String())
		}
	}
	api := newAPI(t, respond(429, "<html>Too many</html>"))
	_, err := api.client().Result(context.Background(), testTask, 0)
	if e := skipcapError(t, err, KindAPI); e.Code != "" || len(api.all()) != 1 {
		t.Fatalf("%+v, %d calls", e, len(api.all()))
	}
}

func TestC4IdempotencyUnavailableNeedsAKey(t *testing.T) {
	api := newAPI(t, apiErr(503, CodeIdempotencyUnavailable), completed("ok"))
	_, err := api.client(WithIdempotency(false)).RecaptchaV2(context.Background(), v2Site)
	skipcapError(t, err, KindServer)
	if len(api.all()) != 1 {
		t.Fatalf("%d calls", len(api.all()))
	}
}

func TestC5WaitFitsTheRequestTimeoutBeforeEveryRequest(t *testing.T) {
	api := newAPI(t, solveTimeout(), processing(), completed("token"))
	if _, err := api.client(WithTimeouts(Timeouts{LongRequest: 30 * time.Second})).RecaptchaV2(context.Background(), v2Site); err != nil {
		t.Fatal(err)
	}
	for _, c := range api.all()[1:] {
		if c.query.Get("wait") != "25" {
			t.Fatalf("wait %q", c.query.Get("wait"))
		}
	}

	var waits []string
	retried := newAPIFunc(t, func(c call) answer {
		if c.path == "/api/solve" {
			return solveTimeout()
		}
		waits = append(waits, c.query.Get("wait"))
		if len(waits) == 1 {
			return answer{status: 500, body: apiErr(500, CodeInternalError).body, advance: 2 * time.Second}
		}
		return completed("token")
	})
	_, err := retried.client().RecaptchaV2(context.Background(), v2Site, WithTimeouts(Timeouts{TokenDeadline: 70 * time.Second}))
	if err != nil || len(waits) != 2 || waits[0] != "10" || waits[1] != "7" {
		t.Fatalf("%v, waits %v", err, waits)
	}
}

func TestC6RateLimitWithoutCodeKeepsWaiting(t *testing.T) {
	html := respond(429, "<html>Too many</html>")
	long := newAPI(t, solveTimeout(), html, completed("token"))
	if _, err := long.client().RecaptchaV2(context.Background(), v2Site); err != nil {
		t.Fatal(err)
	}
	polled := newAPI(t, html, completed("token"))
	if _, err := polled.client().Wait(context.Background(), testTask, 5*time.Second); err != nil {
		t.Fatal(err)
	}
}

func TestC7AndC14DurationsAreCheckedBeforeAnyRequest(t *testing.T) {
	api := newAPI(t, completed("ok"))
	for _, timeouts := range []Timeouts{
		{LongRequest: 9 * time.Second},
		{Request: -time.Second},
		{ImageDeadline: -time.Second},
		{PollDeadline: -time.Nanosecond},
		{Connect: -time.Second},
	} {
		if _, err := api.client().Text(context.Background(), TextTask{Text: "2 + 2"}, WithTimeouts(timeouts)); err == nil {
			t.Fatalf("%+v: no error", timeouts)
		}
		if _, err := NewClient(WithAPIKey("k"), WithTimeouts(timeouts)); err == nil {
			t.Fatalf("NewClient %+v: no error", timeouts)
		}
	}
	if len(api.all()) != 0 {
		t.Fatalf("%d requests sent", len(api.all()))
	}
}

func TestC8RetryAfter(t *testing.T) {
	cases := map[string]time.Duration{"-5": 0, "0": 0, "7": 7 * time.Second, "soon": 15 * time.Second, "1.5": 15 * time.Second}
	for header, want := range cases {
		api := newAPI(t, limited(header), completed("ok"))
		if _, err := api.client().Result(context.Background(), testTask, 0); err != nil {
			t.Fatal(err)
		}
		if got := api.clock.pauses(); len(got) != 1 || got[0] != want {
			t.Fatalf("Retry-After %q: pauses %v", header, got)
		}
	}
}

var testProxy = &TaskProxy{Type: "http", Host: "203.0.113.7", Port: 8080, Login: "login-user", Password: "hunter2-pass"}

const testProxyURL = "http://login-user:hunter2-pass@203.0.113.7:8080"

func TestC9SecretsAreLeftOutOfErrors(t *testing.T) {
	echo := fmt.Sprintf(`{"error":{"code":"invalid_proxy","message":"bad %s with %s"},"proxy":{"login":"login-user","password":"hunter2-pass"}}`, testProxyURL, testKey)
	api := newAPI(t, respond(422, echo))
	task := turnstileSite
	task.TaskProxy = testProxy
	_, err := api.client().Turnstile(context.Background(), task)
	e := skipcapError(t, err, KindInvalidRequest)
	for _, text := range []string{e.Message, string(e.Body), e.Error()} {
		if strings.Contains(text, "hunter2") || strings.Contains(text, "login-user") || strings.Contains(text, testKey) || !strings.Contains(text, redacted) {
			t.Fatalf("not redacted: %q", text)
		}
	}

	unreachable := newAPI(t, failedCode(CodeProxyUnreachable, "ERROR_BAD_PROXY "+testProxyURL))
	_, err = unreachable.client().RecaptchaV2(context.Background(), RecaptchaV2Task{SiteKey: "k", PageURL: "https://example.com/", TaskProxy: testProxy})
	e = skipcapError(t, err, KindTaskFailed)
	if text := fmt.Sprintf("%v %+v %s", e, e, e.Message); e.Code != CodeProxyUnreachable || strings.Contains(text, "hunter2") || strings.Contains(text, "login-user") {
		t.Fatalf("%s: %s", e.Code, text)
	}

	unexpectedOK := newAPI(t, respond(200, `{"task_id":"`+testTask+`","status":"odd","answer":"03AFcWeA-token"}`))
	_, err = unexpectedOK.client().Text(context.Background(), TextTask{Text: "2 + 2"})
	if e := skipcapError(t, err, KindAPI); bytes.Contains(e.Body, []byte("03AFcWeA")) || !bytes.Contains(e.Body, []byte(testTask)) {
		t.Fatalf("body %s", e.Body)
	}

	dropped := newAPI(t, answer{drop: true})
	_, err = dropped.client().Result(context.Background(), testTask, 0)
	e = skipcapError(t, err, KindConnection)
	var wrapped *url.Error
	if errors.As(e.Cause, &wrapped) || e.Cause == nil {
		t.Fatalf("cause %T keeps the request", e.Cause)
	}
}

func TestSecretsAreCountedInCodePoints(t *testing.T) {
	// "пароль1" is 7 code points but 13 bytes: too short to hide.
	echo := `{"error":{"code":"invalid_proxy","message":"bad пароль12 and пароль1"}}`
	for _, password := range []string{"пароль12", "пароль1"} {
		api := newAPI(t, respond(422, echo))
		task := turnstileSite
		task.TaskProxy = &TaskProxy{Type: "http", Host: "203.0.113.7", Port: 8080, Login: "логин", Password: password}
		_, err := api.client().Turnstile(context.Background(), task)
		e := skipcapError(t, err, KindInvalidRequest)
		hidden := !strings.Contains(e.Message, "пароль12 ")
		if want := password == "пароль12"; hidden != want {
			t.Fatalf("%q hidden %v: %s", password, hidden, e.Message)
		}
	}
}

func TestC9dAndG1PrintingHidesSecrets(t *testing.T) {
	image := []byte("PNG secret image bytes")
	b64 := base64.StdEncoding.EncodeToString(image)
	sol := Solution{TaskID: testTask, Answer: "03AFcWeA-token", Metadata: map[string]json.RawMessage{"note": json.RawMessage(`"meta-secret"`)}}
	client, err := NewClient(WithAPIKey(testKey))
	if err != nil {
		t.Fatal(err)
	}
	apiError := &Error{Kind: KindAPI, Status: 422, Code: CodeInvalidProxy, Message: "bad", Body: []byte(`{"raw":"body-secret"}`)}
	values := []fmt.Formatter{
		ImageTask{Image: image}, ImageTask{ImageBase64: b64}, &ImageTask{Image: image},
		GridTask{Image: image, Instructions: "cars"}, GridTask{ImageBase64: b64},
		TurnstileTask{SiteKey: "k", PageURL: "https://example.com/", TaskProxy: testProxy},
		RecaptchaV2Task{SiteKey: "k", PageURL: "https://example.com/", TaskProxy: testProxy},
		&RecaptchaV2Task{TaskProxy: testProxy}, *testProxy, testProxy,
		sol, &sol, *apiError, apiError, *client, client,
	}
	secrets := []string{testKey, "hunter2", "login-user", b64, string(image), "03AFcWeA-token", "body-secret", "meta-secret"}
	for _, value := range values {
		var out bytes.Buffer
		for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%d", "%x", "%q"} {
			fmt.Fprintf(&out, verb+"\n", value)
		}
		slog.New(slog.NewJSONHandler(&out, nil)).Info("x", "value", value)
		slog.New(slog.NewTextHandler(&out, nil)).Info("x", "value", value)
		for _, secret := range secrets {
			if strings.Contains(out.String(), secret) || strings.Contains(out.String(), fmt.Sprintf("%x", secret)) {
				t.Fatalf("%T printed %q:\n%s", value, secret, out.String())
			}
		}
	}
}

func TestC10CancelledBeforeTheTaskIsSent(t *testing.T) {
	api := newAPI(t, completed("ok"))
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := api.client().Image(ctx, ImageTask{ImageBase64: "AAAA"})
	if !errors.Is(err, context.Canceled) || len(api.all()) != 0 {
		t.Fatalf("%v, %d calls", err, len(api.all()))
	}
}

func TestC11MessageWithoutCode(t *testing.T) {
	api := newAPI(t, respond(400, `{"error":{"message":"the request is broken"}}`))
	_, err := api.client().Text(context.Background(), TextTask{Text: "2 + 2"})
	if e := skipcapError(t, err, KindInvalidRequest); e.Message != "the request is broken" || e.Code != "" {
		t.Fatalf("%+v", e)
	}
}

// cancelOnAnswer cancels the call just as a completed answer arrives.
type cancelOnAnswer struct{ cancel context.CancelFunc }

func (c cancelOnAnswer) RoundTrip(req *http.Request) (*http.Response, error) {
	c.cancel()
	body := `{"task_id":"` + testTask + `","status":"completed","answer":"ok"}`
	return &http.Response{StatusCode: 200, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(body)), Request: req}, nil
}

func TestC12AndG2AReadyAnswerAtTheDeadlineIsReturned(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	client, err := NewClient(WithAPIKey(testKey), WithHTTPClient(&http.Client{Transport: cancelOnAnswer{cancel}}))
	if err != nil {
		t.Fatal(err)
	}
	if sol, err := client.Text(ctx, TextTask{Text: "2 + 2"}); err != nil || sol.Answer != "ok" {
		t.Fatalf("%v %v", sol, err)
	}

	late := completed("token")
	late.advance = 400 * time.Second
	long := newAPI(t, solveTimeout(), late)
	if sol, err := long.client().RecaptchaV2(context.Background(), v2Site); err != nil || sol.Answer != "token" {
		t.Fatalf("%v %v", sol, err)
	}

	hang := newAPI(t, answer{hang: true})
	_, err = hang.realClient().RecaptchaV2(context.Background(), v2Site, WithTimeouts(Timeouts{TokenDeadline: 50 * time.Millisecond}))
	if e := skipcapError(t, err, KindDeadlineExceeded); !errors.Is(e, KindTimeout) {
		t.Fatalf("cause %v", e.Cause)
	}
}

func TestC13RedirectsAreNotFollowed(t *testing.T) {
	var hits int
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		http.Redirect(w, r, "/elsewhere", http.StatusFound)
	}))
	defer server.Close()
	client, err := NewClient(WithAPIKey(testKey), WithBaseURL(server.URL))
	if err != nil {
		t.Fatal(err)
	}
	_, err = client.Result(context.Background(), testTask, 0)
	if e := skipcapError(t, err, KindAPI); e.Status != http.StatusFound || hits != 1 {
		t.Fatalf("%+v, %d hits", e, hits)
	}
}

func TestC15ProcessingWithoutTaskID(t *testing.T) {
	bare := respond(200, `{"status":"processing"}`)
	api := newAPI(t, bare, completed("token"))
	sol, err := api.client().Result(context.Background(), testTask, 0)
	if sol != nil || err != nil {
		t.Fatalf("%v %v", sol, err)
	}
	long := newAPI(t, solveTimeout(), bare, completed("token"))
	if _, err := long.client().RecaptchaV2(context.Background(), v2Site); err != nil {
		t.Fatal(err)
	}
	for _, body := range []string{`{"status":"completed","answer":"x"}`, `{"status":"failed","error":{"code":"x"}}`} {
		strict := newAPI(t, respond(200, body))
		_, err := strict.client().Result(context.Background(), testTask, 0)
		skipcapError(t, err, KindAPI)
	}
}

func TestG3EmptyPageDataIsAWidget(t *testing.T) {
	api := newAPI(t, failed(CodeErrorTurnstileTimeout), completed("ok"))
	if _, err := api.client().Turnstile(context.Background(), TurnstileTask{SiteKey: "k", PageURL: "https://example.com/"}); err != nil {
		t.Fatal(err)
	}
	if len(api.all()) != 2 {
		t.Fatalf("%d calls: a widget task may be sent again", len(api.all()))
	}
}

func TestA6ADeadlineEndsPollingEvenWithAConnectionCause(t *testing.T) {
	api := newAPI(t, answer{drop: true}, completed("token"))
	_, err := api.client(WithTimeouts(Timeouts{PollDeadline: 300 * time.Millisecond})).
		Wait(context.Background(), testTask, 100*time.Millisecond)
	e := skipcapError(t, err, KindDeadlineExceeded)
	if !errors.Is(e, KindConnection) || len(api.all()) != 1 || len(api.clock.pauses()) != 0 {
		t.Fatalf("cause %v, %d calls, pauses %v", e.Cause, len(api.all()), api.clock.pauses())
	}
}

func TestA8ConnectIsSetInNewClientOnly(t *testing.T) {
	api := newAPI(t, completed("ok"))
	c := api.client()
	if _, err := c.Text(context.Background(), TextTask{Text: "2 + 2"}, WithTimeouts(Timeouts{Connect: time.Second})); err == nil {
		t.Fatal("a per-call Connect must be refused")
	}
	if len(api.all()) != 0 {
		t.Fatal("nothing may be sent")
	}
	if _, err := c.Text(context.Background(), TextTask{Text: "2 + 2"}, WithTimeouts(Timeouts{Connect: 5 * time.Second})); err != nil {
		t.Fatalf("the same Connect is fine: %v", err)
	}
}

func TestShortKeyDoesNotTouchTaskIDs(t *testing.T) {
	api := newAPIFunc(t, func(c call) answer {
		if c.path == "/api/solve" {
			return solveTimeout()
		}
		if c.query.Get("task_id") != testTask {
			return apiErr(404, CodeTaskNotFound)
		}
		return completed("token")
	})
	short, err := NewClient(WithAPIKey("k"), WithBaseURL(api.server.URL), WithHTTPClient(api.httpClient()))
	if err != nil {
		t.Fatal(err)
	}
	short.now, short.sleep = api.clock.now, api.clock.sleep
	sol, err := short.RecaptchaV2(context.Background(), v2Site)
	if err != nil || sol.TaskID != testTask || sol.Answer != "token" {
		t.Fatalf("%v %v", sol, err)
	}

	refused := newAPI(t, respond(422, `{"task_id":"`+testTask+`","error":{"code":"invalid_page_url","message":"check the link"}}`))
	shortRefused, err := NewClient(WithAPIKey("k"), WithBaseURL(refused.server.URL), WithHTTPClient(refused.httpClient()))
	if err != nil {
		t.Fatal(err)
	}
	_, err = shortRefused.RecaptchaV2(context.Background(), v2Site)
	e := skipcapError(t, err, KindInvalidRequest)
	if e.Message != "check the link" || !bytes.Contains(e.Body, []byte(testTask)) || bytes.Contains(e.Body, []byte(redacted)) {
		t.Fatalf("message %q, body %s", e.Message, e.Body)
	}

	// A long key inside task_id stays: the client never edits the task ID.
	echoed := newAPI(t, respond(422, `{"task_id":"task-`+testKey+`","error":{"code":"x","message":"`+testKey+`"}}`))
	_, err = echoed.client().Text(context.Background(), TextTask{Text: "2 + 2"})
	e = skipcapError(t, err, KindInvalidRequest)
	if !bytes.Contains(e.Body, []byte(`"task_id":"task-`+testKey+`"`)) || strings.Contains(e.Message, testKey) {
		t.Fatalf("message %q, body %s", e.Message, e.Body)
	}
}

func TestRedactJSONEscapedSecrets(t *testing.T) {
	specialKey := `sk_"special"\\&<>secret`
	proxy := &TaskProxy{Type: "http", Host: "203.0.113.7", Port: 8080, Login: `user"\\&<>1`, Password: `pass"\\&<>1`}
	s := &settings{apiKey: specialKey, taskProxy: proxy}

	nested := []byte(`{"task_id":"task-sk_\"special\"\\\\\u0026\u003c\u003esecret",` +
		`"error":{"code":"invalid_proxy","message":"bad \"sk_\"special\"\\\\\u0026\u003c\u003esecret\" and user\"\\\\\u0026\u003c\u003e1:pass\"\\\\\u0026\u003c\u003e1"},` +
		`"trace":["ok","sk_\"special\"\\\\\u0026\u003c\u003esecret"]}`)
	got := s.redact(nested)
	var decoded struct {
		TaskID string `json:"task_id"`
		Error  struct {
			Message string `json:"message"`
		} `json:"error"`
		Trace []string `json:"trace"`
	}
	if err := json.Unmarshal(got, &decoded); err != nil {
		t.Fatalf("invalid redacted JSON %s: %v", got, err)
	}
	if decoded.TaskID != `task-`+specialKey {
		t.Fatalf("task_id modified: %q", decoded.TaskID)
	}
	if len(decoded.Trace) != 2 || decoded.Trace[0] != "ok" {
		t.Fatalf("unexpected trace: %v", decoded.Trace)
	}
	for _, field := range []string{decoded.Error.Message, decoded.Trace[1]} {
		if !strings.Contains(field, redacted) {
			t.Fatalf("field %q lacks redacted marker", field)
		}
		for _, secret := range []string{specialKey, proxy.Login, proxy.Password} {
			if strings.Contains(field, secret) {
				t.Fatalf("field %q still contains %q", field, secret)
			}
		}
	}
	var rawFields map[string]json.RawMessage
	if err := json.Unmarshal(got, &rawFields); err != nil {
		t.Fatalf("invalid redacted JSON %s: %v", got, err)
	}
	for _, escaped := range []string{`\u0026`, `\u003c`, `\u003e`} {
		if bytes.Contains(rawFields["error"], []byte(escaped)) || bytes.Contains(rawFields["trace"], []byte(escaped)) {
			t.Fatalf("redacted fields still contain escaped secret fragment %s: error=%s trace=%s", escaped, rawFields["error"], rawFields["trace"])
		}
	}

	// Top-level JSON array and JSON string.
	if out := string(s.redact([]byte(`["sk_\"special\"\\\\\u0026\u003c\u003esecret"]`))); out != `["[redacted]"]` {
		t.Fatalf("array redact got %s", out)
	}
	if out := string(s.redact([]byte(`"sk_\"special\"\\\\\u0026\u003c\u003esecret"`))); out != `"[redacted]"` {
		t.Fatalf("string redact got %s", out)
	}

	// Invalid / truncated JSON must fall back to plain-text replacement and never return unredacted text.
	plainSecret := "sk_plain_9f8e7d6c5b4a"
	sPlain := &settings{apiKey: plainSecret}
	truncated := []byte(`{"error":{"message":"` + plainSecret)
	if out := string(sPlain.redact(truncated)); strings.Contains(out, plainSecret) || !strings.Contains(out, redacted) {
		t.Fatalf("truncated JSON not redacted: %q", out)
	}
	scalarPrefix := []byte(`123 ` + plainSecret)
	if out := string(sPlain.redact(scalarPrefix)); strings.Contains(out, plainSecret) || !strings.Contains(out, redacted) {
		t.Fatalf("scalar-prefixed text not redacted: %q", out)
	}
}
