package skipcap

import (
	"context"
	"encoding/base64"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"testing"
	"time"
)

var uuidV4 = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)

func TestCompletedInOneRequest(t *testing.T) {
	api := newAPI(t, completedWith("W68hP", `{"solve_time_ms":210,"extra":1}`))
	sol, err := api.client().Image(context.Background(), ImageTask{Image: []byte("PNG bytes"), CaseSensitive: true, Numeric: 4})
	if err != nil {
		t.Fatal(err)
	}
	if sol.TaskID != testTask || sol.Answer != "W68hP" || sol.SolveTime != 210*time.Millisecond ||
		sol.UserAgent != "" || sol.RespKey != "" || sol.RequestID != testReqID || string(sol.Metadata["extra"]) != "1" {
		t.Fatalf("unexpected solution %+v", sol)
	}
	calls := api.all()
	if len(calls) != 1 || calls[0].target() != "POST /api/solve" {
		t.Fatalf("calls %v", calls)
	}
	body := fields(t, calls[0].body)
	want := map[string]string{
		"type":    `"image"`,
		"image":   `"` + base64.StdEncoding.EncodeToString([]byte("PNG bytes")) + `"`,
		"options": `{"case_sensitive":true,"numeric":4}`,
	}
	if !reflect.DeepEqual(body, want) {
		t.Fatalf("body %v", body)
	}
	h := calls[0].header
	if !uuidV4.MatchString(h.Get("Idempotency-Key")) {
		t.Fatalf("Idempotency-Key %q", h.Get("Idempotency-Key"))
	}
	if h.Get("User-Agent") != "skipcap-go/0.4.0" || h.Get("Authorization") != "Bearer "+testKey ||
		h.Get("X-Request-ID") != "" || h.Get("Content-Type") != "application/json" {
		t.Fatalf("headers %v", h)
	}
}

func TestFailedGivesTheReasonFromMessage(t *testing.T) {
	api := newAPI(t, failed(CodeErrorBadProxy))
	_, err := api.client().Text(context.Background(), TextTask{Text: "What is 5 + 3?"})
	e := skipcapError(t, err, KindTaskFailed)
	if e.Code != CodeErrorBadProxy || e.TaskID != testTask || len(api.all()) != 1 {
		t.Fatalf("error %+v, %d calls", e, len(api.all()))
	}

	other := newAPI(t, failedCode("some_new_code", "anything"))
	_, err = other.client().Text(context.Background(), TextTask{Text: "2 + 2?"})
	if e := skipcapError(t, err, KindTaskFailed); e.Code != "some_new_code" {
		t.Fatalf("code %q", e.Code)
	}
}

func TestTimeoutWaitsForTheSameTask(t *testing.T) {
	api := newAPIFunc(t, func(c call) answer {
		if c.path == "/api/solve" {
			return solveTimeout()
		}
		return completed("03AFcWeA")
	})
	sol, err := api.client().RecaptchaV2(context.Background(), v2Site)
	if err != nil || sol.Answer != "03AFcWeA" {
		t.Fatalf("%v %v", sol, err)
	}
	calls := api.all()
	if len(calls) != 2 || calls[1].target() != "GET /api/result" {
		t.Fatalf("calls %v", calls)
	}
	q := calls[1].query
	if q.Get("task_id") != testTask || q.Get("wait") != "60" || calls[1].header.Get("Idempotency-Key") != "" {
		t.Fatalf("result call %v %v", q, calls[1].header)
	}
}

func TestTimeoutThenProcessingWaitsAgain(t *testing.T) {
	api := newAPI(t, solveTimeout(), processing(), processing(), completed("token"))
	sol, err := api.client().Turnstile(context.Background(), turnstileSite)
	if err != nil || sol.Answer != "token" {
		t.Fatalf("%v %v", sol, err)
	}
	if api.count("POST /api/solve") != 1 || api.count("POST /api/submit") != 0 || api.count("GET /api/result") != 3 {
		t.Fatalf("calls %v", api.all())
	}
	if len(api.clock.pauses()) != 0 {
		t.Fatalf("pauses %v", api.clock.pauses())
	}
}

func TestTimeoutOfAnImageIsTaskFailed(t *testing.T) {
	api := newAPI(t, solveTimeout(), failed(CodeSolveTimeout))
	_, err := api.client().Image(context.Background(), ImageTask{ImageBase64: "iVBORw0K"})
	if e := skipcapError(t, err, KindTaskFailed); e.Code != CodeSolveTimeout {
		t.Fatalf("code %q", e.Code)
	}
	if api.count("POST /api/solve") != 1 {
		t.Fatalf("calls %v", api.all())
	}
}

func TestDeadlineExceededWithTheTaskID(t *testing.T) {
	var waits []string
	api := newAPIFunc(t, func(c call) answer {
		if c.path == "/api/solve" {
			return solveTimeout()
		}
		waits = append(waits, c.query.Get("wait"))
		return processing()
	})
	_, err := api.client().RecaptchaV3(context.Background(),
		RecaptchaV3Task{SiteKey: "k", PageURL: "https://example.com/", Action: "login"},
		WithTimeouts(Timeouts{TokenDeadline: 200 * time.Second}))
	if e := skipcapError(t, err, KindDeadlineExceeded); e.TaskID != testTask {
		t.Fatalf("task ID %q", e.TaskID)
	}
	if !reflect.DeepEqual(waits, []string{"60", "60", "20"}) {
		t.Fatalf("waits %v", waits)
	}
}

func TestDefaultDeadlines(t *testing.T) {
	image := newAPI(t, solveTimeout(), processing())
	_, err := image.client().Image(context.Background(), ImageTask{ImageBase64: "AAAA"})
	skipcapError(t, err, KindDeadlineExceeded)
	if got := image.clock.since(); got != 70*time.Second {
		t.Fatalf("image deadline %v", got)
	}
	token := newAPI(t, solveTimeout(), processing())
	_, err = token.client().RecaptchaV2(context.Background(), v2Site)
	skipcapError(t, err, KindDeadlineExceeded)
	if got := token.clock.since(); got != 300*time.Second {
		t.Fatalf("token deadline %v", got)
	}
}

func TestNewTaskAfterAFailureANewTaskMayFix(t *testing.T) {
	api := newAPI(t, failed(CodeErrorCaptchaUnsolvable), completed("ok"))
	sol, err := api.client().RecaptchaV2(context.Background(), v2Site)
	if err != nil || sol.Answer != "ok" {
		t.Fatalf("%v %v", sol, err)
	}
	calls := api.all()
	if len(calls) != 2 || calls[1].at-calls[0].at != 10*time.Second {
		t.Fatalf("calls %v", calls)
	}
	if calls[0].header.Get("Idempotency-Key") == calls[1].header.Get("Idempotency-Key") {
		t.Fatal("a new task must get a new key")
	}
}

func TestNoNewTask(t *testing.T) {
	runs := map[string]func(*fakeAPI) error{
		"attempts 1": func(api *fakeAPI) error {
			_, err := api.client().RecaptchaV2(context.Background(), v2Site, WithAttempts(1))
			return err
		},
		"client attempts 1": func(api *fakeAPI) error {
			_, err := api.client(WithAttempts(1)).RecaptchaV2(context.Background(), v2Site)
			return err
		},
		"own key": func(api *fakeAPI) error {
			_, err := api.client().RecaptchaV2(context.Background(), v2Site, WithIdempotencyKey("order-42"))
			return err
		},
		"challenge page": func(api *fakeAPI) error {
			task := turnstileSite
			task.PageData = "8b6e"
			_, err := api.client().Turnstile(context.Background(), task)
			return err
		},
	}
	for name, run := range runs {
		api := newAPI(t, failed(CodeErrorCaptchaUnsolvable), completed("ok"))
		skipcapError(t, run(api), KindTaskFailed)
		if len(api.all()) != 1 {
			t.Fatalf("%s: %d calls", name, len(api.all()))
		}
	}

	other := newAPI(t, failed(CodeErrorBadProxy), completed("ok"))
	_, err := other.client().RecaptchaV2(context.Background(), v2Site)
	skipcapError(t, err, KindTaskFailed)
	if len(other.all()) != 1 {
		t.Fatalf("ERROR_BAD_PROXY: %d calls", len(other.all()))
	}

	unreachable := newAPI(t, failedCode(CodeProxyUnreachable, CodeErrorBadProxy), completed("ok"))
	task := v2Site
	task.TaskProxy = &TaskProxy{Type: "socks5", Host: "203.0.113.7", Port: 1080}
	_, err = unreachable.client().RecaptchaV2(context.Background(), task)
	if e := skipcapError(t, err, KindTaskFailed); e.Code != CodeProxyUnreachable || len(unreachable.all()) != 1 {
		t.Fatalf("proxy_unreachable: code %s, %d calls", e.Code, len(unreachable.all()))
	}
}

func TestWrongTaskProxyFailsBeforeAnyRequest(t *testing.T) {
	api := newAPI(t, completed("ok"))
	host := "203.0.113.7"
	for _, proxy := range []TaskProxy{
		{Type: "ftp", Host: host, Port: 21},
		{Type: "http", Host: host, Port: 0},
		{Type: "http", Host: host, Port: 65536},
		{Type: "http", Host: host, Port: 80, Login: "user"},
		{Type: "http", Host: host, Port: 80, Password: "secret-pass"},
		{Type: "http", Host: host, Port: 80, Login: "", Password: "secret-pass"},
	} {
		task := turnstileSite
		task.TaskProxy = &proxy
		_, err := api.client().Turnstile(context.Background(), task)
		if err == nil || strings.Contains(err.Error(), "secret-pass") {
			t.Fatalf("%v: %v", proxy, err)
		}
	}
	if len(api.all()) != 0 {
		t.Fatalf("%d requests", len(api.all()))
	}
}

func TestNoNewTaskWhenThePauseDoesNotFit(t *testing.T) {
	api := newAPI(t, answer{status: 200, body: failed(CodeErrorCaptchaUnsolvable).body, advance: 65 * time.Second}, completed("ok"))
	_, err := api.client().Image(context.Background(), ImageTask{ImageBase64: "AAAA"})
	e := skipcapError(t, err, KindDeadlineExceeded)
	var cause *Error
	if e.TaskID != testTask || !errors.As(e.Cause, &cause) || cause.Kind != KindTaskFailed || cause.Code != CodeErrorCaptchaUnsolvable {
		t.Fatalf("%+v, cause %v", e, e.Cause)
	}
	if len(api.all()) != 1 || len(api.clock.pauses()) != 0 {
		t.Fatalf("%d calls, pauses %v", len(api.all()), api.clock.pauses())
	}
}

func TestTaskFieldsReachTheAPIUnderTheirWireNames(t *testing.T) {
	api := newAPI(t, completedWith("token", `{"user_agent":"Mozilla/5.0 Sample"}`))
	c := api.client()
	ctx := context.Background()
	sol, err := c.Turnstile(ctx, TurnstileTask{
		SiteKey:   "0x4AAA",
		PageURL:   "https://example.com/",
		Action:    "managed",
		Data:      "3f1c",
		PageData:  "8b6e",
		UserAgent: "Mozilla/5.0 Sample",
		TaskProxy: &TaskProxy{Type: "http", Host: "203.0.113.7", Port: 8080, Login: "user", Password: "pass"},
	})
	if err != nil || sol.UserAgent != "Mozilla/5.0 Sample" {
		t.Fatalf("%v %v", sol, err)
	}
	mustSolve := func(task Task) {
		t.Helper()
		if _, err := c.Solve(ctx, task); err != nil {
			t.Fatal(err)
		}
	}
	mustSolve(GridTask{ImageBase64: "R0lG", Instructions: "Select all buses", Rows: 4, Cols: 4})
	mustSolve(RecaptchaV3Task{SiteKey: "k", PageURL: "https://example.com/", Action: "login"})
	mustSolve(TextTask{Text: "2 + 2", Phrase: true, Calc: true, Instructions: "digits", Language: "en"})
	mustSolve(RecaptchaV2Task{SiteKey: "k", PageURL: "https://example.com/"})
	mustSolve(RecaptchaV2Task{SiteKey: "k", PageURL: "https://example.com/", TaskProxy: &TaskProxy{Type: "socks5", Host: "203.0.113.7", Port: 1080}})

	want := []map[string]string{
		{
			"type": `"turnstile"`, "site_key": `"0x4AAA"`, "page_url": `"https://example.com/"`,
			"options": `{"action":"managed","data":"3f1c","page_data":"8b6e","user_agent":"Mozilla/5.0 Sample","proxy":{"type":"http","host":"203.0.113.7","port":8080,"login":"user","password":"pass"}}`,
		},
		{"type": `"grid"`, "image": `"R0lG"`, "options": `{"instructions":"Select all buses","rows":4,"cols":4}`},
		{"type": `"recaptcha_v3"`, "site_key": `"k"`, "page_url": `"https://example.com/"`, "options": `{"action":"login"}`},
		{"type": `"text"`, "text": `"2 + 2"`, "options": `{"phrase":true,"calc":true,"instructions":"digits","language":"en"}`},
		{"type": `"recaptcha_v2"`, "site_key": `"k"`, "page_url": `"https://example.com/"`},
		{"type": `"recaptcha_v2"`, "site_key": `"k"`, "page_url": `"https://example.com/"`, "options": `{"proxy":{"type":"socks5","host":"203.0.113.7","port":1080}}`},
	}
	for i, c := range api.all() {
		if got := fields(t, c.body); !reflect.DeepEqual(got, want[i]) {
			t.Fatalf("task %d: %v", i, got)
		}
	}
}

func TestImagePathAndExactlyOneSource(t *testing.T) {
	path := filepath.Join(t.TempDir(), "captcha.png")
	if err := os.WriteFile(path, []byte("PNG bytes"), 0o600); err != nil {
		t.Fatal(err)
	}
	api := newAPI(t, completed("W68hP"))
	if _, err := api.client().Image(context.Background(), ImageTask{ImagePath: path}); err != nil {
		t.Fatal(err)
	}
	want := map[string]string{"type": `"image"`, "image": `"` + base64.StdEncoding.EncodeToString([]byte("PNG bytes")) + `"`}
	if got := fields(t, api.all()[0].body); !reflect.DeepEqual(got, want) {
		t.Fatalf("body %v", got)
	}

	for _, task := range []Task{
		ImageTask{},
		ImageTask{ImagePath: path, ImageBase64: "AAAA"},
		GridTask{Image: []byte("x"), ImageBase64: "AAAA", Instructions: "cars"},
		GridTask{ImagePath: filepath.Join(t.TempDir(), "missing.png")},
		GridTask{ImageBase64: "AAAA", Instructions: "   \t\n"},
	} {
		if _, err := api.client().Solve(context.Background(), task); err == nil {
			t.Fatalf("%T: no error for a wrong task", task)
		}
	}
	if len(api.all()) != 1 {
		t.Fatal("a wrong task must not be sent")
	}
}

func TestFailedWithoutACodeIsUnexpected(t *testing.T) {
	api := newAPI(t, respond(200, `{"task_id":"`+testTask+`","status":"failed","error":{"message":"x"}}`))
	_, err := api.client().Text(context.Background(), TextTask{Text: "2 + 2"})
	if e := skipcapError(t, err, KindAPI); e.Message != "unexpected response" || e.Status != 200 {
		t.Fatalf("%+v", e)
	}
}
