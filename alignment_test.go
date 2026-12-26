package skipcap

import (
	"context"
	"testing"
	"time"
)

// The rules of sdk-behavior.md §7 that all languages share.

func TestAny5xxDoesNotEndWaiting(t *testing.T) {
	for _, busy := range []answer{apiErr(503, CodeRecaptchaNotConfigured), apiErr(500, "brand_new_code")} {
		long := newAPI(t, solveTimeout(), busy, busy, busy, completed("token"))
		if _, err := long.client().RecaptchaV2(context.Background(), v2Site); err != nil {
			t.Fatalf("long wait, %s: %v", busy.body, err)
		}
		polled := newAPI(t, busy, completed("token"))
		if _, err := polled.client().Wait(context.Background(), testTask, 5*time.Second); err != nil {
			t.Fatalf("polling, %s: %v", busy.body, err)
		}
	}
}

func TestRetryCodesCountOnlyWithTheirStatus(t *testing.T) {
	for _, a := range []answer{
		apiErr(500, CodeNoSlotAvailable),
		apiErr(429, CodeQuotaUnavailable),
		apiErr(500, CodeIdempotencyUnavailable),
		apiErr(503, CodeErrorRateLimit),
	} {
		api := newAPI(t, a, completed("ok"))
		if _, err := api.client(WithIdempotency(false)).RecaptchaV2(context.Background(), v2Site); err == nil || len(api.all()) != 1 {
			t.Fatalf("%d %s: %v, %d calls", a.status, a.body, err, len(api.all()))
		}
	}
	// ERROR_RATE_LIMIT with another status is no reason to keep waiting.
	api := newAPI(t, solveTimeout(), apiErr(409, CodeErrorRateLimit), completed("token"))
	_, err := api.client().RecaptchaV2(context.Background(), v2Site)
	skipcapError(t, err, KindAPI)
	if len(api.all()) != 2 {
		t.Fatalf("%d calls", len(api.all()))
	}
}

func TestSolveTimeoutNeedsStatusAndCode(t *testing.T) {
	for _, a := range []answer{
		respond(504, `{"task_id":"`+testTask+`","error":{"code":"internal_error","message":"x"}}`),
		respond(500, `{"task_id":"`+testTask+`","error":{"code":"solve_timeout","message":"x"}}`),
		respond(504, `{"error":{"code":"solve_timeout","message":"not ready"}}`),
	} {
		api := newAPI(t, a, completed("token"))
		_, err := api.client(WithIdempotency(false)).RecaptchaV2(context.Background(), v2Site)
		skipcapError(t, err, KindServer)
		if api.count("GET /api/result") != 0 {
			t.Fatalf("%d %s: waited for the task", a.status, a.body)
		}
	}
}

func TestAPauseThatDoesNotFitEndsAtOnce(t *testing.T) {
	post := newAPI(t, respond(429, "ERROR_RATE_LIMIT"), completed("ok"))
	_, err := post.client().Image(context.Background(), ImageTask{ImageBase64: "AAAA"},
		WithTimeouts(Timeouts{ImageDeadline: 10 * time.Second}))
	skipcapError(t, err, KindDeadlineExceeded)
	if len(post.clock.pauses()) != 0 || post.clock.since() != 0 || len(post.all()) != 1 {
		t.Fatalf("pauses %v after %v", post.clock.pauses(), post.clock.since())
	}

	long := newAPI(t, solveTimeout(), limited("50"), completed("token"))
	_, err = long.client().RecaptchaV2(context.Background(), v2Site,
		WithTimeouts(Timeouts{TokenDeadline: 100 * time.Second}))
	if e := skipcapError(t, err, KindDeadlineExceeded); e.TaskID != testTask || len(long.clock.pauses()) != 0 {
		t.Fatalf("%+v, pauses %v", e, long.clock.pauses())
	}

	polled := newAPI(t, processing(), completed("token"))
	_, err = polled.client(WithTimeouts(Timeouts{PollDeadline: 3 * time.Second})).Wait(context.Background(), testTask, 5*time.Second)
	skipcapError(t, err, KindDeadlineExceeded)
	if len(polled.clock.pauses()) != 0 || len(polled.all()) != 1 {
		t.Fatalf("pauses %v, %d calls", polled.clock.pauses(), len(polled.all()))
	}
}

func TestInvalidArgumentsFailBeforeAnyRequest(t *testing.T) {
	api := newAPI(t, completed("ok"))
	c := api.client()
	ctx := context.Background()
	calls := []func() error{
		func() error { _, err := c.Result(ctx, testTask, 61*time.Second); return err },
		func() error { _, err := c.Result(ctx, testTask, 1500*time.Millisecond); return err },
		func() error { _, err := c.Result(ctx, testTask, -time.Second); return err },
		func() error { _, err := c.RecaptchaV2(ctx, v2Site, WithAttempts(0)); return err },
		func() error {
			_, err := c.Image(ctx, ImageTask{Image: []byte("x"), ImagePath: "captcha.png"})
			return err
		},
		func() error { _, err := c.Submit(ctx, GridTask{}); return err },
		func() error { _, err := c.Grid(ctx, GridTask{ImageBase64: "AAAA", Instructions: " \t\n"}); return err },
		func() error { _, err := c.Text(ctx, TextTask{Text: "2 + 2"}, WithAPIKey("")); return err },
		func() error { _, err := c.Wait(ctx, testTask, -time.Second); return err },
		func() error { return c.Report(ctx, testTask, "fine") },
	}
	for i, call := range calls {
		if err := call(); err == nil {
			t.Fatalf("call %d: no error", i)
		}
	}
	if len(api.all()) != 0 {
		t.Fatalf("%d requests sent", len(api.all()))
	}
}
