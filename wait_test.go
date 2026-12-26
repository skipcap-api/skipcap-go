package skipcap

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"
)

func TestLongWaitGoesOnThroughTransientFailures(t *testing.T) {
	api := newAPI(t,
		solveTimeout(),
		answer{drop: true},
		apiErr(500, CodeInternalError),
		apiErr(500, CodeUnknownStatus),
		respond(502, "<html>Bad gateway</html>"),
		apiErr(503, CodeNoSlotAvailable),
		limited("7"),
		respond(429, "ERROR_RATE_LIMIT"),
		processing(),
		completed("token"),
	)
	sol, err := api.client().RecaptchaV2(context.Background(), v2Site)
	if err != nil || sol.Answer != "token" {
		t.Fatalf("%v %v", sol, err)
	}
	if api.count("POST /api/solve") != 1 || api.count("GET /api/result") != 9 {
		t.Fatalf("calls %v", api.all())
	}
	for _, c := range api.all()[1:] {
		if c.query.Get("task_id") != testTask {
			t.Fatalf("task_id %q", c.query.Get("task_id"))
		}
	}
	pauses := api.clock.pauses()
	if !slices.Contains(pauses, 7*time.Second) || !slices.Contains(pauses, 15*time.Second) {
		t.Fatalf("pauses %v", pauses)
	}
}

func TestWaitWithoutIntervalGoesOnThroughTransientFailures(t *testing.T) {
	answers := []answer{}
	for range 6 {
		answers = append(answers, apiErr(503, "something_new"))
	}
	api := newAPI(t, append(answers, completed("token"))...)
	sol, err := api.client().Wait(context.Background(), testTask, 0)
	if err != nil || sol.Answer != "token" || len(api.all()) != 7 {
		t.Fatalf("%v %v, %d calls", sol, err, len(api.all()))
	}
	if slices.Max(api.clock.pauses()) > 8*time.Second {
		t.Fatalf("pauses %v", api.clock.pauses())
	}
}

func TestRetryAfterWhileWaiting(t *testing.T) {
	api := newAPI(t, limited("0"), limited("500"), completed("token"))
	if _, err := api.client().Wait(context.Background(), testTask, 0); err != nil {
		t.Fatal(err)
	}
	if got := api.clock.pauses(); !slices.Equal(got, []time.Duration{0, 120 * time.Second}) {
		t.Fatalf("pauses %v", got)
	}
}

func TestTransientFailuresUntilTheDeadline(t *testing.T) {
	api := newAPI(t, solveTimeout(), apiErr(500, CodeInternalError))
	_, err := api.client().RecaptchaV2(context.Background(), v2Site)
	e := skipcapError(t, err, KindDeadlineExceeded)
	if e.TaskID != testTask || !errors.Is(err, KindServer) || api.count("POST /api/solve") != 1 {
		t.Fatalf("%+v, cause %v", e, e.Cause)
	}
	if api.clock.since() > 300*time.Second {
		t.Fatalf("waited %v", api.clock.since())
	}
}

func TestTheseEndTheLongWaitAtOnce(t *testing.T) {
	cases := map[Kind]answer{
		KindInvalidRequest: apiErr(400, CodeInvalidWait),
		KindAuthentication: apiErr(401, CodeInvalidAPIKey),
		KindAPI:            apiErr(403, "forbidden"),
		KindNotFound:       apiErr(404, CodeTaskNotFound),
		KindQuotaExceeded:  apiErr(429, CodeQuotaExceeded),
		KindTaskFailed:     failed(CodeErrorBadProxy),
	}
	for kind, a := range cases {
		api := newAPI(t, solveTimeout(), a, completed("token"))
		_, err := api.client().RecaptchaV2(context.Background(), v2Site)
		skipcapError(t, err, kind)
		if len(api.all()) != 2 || len(api.clock.pauses()) != 0 {
			t.Fatalf("%s: %d calls, pauses %v", kind, len(api.all()), api.clock.pauses())
		}
	}
}

func TestCancelEndsTheLongWaitAtOnce(t *testing.T) {
	api := newAPI(t, solveTimeout(), apiErr(500, CodeInternalError))
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	api.clock.onSleep = func() {
		if len(api.clock.pauses()) == 3 {
			cancel()
		}
	}
	_, err := api.client().RecaptchaV2(ctx, v2Site)
	if !errors.Is(err, context.Canceled) || len(api.all()) != 4 {
		t.Fatalf("%v, %d calls", err, len(api.all()))
	}
}

func TestLessThanOneSecondLeft(t *testing.T) {
	api := newAPI(t, answer{status: 504, body: solveTimeout().body, advance: -500 * time.Millisecond})
	_, err := api.client().RecaptchaV2(context.Background(), v2Site,
		WithTimeouts(Timeouts{TokenDeadline: 60 * time.Second}))
	skipcapError(t, err, KindDeadlineExceeded)
	if len(api.all()) != 1 {
		t.Fatalf("%d calls", len(api.all()))
	}
}

func TestSubmitThenWaitWithInterval(t *testing.T) {
	n := 0
	api := newAPIFunc(t, func(c call) answer {
		if c.path == "/api/submit" {
			return processing()
		}
		n++
		switch n {
		case 2:
			return apiErr(500, CodeUnknownStatus)
		case 1, 3, 4, 5:
			return processing()
		}
		return completed("token")
	})
	client := api.client()
	taskID, err := client.Submit(context.Background(), v2Site)
	if err != nil || taskID != testTask {
		t.Fatalf("%q %v", taskID, err)
	}
	sol, err := client.Wait(context.Background(), taskID, 5*time.Second)
	if err != nil || sol.Answer != "token" {
		t.Fatalf("%v %v", sol, err)
	}
	calls := api.all()
	if calls[1].at != calls[0].at || calls[2].at-calls[1].at != 5*time.Second {
		t.Fatalf("reads at %v %v %v", calls[0].at, calls[1].at, calls[2].at)
	}
	for _, c := range calls[1:] {
		if c.query.Has("wait") {
			t.Fatal("polling must not wait on the API")
		}
	}
	if api.count("POST /api/report") != 0 {
		t.Fatal("no report without the caller")
	}
}

func TestPollingStopsAtItsDeadline(t *testing.T) {
	api := newAPI(t, processing())
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	_, err := api.client(WithTimeouts(Timeouts{PollDeadline: 20 * time.Second})).Wait(ctx, testTask, 5*time.Second)
	if e := skipcapError(t, err, KindDeadlineExceeded); e.TaskID != testTask || len(api.all()) != 4 {
		t.Fatalf("%+v, %d calls", e, len(api.all()))
	}

	long := newAPI(t, processing())
	_, err = long.client().Wait(context.Background(), testTask, 5*time.Second)
	skipcapError(t, err, KindDeadlineExceeded)
	if len(long.all()) != 36 || long.clock.since() >= 180*time.Second {
		t.Fatalf("%d calls in %v", len(long.all()), long.clock.since())
	}
}

func TestPollingGoesOnAfterTheRetriesOfOneRequest(t *testing.T) {
	for name, busy := range map[string]answer{
		"server error": apiErr(500, CodeInternalError),
		"no slot":      apiErr(503, CodeNoSlotAvailable),
		"bad gateway":  respond(502, "<html>Bad gateway</html>"),
		"rate limit":   limited("2"),
		"dropped":      {drop: true},
	} {
		api := newAPI(t, busy, busy, busy, busy, completed("token"))
		sol, err := api.client().Wait(context.Background(), testTask, 5*time.Second)
		if err != nil || sol.Answer != "token" || len(api.all()) != 5 {
			t.Fatalf("%s: %v %v, %d calls", name, sol, err, len(api.all()))
		}
		if pauses := api.clock.pauses(); !slices.Contains(pauses, 5*time.Second) {
			t.Fatalf("%s: pauses %v", name, pauses)
		}
	}

	api := newAPI(t, apiErr(500, CodeInternalError))
	_, err := api.client(WithTimeouts(Timeouts{PollDeadline: 30 * time.Second})).Wait(context.Background(), testTask, 5*time.Second)
	if e := skipcapError(t, err, KindDeadlineExceeded); !errors.Is(e, KindServer) {
		t.Fatalf("cause %v", e.Cause)
	}
}

func TestPollingEnds(t *testing.T) {
	api := newAPI(t, apiErr(404, CodeTaskNotFound))
	_, err := api.client().Wait(context.Background(), testTask, 5*time.Second)
	skipcapError(t, err, KindNotFound)

	unsolved := newAPI(t, processing(), failed(CodeErrorCaptchaUnsolvable))
	_, err = unsolved.client().Wait(context.Background(), testTask, 5*time.Second)
	if e := skipcapError(t, err, KindTaskFailed); e.Code != CodeErrorCaptchaUnsolvable || len(unsolved.all()) != 2 {
		t.Fatalf("%+v, %d calls", e, len(unsolved.all()))
	}
}

func TestWaitWithoutIntervalWaitsOnTheAPI(t *testing.T) {
	api := newAPI(t, processing(), completed("token"))
	sol, err := api.client().Wait(context.Background(), testTask, 0)
	if err != nil || sol.Answer != "token" {
		t.Fatalf("%v %v", sol, err)
	}
	for _, c := range api.all() {
		if c.query.Get("wait") != "60" {
			t.Fatalf("wait %q", c.query.Get("wait"))
		}
	}
	if len(api.clock.pauses()) != 0 {
		t.Fatalf("pauses %v", api.clock.pauses())
	}
}

func TestResultLooksOnce(t *testing.T) {
	api := newAPI(t, processing(), completed("token"))
	client := api.client()
	sol, err := client.Result(context.Background(), testTask, 0)
	if sol != nil || err != nil {
		t.Fatalf("%v %v", sol, err)
	}
	sol, err = client.Result(context.Background(), testTask, 30*time.Second)
	if err != nil || sol.Answer != "token" {
		t.Fatalf("%v %v", sol, err)
	}
	calls := api.all()
	if calls[0].query.Has("wait") || calls[1].query.Get("wait") != "30" {
		t.Fatalf("queries %v %v", calls[0].query, calls[1].query)
	}
	for _, badWait := range []time.Duration{61 * time.Second, 500 * time.Millisecond, 1500 * time.Millisecond} {
		if _, err := client.Result(context.Background(), testTask, badWait); err == nil {
			t.Fatalf("wait %v must be refused", badWait)
		}
	}
	if len(api.all()) != 2 {
		t.Fatal("a refused wait must not be sent")
	}
}
