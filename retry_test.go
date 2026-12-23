package skipcap

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestServerErrorOnSolveWithoutKeyIsNotRepeated(t *testing.T) {
	api := newAPI(t, apiErr(500, CodeInternalError), completed("ok"))
	_, err := api.client(WithIdempotency(false)).RecaptchaV2(context.Background(), v2Site)
	if e := skipcapError(t, err, KindServer); e.Code != CodeInternalError {
		t.Fatalf("code %q", e.Code)
	}
	calls := api.all()
	if len(calls) != 1 || calls[0].header.Get("Idempotency-Key") != "" {
		t.Fatalf("calls %v", calls)
	}
}

func TestServerErrorOnSolveWithKeyIsRepeatedWithTheSameKey(t *testing.T) {
	api := newAPI(t, apiErr(500, CodeInternalError), apiErr(500, CodeUnknownStatus), completed("ok"))
	sol, err := api.client().RecaptchaV2(context.Background(), v2Site)
	if err != nil || sol.Answer != "ok" {
		t.Fatalf("%v %v", sol, err)
	}
	keys := map[string]bool{}
	for _, c := range api.all() {
		keys[c.header.Get("Idempotency-Key")] = true
	}
	if len(api.all()) != 3 || len(keys) != 1 {
		t.Fatalf("%d calls, keys %v", len(api.all()), keys)
	}
}

func TestOwnKeyIsSentUnchanged(t *testing.T) {
	api := newAPI(t, apiErr(500, CodeInternalError), processing())
	if _, err := api.client().Submit(context.Background(), TextTask{Text: "2 + 2?"}, WithIdempotencyKey("order-42")); err != nil {
		t.Fatal(err)
	}
	for _, c := range api.all() {
		if c.header.Get("Idempotency-Key") != "order-42" {
			t.Fatalf("key %q", c.header.Get("Idempotency-Key"))
		}
	}
	if len(api.all()) != 2 {
		t.Fatalf("%d calls", len(api.all()))
	}
}

func TestRateLimitAsTextAndJSONPauses15Seconds(t *testing.T) {
	for _, form := range []answer{respond(429, "ERROR_RATE_LIMIT"), respond(429, `{"status":0,"request":"ERROR_RATE_LIMIT"}`)} {
		api := newAPI(t, form, completed("ok"))
		if _, err := api.client(WithIdempotency(false)).Image(context.Background(), ImageTask{ImageBase64: "AAAA"}); err != nil {
			t.Fatal(err)
		}
		calls := api.all()
		if gap := calls[1].at - calls[0].at; gap != 15*time.Second {
			t.Fatalf("%s: pause %v", form.body, gap)
		}
	}
	api := newAPI(t, respond(429, "ERROR_RATE_LIMIT"))
	_, err := api.client().Image(context.Background(), ImageTask{ImageBase64: "AAAA"})
	if e := skipcapError(t, err, KindRateLimit); e.Code != CodeErrorRateLimit || len(api.all()) != 3 {
		t.Fatalf("code %q, %d calls", e.Code, len(api.all()))
	}
}

func TestResultRateLimitInEveryForm(t *testing.T) {
	for _, form := range []answer{respond(429, "ERROR_RATE_LIMIT"), respond(429, `{"status":0,"request":"ERROR_RATE_LIMIT"}`)} {
		api := newAPI(t, form, completed("token"))
		if sol, err := api.client().Result(context.Background(), testTask, 0); err != nil || sol.Answer != "token" {
			t.Fatalf("%v %v", sol, err)
		}
		if got := api.clock.pauses(); len(got) != 1 || got[0] != 15*time.Second {
			t.Fatalf("pauses %v", got)
		}
	}
	api := newAPI(t, limited("5"), completed("token"))
	if _, err := api.client().Result(context.Background(), testTask, 0); err != nil {
		t.Fatal(err)
	}
	if got := api.clock.pauses(); len(got) != 1 || got[0] != 5*time.Second {
		t.Fatalf("pauses %v", got)
	}
	refused := newAPI(t, limited("5"))
	_, err := refused.client().Result(context.Background(), testTask, 0)
	if e := skipcapError(t, err, KindRateLimit); e.Code != CodeErrorRateLimit {
		t.Fatalf("code %q", e.Code)
	}
}

func TestRetryAfterAbove120SecondsIsNotWaitedFor(t *testing.T) {
	api := newAPI(t, limited("121"), processing())
	_, err := api.client().Result(context.Background(), testTask, 10*time.Second)
	skipcapError(t, err, KindRateLimit)
	if len(api.all()) != 1 {
		t.Fatalf("%d calls", len(api.all()))
	}
}

func TestQuotaExceededIsNotRepeatedAndIsNotARateLimit(t *testing.T) {
	api := newAPI(t, apiErr(429, CodeQuotaExceeded), completed("ok"))
	_, err := api.client().RecaptchaV2(context.Background(), v2Site)
	skipcapError(t, err, KindQuotaExceeded)
	if errors.Is(err, KindRateLimit) || !errors.Is(err, KindAPI) || len(api.all()) != 1 {
		t.Fatalf("%v, %d calls", err, len(api.all()))
	}
}

func TestNeverRepeated(t *testing.T) {
	cases := []answer{
		apiErr(503, CodeRecaptchaNotConfigured),
		apiErr(409, CodeTaskNotCompleted),
		apiErr(422, CodeInvalidPageURL),
		apiErr(401, CodeInvalidAPIKey),
	}
	for _, a := range cases {
		api := newAPI(t, a, completed("ok"))
		if _, err := api.client().RecaptchaV2(context.Background(), v2Site); err == nil || len(api.all()) != 1 {
			t.Fatalf("%d: %v, %d calls", a.status, err, len(api.all()))
		}
	}
}

func TestBusyBeforeTheTaskIsRepeatedWithoutKey(t *testing.T) {
	api := newAPI(t, apiErr(503, CodeNoSlotAvailable), apiErr(503, CodeQuotaUnavailable), completed("ok"))
	if _, err := api.client(WithIdempotency(false)).RecaptchaV2(context.Background(), v2Site); err != nil {
		t.Fatal(err)
	}
	if len(api.all()) != 3 {
		t.Fatalf("%d calls", len(api.all()))
	}
	for _, p := range api.clock.pauses() {
		if p > 8*time.Second {
			t.Fatalf("pause %v", p)
		}
	}
}

func TestResultAtMostTwoRepeats(t *testing.T) {
	api := newAPI(t, apiErr(500, CodeInternalError))
	_, err := api.client().Result(context.Background(), testTask, 0)
	skipcapError(t, err, KindServer)
	if len(api.all()) != 3 {
		t.Fatalf("%d calls", len(api.all()))
	}
}

func TestServerErrorThatIsNotJSON(t *testing.T) {
	api := newAPI(t, respond(502, "<html>Bad gateway</html>"))
	_, err := api.client().Result(context.Background(), testTask, 0)
	e := skipcapError(t, err, KindServer)
	if e.Code != "" || string(e.Body) != "<html>Bad gateway</html>" || len(api.all()) != 3 {
		t.Fatalf("%+v, %d calls", e, len(api.all()))
	}
	post := newAPI(t, respond(502, "<html>Bad gateway</html>"))
	_, err = post.client(WithIdempotency(false)).RecaptchaV2(context.Background(), v2Site)
	skipcapError(t, err, KindServer)
	if len(post.all()) != 1 {
		t.Fatalf("%d calls", len(post.all()))
	}
}

func TestPostWithoutKeyIsRepeatedAfterARefusedConnectionOnly(t *testing.T) {
	api := newAPI(t, answer{refuse: true}, completed("ok"))
	if _, err := api.client(WithIdempotency(false)).RecaptchaV2(context.Background(), v2Site); err != nil {
		t.Fatal(err)
	}
	if len(api.all()) != 2 {
		t.Fatalf("%d calls", len(api.all()))
	}

	broken := newAPI(t, answer{drop: true})
	_, err := broken.client(WithIdempotency(false)).RecaptchaV2(context.Background(), v2Site)
	skipcapError(t, err, KindConnection)
	if len(broken.all()) != 1 {
		t.Fatalf("%d calls", len(broken.all()))
	}

	keyed := newAPI(t, answer{drop: true})
	_, err = keyed.client().Submit(context.Background(), v2Site)
	skipcapError(t, err, KindConnection)
	if len(keyed.all()) != 3 {
		t.Fatalf("%d calls", len(keyed.all()))
	}
}

func TestRequestTimeout(t *testing.T) {
	api := newAPI(t, answer{hang: true})
	_, err := api.realClient(WithTimeouts(Timeouts{Request: 20 * time.Millisecond})).Result(context.Background(), testTask, 0)
	skipcapError(t, err, KindTimeout)
	if !errors.Is(err, KindConnection) || len(api.all()) != 3 {
		t.Fatalf("%v, %d calls", err, len(api.all()))
	}

	post := newAPI(t, answer{hang: true})
	_, err = post.realClient(WithIdempotency(false)).Submit(context.Background(), v2Site,
		WithTimeouts(Timeouts{Request: 20 * time.Millisecond}))
	skipcapError(t, err, KindTimeout)
	if len(post.all()) != 1 {
		t.Fatalf("%d calls", len(post.all()))
	}
}

func TestCancelStopsAtOnceWithItsCause(t *testing.T) {
	api := newAPI(t, answer{hang: true})
	ctx, cancel := context.WithCancelCause(context.Background())
	stop := errors.New("stop")
	time.AfterFunc(20*time.Millisecond, func() { cancel(stop) })
	_, err := api.realClient().RecaptchaV2(ctx, v2Site)
	if !errors.Is(err, stop) || len(api.all()) != 1 {
		t.Fatalf("%v, %d calls", err, len(api.all()))
	}
}

func TestContextDeadlineStopsARequestInFlight(t *testing.T) {
	api := newAPI(t, answer{hang: true})
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	_, err := api.realClient().RecaptchaV2(ctx, v2Site)
	e := skipcapError(t, err, KindDeadlineExceeded)
	if e.TaskID != "" || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("%+v", e)
	}
}

func TestDeadlineOfTimeoutsStopsARequestInFlight(t *testing.T) {
	api := newAPI(t, answer{hang: true})
	_, err := api.realClient().RecaptchaV2(context.Background(), v2Site,
		WithTimeouts(Timeouts{TokenDeadline: 50 * time.Millisecond}))
	skipcapError(t, err, KindDeadlineExceeded)
}

func TestIdempotencyCodes(t *testing.T) {
	api := newAPI(t, apiErr(503, CodeIdempotencyUnavailable), completed("ok"))
	if _, err := api.client().RecaptchaV2(context.Background(), v2Site); err != nil {
		t.Fatal(err)
	}
	calls := api.all()
	if len(calls) != 2 || calls[0].header.Get("Idempotency-Key") != calls[1].header.Get("Idempotency-Key") {
		t.Fatalf("calls %v", calls)
	}
	for _, a := range []answer{apiErr(400, CodeInvalidIdempotencyKey), apiErr(409, CodeIdempotencyConflict)} {
		refused := newAPI(t, a, completed("ok"))
		_, err := refused.client().Submit(context.Background(), TextTask{Text: "2 + 2?"})
		skipcapError(t, err, KindInvalidRequest)
		if len(refused.all()) != 1 {
			t.Fatalf("%d: %d calls", a.status, len(refused.all()))
		}
	}
}

func TestOtherConflictsStayAPlainAPIError(t *testing.T) {
	for _, code := range []string{CodeTaskNotCompleted, CodeReportWindowExpired} {
		api := newAPI(t, apiErr(409, code))
		err := api.client().Report(context.Background(), testTask, Bad)
		if e := skipcapError(t, err, KindAPI); e.Code != code || e.Status != 409 || len(api.all()) != 1 {
			t.Fatalf("%+v, %d calls", e, len(api.all()))
		}
	}
}

func TestReportIsRepeatedOnServerErrors(t *testing.T) {
	api := newAPI(t, apiErr(500, CodeInternalError), respond(200, `{"task_id":"t","result":"good","status":"recorded"}`))
	if err := api.client().Report(context.Background(), testTask, Good); err != nil {
		t.Fatal(err)
	}
	if len(api.all()) != 2 {
		t.Fatalf("%d calls", len(api.all()))
	}
}
