package skipcap

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"strings"
	"testing"
	"time"
)

func TestAkamaiWebEncodeAndOptions(t *testing.T) {
	api := newAPI(t, completedWith(`{"payload":"v1_ok"}`, `{"solve_time_ms":410}`))
	c := api.client()

	emptyAbck := ""
	bmsz := "secret-bmsz-cookie"
	zero := 0
	probe := false
	task := AkamaiWebTask{
		PageURL:        " https://example.com/checkout ",
		UserAgent:      " Mozilla/5.0 Chrome/136.0 ",
		AcceptLanguage: " en-US,en;q=0.9 ",
		Cookies:        map[string]string{"ak_bmsc": "secret-ak-bmsc"},
		Material: &AkamaiMaterial{
			Family:     AkamaiFamilySensorV3,
			Profile:    " mac154 ",
			ScriptURL:  " https://example.com/sensor.js ",
			ClientIP:   " 203.0.113.10 ",
			Abck:       &emptyAbck,
			Bmsz:       &bmsz,
			ScriptHash: " " + strings.Repeat("a", 64) + " ",
			ScriptUnits: []AkamaiScriptUnit{
				{Src: " https://example.com/sensor.js ", Code: "window._secret=1;"},
				{Src: "   ", Code: "window._inline=1;"},
			},
			XhrOverrides: []AkamaiXhrOverride{
				{URLContains: " /aux/config ", Status: 200, Body: ""},
				{URLContains: " /aux/token ", Status: 201, Body: "secret-body", ContentType: " text/plain "},
			},
			TimerTicks:     &zero,
			MouseRounds:    &zero,
			EmitJudgeProbe: &probe,
		},
	}
	sol, err := c.AkamaiWeb(context.Background(), task)
	if err != nil {
		t.Fatal(err)
	}
	if sol.Answer != `{"payload":"v1_ok"}` || sol.SolveTime != 410*time.Millisecond {
		t.Fatalf("unexpected solution: %+v", sol)
	}

	var got map[string]json.RawMessage
	if err := json.Unmarshal(api.all()[0].body, &got); err != nil {
		t.Fatal(err)
	}
	if string(got["type"]) != `"akamai_web"` || string(got["page_url"]) != `"https://example.com/checkout"` ||
		string(got["user_agent"]) != `"Mozilla/5.0 Chrome/136.0"` || string(got["accept_language"]) != `"en-US,en;q=0.9"` {
		t.Fatalf("top-level body: %v", got)
	}
	if _, hasOpts := got["options"]; hasOpts {
		t.Fatalf("akamai_web must not send options wrapper: %s", api.all()[0].body)
	}

	var mat struct {
		Family      string  `json:"family"`
		Abck        *string `json:"abck"`
		Bmsz        *string `json:"bmsz"`
		SbsdO       *string `json:"sbsd_o"`
		ScriptUnits []struct {
			Src  string `json:"src"`
			Code string `json:"code"`
		} `json:"script_units"`
		XhrOverrides []struct {
			URLContains string  `json:"url_contains"`
			Status      int     `json:"status"`
			Body        string  `json:"body"`
			ContentType *string `json:"content_type"`
		} `json:"xhr_overrides"`
		TimerTicks     *int  `json:"timer_ticks"`
		MouseRounds    *int  `json:"mouse_rounds"`
		EmitJudgeProbe *bool `json:"emit_judge_probe"`
	}
	if err := json.Unmarshal(got["material"], &mat); err != nil {
		t.Fatal(err)
	}
	if mat.Family != "sensor_v3" || mat.Abck == nil || *mat.Abck != "" || mat.Bmsz == nil || *mat.Bmsz != bmsz || mat.SbsdO != nil {
		t.Fatalf("cookie pointer semantics wrong: %+v", mat)
	}
	if len(mat.ScriptUnits) != 2 || mat.ScriptUnits[0].Src != "https://example.com/sensor.js" ||
		mat.ScriptUnits[1].Src != "" || mat.ScriptUnits[1].Code != "window._inline=1;" {
		t.Fatalf("script_units wrong: %+v", mat.ScriptUnits)
	}
	if len(mat.XhrOverrides) != 2 || mat.XhrOverrides[0].Body != "" {
		t.Fatalf("xhr_overrides wrong: %+v", mat.XhrOverrides)
	}
	if mat.XhrOverrides[0].ContentType != nil {
		t.Fatalf("empty content_type must be omitted: %+v", mat.XhrOverrides[0])
	}
	if mat.XhrOverrides[1].ContentType == nil || *mat.XhrOverrides[1].ContentType != "text/plain" {
		t.Fatalf("expected trimmed content_type, got %+v", mat.XhrOverrides[1])
	}
	if mat.TimerTicks == nil || *mat.TimerTicks != 0 || mat.MouseRounds == nil || *mat.MouseRounds != 0 || mat.EmitJudgeProbe == nil || *mat.EmitJudgeProbe {
		t.Fatalf("zero/false numeric/bool fields lost: %+v", mat)
	}
}

func TestAkamaiWebValidationFailsBeforeRequest(t *testing.T) {
	api := newAPI(t, completed("ok"))
	c := api.client()
	ctx := context.Background()
	neg := -1

	bad := []AkamaiWebTask{
		{PageURL: "https://example.com/"},
		{PageURL: "https://example.com/", Material: &AkamaiMaterial{}},
		{PageURL: "  ", Material: &AkamaiMaterial{Family: AkamaiFamilySensorV3}},
		{PageURL: "https://example.com/", Material: &AkamaiMaterial{Family: AkamaiFamilySensorV3, TimerTicks: &neg}},
		{PageURL: "https://example.com/", Material: &AkamaiMaterial{Family: AkamaiFamilySensorV3, ScriptUnits: []AkamaiScriptUnit{{Src: "https://example.com/a.js", Code: "  "}}}},
		{PageURL: "https://example.com/", Material: &AkamaiMaterial{Family: AkamaiFamilySensorV3, XhrOverrides: []AkamaiXhrOverride{{URLContains: "/x", Status: 99, Body: ""}}}},
		{Material: &AkamaiMaterial{Family: AkamaiFamilySecCpt, SecCptCookie: ""}},
		{Material: &AkamaiMaterial{Family: AkamaiFamilySecCpt, SecCptCookie: "seed~sig", SecCptChallenge: &AkamaiSecCptChallenge{Token: "t", Timestamp: 1, Nonce: "n", Difficulty: 1, Count: 5}}},
	}
	for i, task := range bad {
		if _, err := c.AkamaiWeb(ctx, task); err == nil {
			t.Fatalf("case %d: expected validation error", i)
		}
	}
	if _, err := c.Submit(ctx, bad[0]); err == nil {
		t.Fatal("Submit without Material must fail")
	}
	if len(api.all()) != 0 {
		t.Fatalf("expected 0 HTTP calls, got %d", len(api.all()))
	}
}

func TestAkamaiWebDeadlineResendabilityAndErrors(t *testing.T) {
	// Uses TokenDeadline (300 s).
	deadlineAPI := newAPI(t, solveTimeout(), processing())
	_, err := deadlineAPI.client().AkamaiWeb(context.Background(), AkamaiWebTask{
		PageURL:  "https://example.com/",
		Material: &AkamaiMaterial{Family: AkamaiFamilySensorV3, ScriptURL: "https://example.com/s.js", Script: "1"},
	})
	skipcapError(t, err, KindDeadlineExceeded)
	if got := deadlineAPI.clock.since(); got != 300*time.Second {
		t.Fatalf("deadline %v, want 300s", got)
	}

	// sec_cpt (and context continuation) is never auto-resent even on runtime_failed.
	secCpt := AkamaiWebTask{
		Material: &AkamaiMaterial{
			Family:       AkamaiFamilySecCpt,
			SecCptCookie: "seed~token",
			SecCptChallenge: &AkamaiSecCptChallenge{
				Token: "secret-pow-token", Timestamp: 100, Nonce: "secret-nonce", Difficulty: 10, Count: 1,
			},
		},
	}
	secAPI := newAPI(t, failedCode(CodeRuntimeFailed, "runtime_failed"), completed("ok"))
	_, err = secAPI.client().AkamaiWeb(context.Background(), secCpt)
	e := skipcapError(t, err, KindTaskFailed)
	if e.Code != CodeRuntimeFailed || len(secAPI.all()) != 1 {
		t.Fatalf("sec_cpt resend check: err=%v calls=%d", err, len(secAPI.all()))
	}

	// Stateless sensor_v3 resends on runtime_failed, stops on akamai_error, and decodes AkamaiFailure.
	stateless := AkamaiWebTask{
		PageURL:  "https://example.com/",
		Material: &AkamaiMaterial{Family: AkamaiFamilySensorV3, ScriptURL: "https://example.com/s.js", Script: "1"},
	}
	resendAPI := newAPI(t, failedCode(CodeRuntimeFailed, "runtime_failed"), completed("ok2"))
	sol, err := resendAPI.client().AkamaiWeb(context.Background(), stateless)
	if err != nil || sol.Answer != "ok2" || len(resendAPI.all()) != 2 {
		t.Fatalf("stateless resend: sol=%v err=%v calls=%d", sol, err, len(resendAPI.all()))
	}

	akamaiFailBody := `{"task_id":"` + testTask + `","status":"failed","error":{"code":"akamai_error","message":"rejected","akamai_failure":{"code":"akamai_error","disposition":"evidence_only","retryable":false}},"billing":{"charged":false}}`
	stopAPI := newAPI(t, respond(200, akamaiFailBody), completed("ok3"))
	_, err = stopAPI.client().AkamaiWeb(context.Background(), stateless)
	e = skipcapError(t, err, KindTaskFailed)
	if e.Code != CodeAkamaiError || len(stopAPI.all()) != 1 || e.AkamaiFailure == nil || e.AkamaiFailure.Disposition != "evidence_only" || e.AkamaiFailure.Retryable {
		t.Fatalf("akamai_error failure: %+v calls=%d", e, len(stopAPI.all()))
	}

	for _, code := range []string{CodeAkamaiContextExpired, CodeAkamaiContextInvalid, CodeAkamaiScriptUnavailable} {
		termBody := `{"task_id":"` + testTask + `","status":"failed","error":{"code":"` + code + `","message":"terminal","akamai_failure":{"code":"` + code + `","disposition":"terminal","retryable":false}},"billing":{"charged":false}}`
		termAPI := newAPI(t, respond(200, termBody), completed("ok-never"))
		_, err = termAPI.client().AkamaiWeb(context.Background(), stateless)
		e = skipcapError(t, err, KindTaskFailed)
		if e.Code != code || len(termAPI.all()) != 1 || e.AkamaiFailure == nil || e.AkamaiFailure.Retryable {
			t.Fatalf("%s failure: %+v calls=%d", code, e, len(termAPI.all()))
		}
	}

	unconfigured := newAPI(t, apiErr(503, CodeAkamaiNotConfigured), completed("ok4"))
	_, err = unconfigured.client().AkamaiWeb(context.Background(), stateless)
	if e := skipcapError(t, err, KindServer); e.Code != CodeAkamaiNotConfigured || len(unconfigured.all()) != 1 {
		t.Fatalf("503 akamai_not_configured: %+v calls=%d", e, len(unconfigured.all()))
	}
}

func TestAkamaiWebRedaction(t *testing.T) {
	abck := "secret-abck-cookie"
	task := AkamaiWebTask{
		PageURL: "https://example.com/",
		Cookies: map[string]string{"_abck": "secret-cookie-val"},
		Material: &AkamaiMaterial{
			Family:       AkamaiFamilySecCpt,
			Abck:         &abck,
			Script:       "secret-inline-script",
			Context:      "secret-next-context",
			SecCptCookie: "secret-sec-cpt-cookie~1",
			ScriptUnits:  []AkamaiScriptUnit{{Src: "https://example.com/a.js", Code: "secret-unit-code"}},
			XhrOverrides: []AkamaiXhrOverride{{URLContains: "secret-url-needle", Status: 200, Body: "secret-xhr-body"}},
			SecCptChallenge: &AkamaiSecCptChallenge{
				Token: "secret-challenge-token", Timestamp: 100, Nonce: "secret-challenge-nonce", Difficulty: 5, Count: 1,
			},
		},
	}

	var out bytes.Buffer
	for _, verb := range []string{"%v", "%+v", "%#v", "%s"} {
		fmt.Fprintf(&out, verb+"\n", task)
	}
	slog.New(slog.NewJSONHandler(&out, nil)).Info("x", "task", task)
	for _, secret := range []string{
		"secret-abck-cookie", "secret-cookie-val", "secret-inline-script",
		"secret-next-context", "secret-sec-cpt-cookie", "secret-unit-code",
		"secret-url-needle", "secret-xhr-body", "secret-challenge-token", "secret-challenge-nonce",
	} {
		if strings.Contains(out.String(), secret) {
			t.Fatalf("AkamaiWebTask formatted output leaked %q:\n%s", secret, out.String())
		}
	}

	echo := fmt.Sprintf(`{"error":{"code":"invalid_params:%s","message":"bad secret-sec-cpt-cookie~1 and secret-url-needle and %s","akamai_failure":{"code":"err:%s","disposition":"bad:secret-sec-cpt-cookie~1","retryable":false}}}`, testKey, testKey, "secret-url-needle")
	api := newAPI(t, answer{status: 422, body: echo, header: map[string]string{"X-Request-ID": "req-" + testKey}})
	_, err := api.client().AkamaiWeb(context.Background(), task)
	e := skipcapError(t, err, KindInvalidRequest)
	for _, text := range []string{e.Code, e.Message, e.RequestID, string(e.Body), e.AkamaiFailure.Code, e.AkamaiFailure.Disposition, e.Error()} {
		if strings.Contains(text, "secret-sec-cpt-cookie") || strings.Contains(text, "secret-url-needle") || strings.Contains(text, testKey) || !strings.Contains(text, redacted) {
			t.Fatalf("error not redacted: %q", text)
		}
	}

	taskFail := fmt.Sprintf(`{"task_id":%q,"status":"failed","billing":{"charged":false,"reason":"fail-%s"},"error":{"code":"akamai_error:%s","message":"rejected","akamai_failure":{"code":"%s","disposition":"secret-sec-cpt-cookie~1","retryable":false}}}`, testTask, "secret-url-needle", testKey, "secret-url-needle")
	failAPI := newAPI(t, respond(200, taskFail))
	_, err = failAPI.client().AkamaiWeb(context.Background(), task)
	fe := skipcapError(t, err, KindTaskFailed)
	for _, text := range []string{fe.Code, fe.Billing.Reason, fe.AkamaiFailure.Code, fe.AkamaiFailure.Disposition, fe.Error()} {
		if strings.Contains(text, "secret-sec-cpt-cookie") || strings.Contains(text, "secret-url-needle") || strings.Contains(text, testKey) || !strings.Contains(text, redacted) {
			t.Fatalf("task failure not redacted: %q", text)
		}
	}
}

func TestSubmitPollAndReportRedactTaskSecrets(t *testing.T) {
	task := AkamaiWebTask{
		PageURL: "https://example.com/",
		Cookies: map[string]string{"_abck": "secret-submit-cookie"},
		Material: &AkamaiMaterial{
			Family:       AkamaiFamilySecCpt,
			SecCptCookie: "secret-sec-cpt-val~1",
			XhrOverrides: []AkamaiXhrOverride{{URLContains: "secret-xhr-needle", Status: 200, Body: "ok"}},
			SecCptChallenge: &AkamaiSecCptChallenge{
				Token: "secret-challenge-tok", Timestamp: 100, Nonce: "secret-challenge-nc", Difficulty: 1, Count: 1,
			},
		},
	}

	echoErr := func(status int, extra string) answer {
		body := fmt.Sprintf(`{"error":{"code":"err:%s","message":"bad secret-submit-cookie secret-sec-cpt-val~1 secret-xhr-needle %s"}}`, testKey, extra)
		return answer{status: status, body: body}
	}
	failTaskBody := fmt.Sprintf(`{"task_id":%q,"status":"failed","error":{"code":"akamai_error:%s","message":"secret-submit-cookie secret-sec-cpt-val~1 secret-xhr-needle","akamai_failure":{"code":"%s","disposition":"secret-sec-cpt-val~1","retryable":false}},"billing":{"charged":false}}`, testTask, testKey, "secret-xhr-needle")

	api := newAPI(
		t,
		respond(200, fmt.Sprintf(`{"task_id":%q}`, testTask)),
		echoErr(404, "result"),
		respond(200, failTaskBody),
		echoErr(400, "report"),
	)
	c := api.client()

	id, err := c.Submit(context.Background(), task)
	if err != nil || id != testTask {
		t.Fatalf("Submit got (%q, %v)", id, err)
	}

	_, err = c.Result(context.Background(), id, 0)
	re := skipcapError(t, err, KindNotFound)
	for _, secret := range []string{"secret-submit-cookie", "secret-sec-cpt-val", "secret-xhr-needle", testKey} {
		if strings.Contains(re.Error()+string(re.Body), secret) {
			t.Fatalf("Result leaked %q: %s", secret, re.Error())
		}
	}

	_, err = c.Wait(context.Background(), id, 0)
	we := skipcapError(t, err, KindTaskFailed)
	for _, secret := range []string{"secret-submit-cookie", "secret-sec-cpt-val", "secret-xhr-needle", testKey} {
		if strings.Contains(we.Error()+we.AkamaiFailure.Disposition+we.AkamaiFailure.Code, secret) {
			t.Fatalf("Wait leaked %q: %+v", secret, we)
		}
	}

	err = c.Report(context.Background(), id, Bad)
	rpe := skipcapError(t, err, KindInvalidRequest)
	for _, secret := range []string{"secret-submit-cookie", "secret-sec-cpt-val", "secret-xhr-needle", testKey} {
		if strings.Contains(rpe.Error()+string(rpe.Body), secret) {
			t.Fatalf("Report leaked %q: %s", secret, rpe.Error())
		}
	}
}

func TestSolveTimeoutThenResultRedactsTaskSecrets(t *testing.T) {
	task := AkamaiWebTask{
		PageURL: "https://example.com/",
		Cookies: map[string]string{"_abck": "secret-timeout-cookie"},
		Material: &AkamaiMaterial{
			Family: AkamaiFamilySensorV3,
			Script: "window._t=1;",
		},
	}
	solveTimeout := respond(504, fmt.Sprintf(`{"task_id":%q,"error":{"code":"solve_timeout","message":"still running"}}`, testTask))
	resultFail := respond(200, fmt.Sprintf(`{"task_id":%q,"status":"failed","error":{"code":"akamai_error","message":"secret-timeout-cookie","akamai_failure":{"code":"akamai_error","disposition":"secret-timeout-cookie","retryable":false}},"billing":{"charged":false}}`, testTask))

	api := newAPI(t, solveTimeout, resultFail)
	c := api.client()

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	_, err := c.AkamaiWeb(ctx, task)
	de := skipcapError(t, err, KindDeadlineExceeded)
	if de.TaskID != testTask {
		t.Fatalf("expected TaskID %q, got %q", testTask, de.TaskID)
	}

	_, err = c.Result(context.Background(), de.TaskID, 0)
	fe := skipcapError(t, err, KindTaskFailed)
	if strings.Contains(fe.AkamaiFailure.Disposition, "secret-timeout-cookie") {
		t.Fatalf("Result after Solve timeout leaked disposition: %+v", fe.AkamaiFailure)
	}

	proxyAPI := newAPI(
		t,
		respond(200, fmt.Sprintf(`{"task_id":%q}`, "task-proxy-1")),
		respond(404, `{"error":{"code":"task_not_found","message":"missing secret-proxy-password"},"proxy_password":"pw"}`),
		respond(200, fmt.Sprintf(`{"task_id":%q}`, "task-proxy-2")),
		respond(404, `{"error":{"code":"task_not_found","message":"missing composite"},"proxy_password":"ab:cd"}`),
	)
	pc := proxyAPI.client()
	proxyID, err := pc.Submit(context.Background(), TurnstileTask{
		SiteKey: "0x4AAAAAAA",
		PageURL: "https://example.com/",
		TaskProxy: &TaskProxy{
			Type:     "http",
			Host:     "203.0.113.9",
			Port:     8080,
			Login:    "usr",
			Password: "pw",
		},
	})
	if err != nil {
		t.Fatalf("proxy Submit err=%v", err)
	}
	_, err = pc.Result(context.Background(), proxyID, 0)
	pe := skipcapError(t, err, KindNotFound)
	if strings.Contains(string(pe.Body), `"pw"`) || !strings.Contains(string(pe.Body), redacted) {
		t.Fatalf("Result after Turnstile Submit leaked short proxy password: %s", string(pe.Body))
	}

	shortPairID, err := pc.Submit(context.Background(), TurnstileTask{
		SiteKey: "0x4AAAAAAA",
		PageURL: "https://example.com/",
		TaskProxy: &TaskProxy{
			Type:     "http",
			Host:     "203.0.113.9",
			Port:     8080,
			Login:    "ab",
			Password: "cd",
		},
	})
	if err != nil {
		t.Fatalf("short pair proxy Submit err=%v", err)
	}
	_, err = pc.Result(context.Background(), shortPairID, 0)
	spe := skipcapError(t, err, KindNotFound)
	if strings.Contains(string(spe.Body), `"ab:cd"`) || !strings.Contains(string(spe.Body), redacted) {
		t.Fatalf("Result after Turnstile Submit leaked short composite proxy pair: %s", string(spe.Body))
	}
}

func TestTaskSecretCacheBoundsAt1024Tasks(t *testing.T) {
	api := newAPI(
		t,
		respond(404, `{"error":{"code":"task_not_found","message":"secret-task-1-cookie"}}`),
		respond(404, `{"error":{"code":"task_not_found","message":"secret-latest-cookie"}}`),
		respond(404, `{"error":{"code":"task_not_found","message":"secret-refreshed"},"proxy_password":"s1"}`),
	)
	c := api.client()

	c.rememberTaskSecrets("task-0", &settings{extraSecrets: []string{"secret-old-cookie", "s1"}})
	c.rememberTaskSecrets("task-1", &settings{extraSecrets: []string{"secret-task-1-cookie"}})
	for i := 2; i < maxTrackedTaskSecrets; i++ {
		c.rememberTaskSecrets(fmt.Sprintf("task-%d", i), &settings{extraSecrets: []string{"secret-middle-cookie"}})
	}
	// Re-remembering task-0 refreshes its recency, so task-1 is evicted instead when task-1024 arrives.
	c.rememberTaskSecrets("task-0", &settings{extraSecrets: []string{"secret-refreshed", "s1"}})
	c.rememberTaskSecrets(fmt.Sprintf("task-%d", maxTrackedTaskSecrets), &settings{extraSecrets: []string{"secret-latest-cookie"}})

	_, err := c.Result(context.Background(), "task-1", 0)
	oldErr := skipcapError(t, err, KindNotFound)
	if !strings.Contains(oldErr.Message, "secret-task-1-cookie") {
		t.Fatalf("expected evicted task-1 secret to no longer be tracked, got %q", oldErr.Message)
	}

	_, err = c.Result(context.Background(), fmt.Sprintf("task-%d", maxTrackedTaskSecrets), 0)
	newErr := skipcapError(t, err, KindNotFound)
	if strings.Contains(newErr.Message, "secret-latest-cookie") || !strings.Contains(newErr.Message, redacted) {
		t.Fatalf("expected latest tracked task secret to be redacted, got %q", newErr.Message)
	}

	// Refreshed task-0 keeps redacting both long free-text secrets and short (<8 chars) exact JSON credential fields.
	_, err = c.Result(context.Background(), "task-0", 0)
	refErr := skipcapError(t, err, KindNotFound)
	if strings.Contains(refErr.Message, "secret-refreshed") || strings.Contains(string(refErr.Body), `"s1"`) || !strings.Contains(string(refErr.Body), `"`+redacted+`"`) {
		t.Fatalf("expected refreshed task-0 short/long secrets to remain redacted, msg=%q body=%s", refErr.Message, string(refErr.Body))
	}
}

func TestSubmitWithCredentialFreeProxyDoesNotEvictTrackedTaskSecrets(t *testing.T) {
	replies := make([]answer, 0, maxTrackedTaskSecrets+2)
	replies = append(replies, respond(200, `{"task_id":"task-with-secret"}`))
	for i := 0; i < maxTrackedTaskSecrets; i++ {
		replies = append(replies, respond(200, fmt.Sprintf(`{"task_id":"no-secret-%d"}`, i)))
	}
	replies = append(replies, respond(404, `{"error":{"code":"task_not_found","message":"secret-must-keep"}}`))

	api := newAPI(t, replies...)
	c := api.client()

	id, err := c.Submit(context.Background(), AkamaiWebTask{
		PageURL: "https://example.com/",
		Cookies: map[string]string{"_abck": "secret-must-keep"},
		Material: &AkamaiMaterial{
			Family:    "sensor_v3",
			ScriptURL: "https://example.com/s.js",
			Script:    "var x=1;",
		},
	})
	if err != nil {
		t.Fatalf("Akamai Submit err=%v", err)
	}
	for i := 0; i < maxTrackedTaskSecrets; i++ {
		if _, err := c.Submit(context.Background(), TurnstileTask{
			SiteKey:   "0x4AAAAAAA",
			PageURL:   "https://example.com/",
			TaskProxy: &TaskProxy{Type: "http", Host: "203.0.113.10", Port: 8080},
		}); err != nil {
			t.Fatalf("credential-free proxy Submit %d err=%v", i, err)
		}
	}
	// Empty proxy credentials and empty extra strings must also not consume cache slots.
	for i := 0; i < maxTrackedTaskSecrets; i++ {
		idEmpty := fmt.Sprintf("task-empty-extra-%d", i)
		c.rememberTaskSecrets(idEmpty, &settings{
			taskProxy:    &TaskProxy{Type: "http", Host: "203.0.113.10", Port: 8080},
			extraSecrets: []string{""},
		})
		if _, ok := c.secrets.lookup(c.taskSecretKey(idEmpty, &c.s)); ok {
			t.Fatalf("expected empty-credential secret entry %s to be skipped", idEmpty)
		}
	}

	_, err = c.Result(context.Background(), id, 0)
	fe := skipcapError(t, err, KindNotFound)
	if strings.Contains(fe.Message, "secret-must-keep") || !strings.Contains(fe.Message, redacted) {
		t.Fatalf("expected secret-must-keep to remain redacted after credential-free tasks, got %q", fe.Message)
	}
}

func TestSecretRedactionLongestFirstLRURefreshByteCapAndScopeIsolation(t *testing.T) {
	prefixKey := "sk_prefix_key_123456"
	longerSecret := prefixKey + "_longer_cookie_suffix"

	api := newAPI(
		t,
		respond(404, fmt.Sprintf(`{"error":{"code":"task_not_found","message":"leaked %s"}}`, longerSecret)),
		respond(404, `{"error":{"code":"task_not_found","message":"secret-keep-0"}}`),
		respond(404, `{"error":{"code":"task_not_found","message":"secret-keep-0"}}`),
		respond(404, `{"error":{"code":"task_not_found","message":"secret-evict-1"}}`),
		respond(404, `{"error":{"code":"task_not_found","message":"secret-scope-isolation"}}`),
		respond(404, `{"error":{"code":"task_not_found","message":"secret-scope-isolation"}}`),
	)
	c := api.client(WithAPIKey(prefixKey))

	// 1. Longest-first redaction: prefix API key must not leave suffix unredacted.
	_, err := c.Solve(context.Background(), AkamaiWebTask{
		PageURL: "https://example.com/",
		Cookies: map[string]string{"_abck": longerSecret},
		Material: &AkamaiMaterial{
			Family:    "sensor_v3",
			ScriptURL: "https://example.com/s.js",
			Script:    "var x=1;",
		},
	})
	prefixErr := skipcapError(t, err, KindNotFound)
	if strings.Contains(prefixErr.Message, "_longer_cookie_suffix") || !strings.Contains(prefixErr.Message, redacted) {
		t.Fatalf("prefix secret masked longer secret: %q", prefixErr.Message)
	}

	// 2. LRU read refresh on Result() keeps task-0 alive while evicting task-1.
	c.rememberTaskSecrets("task-0", &settings{extraSecrets: []string{"secret-keep-0"}})
	c.rememberTaskSecrets("task-1", &settings{extraSecrets: []string{"secret-evict-1"}})
	for i := 2; i < maxTrackedTaskSecrets; i++ {
		c.rememberTaskSecrets(fmt.Sprintf("task-%d", i), &settings{extraSecrets: []string{"secret-filler"}})
	}
	_, _ = c.Result(context.Background(), "task-0", 0)
	c.rememberTaskSecrets("task-overflow", &settings{extraSecrets: []string{"secret-overflow"}})

	_, err = c.Result(context.Background(), "task-0", 0)
	keptErr := skipcapError(t, err, KindNotFound)
	if strings.Contains(keptErr.Message, "secret-keep-0") || !strings.Contains(keptErr.Message, redacted) {
		t.Fatalf("expected LRU read-refreshed task-0 to stay cached, got %q", keptErr.Message)
	}
	_, err = c.Result(context.Background(), "task-1", 0)
	evictedErr := skipcapError(t, err, KindNotFound)
	if !strings.Contains(evictedErr.Message, "secret-evict-1") {
		t.Fatalf("expected unread task-1 to be evicted, got %q", evictedErr.Message)
	}

	// 3. Total retained byte budget caps cache memory and rejects single >4 MiB entries.
	huge := strings.Repeat("x", maxTrackedTaskSecretBytes+64)
	c.rememberTaskSecrets("task-huge", &settings{extraSecrets: []string{huge}})
	if _, ok := c.secrets.lookup(c.taskSecretKey("task-huge", &c.s)); ok {
		t.Fatalf("expected >4 MiB entry to be skipped")
	}
	chunk := strings.Repeat("y", 1500*1024)
	c.rememberTaskSecrets("b1", &settings{extraSecrets: []string{chunk}})
	c.rememberTaskSecrets("b2", &settings{extraSecrets: []string{chunk}})
	c.rememberTaskSecrets("b3", &settings{extraSecrets: []string{chunk}})
	if _, ok := c.secrets.lookup(c.taskSecretKey("b1", &c.s)); ok {
		t.Fatalf("expected oldest 1.5 MiB entry b1 to be evicted by 4 MiB cap")
	}

	// 4. Per-call WithAPIKey / WithBaseURL scopes cannot read primary credentials' cache.
	c.rememberTaskSecrets("scope-task", &settings{extraSecrets: []string{"secret-scope-isolation"}})
	_, err = c.Result(context.Background(), "scope-task", 0, WithAPIKey("sk_different_key_9999"))
	otherKeyErr := skipcapError(t, err, KindNotFound)
	if !strings.Contains(otherKeyErr.Message, "secret-scope-isolation") {
		t.Fatalf("different API key must not read primary task cache, got %q", otherKeyErr.Message)
	}
	_, err = c.Result(context.Background(), "scope-task", 0, WithBaseURL(api.server.URL+"/"))
	if err == nil {
		t.Fatalf("expected error from Result")
	}
	// Verify lookup ignores trailing slash difference only, while distinct host misses.
	if _, ok := c.secrets.lookup(c.taskSecretKey("scope-task", &settings{baseURL: "https://other.skipcap.io", apiKey: prefixKey})); ok {
		t.Fatalf("different baseURL must not share cache entries")
	}

	// 5. Trimmed wire secrets (e.g. " DEMO_sample_value ") are also redacted when echoed normalized.
	normAPI := newAPI(
		t,
		respond(200, `{"task_id":"norm-1","status":"processing"}`),
		respond(404, `{"error":{"code":"task_not_found","message":"ctx=DEMO_sample_context ck=DEMO_sample_seccpt tok=DEMO_sample_tok nonce=DEMO_sample_nonce url=DEMO_sample_url"}}`),
	)
	normClient := normAPI.client()
	normID, err := normClient.Submit(context.Background(), AkamaiWebTask{
		Material: &AkamaiMaterial{
			Family:       AkamaiFamilySecCpt,
			Context:      " DEMO_sample_context ",
			SecCptCookie: " DEMO_sample_seccpt ",
			SecCptChallenge: &AkamaiSecCptChallenge{
				Token:      " DEMO_sample_tok ",
				Timestamp:  1700000000,
				Nonce:      " DEMO_sample_nonce ",
				Difficulty: 1,
				Count:      1,
			},
			XhrOverrides: []AkamaiXhrOverride{{URLContains: " DEMO_sample_url ", Status: 200}},
		},
	})
	if err != nil {
		t.Fatalf("norm Submit err=%v", err)
	}
	_, err = normClient.Result(context.Background(), normID, 0)
	normErr := skipcapError(t, err, KindNotFound)
	for _, needle := range []string{"DEMO_sample_context", "DEMO_sample_seccpt", "DEMO_sample_tok", "DEMO_sample_nonce", "DEMO_sample_url"} {
		if strings.Contains(normErr.Message, needle) {
			t.Fatalf("normalized trimmed secret %q leaked in %q", needle, normErr.Message)
		}
	}
}
