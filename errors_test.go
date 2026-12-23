package skipcap

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestKindTree(t *testing.T) {
	is := func(kind, target Kind) bool { return errors.Is(&Error{Kind: kind}, target) }
	if !is(KindTimeout, KindConnection) || is(KindConnection, KindTimeout) {
		t.Fatal("a timeout is a connection error, not the other way round")
	}
	for _, kind := range []Kind{KindAuthentication, KindRateLimit, KindQuotaExceeded, KindInvalidRequest, KindNotFound, KindServer} {
		if !is(kind, KindAPI) {
			t.Fatalf("%s is not an API error", kind)
		}
	}
	if is(KindQuotaExceeded, KindRateLimit) || is(KindTaskFailed, KindAPI) || is(KindDeadlineExceeded, KindAPI) {
		t.Fatal("wrong branch of the tree")
	}
	if !errors.Is(&Error{Kind: KindDeadlineExceeded}, context.DeadlineExceeded) ||
		errors.Is(&Error{Kind: KindTimeout}, context.DeadlineExceeded) {
		t.Fatal("only a deadline error is context.DeadlineExceeded")
	}
	cause := errors.New("network")
	if !errors.Is(&Error{Kind: KindConnection, Cause: cause}, cause) {
		t.Fatal("Unwrap must reach the cause")
	}
}

func TestAuthenticationErrorText(t *testing.T) {
	api := newAPI(t, apiErr(401, CodeInvalidAPIKey))
	_, err := api.client().Text(context.Background(), TextTask{Text: "2 + 2"})
	e := skipcapError(t, err, KindAuthentication)
	if e.Code != CodeInvalidAPIKey || e.RequestID != testReqID || e.Status != 401 {
		t.Fatalf("%+v", e)
	}
	want := "skipcap: HTTP 401 invalid_api_key: invalid_api_key message (request ID " + testReqID + ")"
	if err.Error() != want {
		t.Fatalf("text %q", err.Error())
	}
}

func TestOtherErrorTexts(t *testing.T) {
	texts := map[string]*Error{
		"skipcap: task t1 failed: ERROR_CAPTCHA_UNSOLVABLE":              taskFailedError("t1", CodeErrorCaptchaUnsolvable, nil),
		"skipcap: task t1 did not finish before the deadline":            deadlineError("t1", nil),
		"skipcap: the deadline passed before the API returned a task ID": deadlineError("", nil),
		"skipcap: GET /api/result: no answer from the API within 30s":    {Kind: KindTimeout, target: "GET /api/result", timeout: 30 * time.Second},
		"skipcap: POST /api/solve: could not reach the API":              {Kind: KindConnection, target: "POST /api/solve"},
	}
	for want, err := range texts {
		if err.Error() != want {
			t.Fatalf("text %q, want %q", err.Error(), want)
		}
	}
}

func TestUnknownCodeIsAPlainString(t *testing.T) {
	api := newAPI(t, apiErr(422, "brand_new_code"))
	_, err := api.client().Text(context.Background(), TextTask{Text: "2 + 2"})
	if e := skipcapError(t, err, KindInvalidRequest); e.Code != "brand_new_code" {
		t.Fatalf("code %q", e.Code)
	}
}

func TestErrorsNeverCarrySecrets(t *testing.T) {
	proxy := &TaskProxy{Type: "http", Host: "203.0.113.7", Port: 8080, Login: "login-user", Password: "hunter2-pass"}
	image := []byte("PNG secret image bytes")
	secrets := []string{testKey, "hunter2", "login-user", base64.StdEncoding.EncodeToString(image), "03AFcWeA-token"}
	answers := []answer{
		apiErr(401, CodeInvalidAPIKey),
		apiErr(422, CodeInvalidProxy),
		apiErr(500, CodeInternalError),
		respond(502, "Bad Gateway"),
		{refuse: true},
		{drop: true},
		failed(CodeErrorCaptchaUnsolvable),
	}
	var errs []error
	for _, a := range answers {
		api := newAPI(t, a)
		task := turnstileSite
		task.TaskProxy = proxy
		_, err := api.client(WithIdempotency(false), WithAttempts(1)).Turnstile(context.Background(), task)
		errs = append(errs, err)
		if api.all()[0].header.Get("Authorization") != "Bearer "+testKey {
			t.Fatal("the key must still be sent")
		}
	}
	deadline := newAPI(t, solveTimeout(), processing())
	_, err := deadline.client().Image(context.Background(), ImageTask{Image: image},
		WithTimeouts(Timeouts{ImageDeadline: 61 * time.Second}))
	errs = append(errs, err)
	hang := newAPI(t, answer{hang: true})
	_, err = hang.realClient(WithTimeouts(Timeouts{Request: 20 * time.Millisecond})).Result(context.Background(), testTask, 0)
	errs = append(errs, err)

	for _, err := range errs {
		if err == nil {
			t.Fatal("want an error")
		}
		var e *Error
		errors.As(err, &e)
		text := strings.Join([]string{err.Error(), fmt.Sprintf("%v %+v %s", err, err, err), e.Message, string(e.Body)}, "\n")
		for _, secret := range secrets {
			if strings.Contains(text, secret) {
				t.Fatalf("%q in %q", secret, text)
			}
		}
	}

	client := newAPI(t).client()
	for _, text := range []string{fmt.Sprintf("%v %+v %#v %s", client, client, client, client)} {
		if strings.Contains(text, testKey) {
			t.Fatalf("the key in %q", text)
		}
	}
}
