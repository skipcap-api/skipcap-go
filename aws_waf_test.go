package skipcap

import (
	"bytes"
	"context"
	"fmt"
	"log/slog"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestAwsWafEncodingAndUserAgent(t *testing.T) {
	proxy := &TaskProxy{Type: "http", Host: "203.0.113.7", Port: 8080, Login: "user", Password: "pass"}
	api := newAPI(t, completedWith("aws-token", `{"solve_time_ms":350,"user_agent":"Mozilla/5.0 Effective"}`))
	c := api.client()
	ctx := context.Background()

	// URL-only with whitespace around website_url and blank optional fields.
	sol, err := c.AwsWaf(ctx, AwsWafTask{
		WebsiteURL:      "  https://example.com/app  ",
		TaskProxy:       proxy,
		Key:             "   ",
		IV:              "\t",
		Context:         "",
		ChallengeScript: "  ",
		CaptchaScript:   "",
		UserAgent:       " ",
	})
	if err != nil {
		t.Fatal(err)
	}
	if sol.Answer != "aws-token" || sol.UserAgent != "Mozilla/5.0 Effective" || sol.SolveTime != 350*time.Millisecond {
		t.Fatalf("unexpected solution %+v", sol)
	}

	// Full challenge parameters and scripts.
	_, err = c.AwsWaf(ctx, AwsWafTask{
		WebsiteURL:      " https://example.com/challenge ",
		TaskProxy:       &TaskProxy{Type: "socks5", Host: "203.0.113.7", Port: 1080},
		Key:             " key-val ",
		IV:              " iv-val ",
		Context:         " ctx-val ",
		ChallengeScript: " https://cdn.example/challenge.js ",
		CaptchaScript:   " https://cdn.example/captcha.js ",
		UserAgent:       " Mozilla/5.0 Requested ",
	})
	if err != nil {
		t.Fatal(err)
	}

	calls := api.all()
	if len(calls) != 2 {
		t.Fatalf("expected 2 calls, got %d", len(calls))
	}
	want := []map[string]string{
		{
			"type":        `"aws_waf"`,
			"website_url": `"https://example.com/app"`,
			"options":     `{"proxy":{"type":"http","host":"203.0.113.7","port":8080,"login":"user","password":"pass"}}`,
		},
		{
			"type":        `"aws_waf"`,
			"website_url": `"https://example.com/challenge"`,
			"options":     `{"key":"key-val","iv":"iv-val","context":"ctx-val","challenge_script":"https://cdn.example/challenge.js","captcha_script":"https://cdn.example/captcha.js","user_agent":"Mozilla/5.0 Requested","proxy":{"type":"socks5","host":"203.0.113.7","port":1080}}`,
		},
	}
	for i, c := range calls {
		if got := fields(t, c.body); !reflect.DeepEqual(got, want[i]) {
			t.Fatalf("task %d: got %v, want %v", i, got, want[i])
		}
	}
}

func TestAwsWafValidationBeforeRequest(t *testing.T) {
	api := newAPI(t, completed("ok"))
	c := api.client()
	ctx := context.Background()
	validProxy := &TaskProxy{Type: "http", Host: "203.0.113.7", Port: 8080}

	bad := []AwsWafTask{
		{WebsiteURL: "", TaskProxy: validProxy},
		{WebsiteURL: "  \t\n", TaskProxy: validProxy},
		{WebsiteURL: "https://example.com/", TaskProxy: nil},
		{WebsiteURL: "https://example.com/", TaskProxy: &TaskProxy{Type: "ftp", Host: "203.0.113.7", Port: 21}},
		{WebsiteURL: "https://example.com/", TaskProxy: &TaskProxy{Type: "http", Host: "203.0.113.7", Port: 0}},
		{WebsiteURL: "https://example.com/", TaskProxy: &TaskProxy{Type: "http", Host: "203.0.113.7", Port: 80, Password: "secret-password"}},
		{WebsiteURL: "https://example.com/", TaskProxy: validProxy, Key: "k"},
		{WebsiteURL: "https://example.com/", TaskProxy: validProxy, IV: "i"},
		{WebsiteURL: "https://example.com/", TaskProxy: validProxy, Context: "c"},
		{WebsiteURL: "https://example.com/", TaskProxy: validProxy, Key: "k", IV: "i"},
		{WebsiteURL: "https://example.com/", TaskProxy: validProxy, Key: "k", Context: "c"},
		{WebsiteURL: "https://example.com/", TaskProxy: validProxy, IV: "i", Context: "c"},
		{WebsiteURL: "https://example.com/", TaskProxy: validProxy, Key: "k", IV: "   ", Context: "c"},
	}
	for i, task := range bad {
		_, err := c.AwsWaf(ctx, task)
		if err == nil {
			t.Fatalf("case %d (%+v): expected error", i, task)
		}
		if strings.Contains(err.Error(), "secret-password") {
			t.Fatalf("case %d: error leaked password: %v", i, err)
		}
	}
	if _, err := c.Submit(ctx, bad[2]); err == nil {
		t.Fatal("Submit without proxy must fail")
	}
	if len(api.all()) != 0 {
		t.Fatalf("expected 0 requests, got %d", len(api.all()))
	}
}

func TestAwsWafTokenDeadlineAndResendability(t *testing.T) {
	validProxy := &TaskProxy{Type: "http", Host: "203.0.113.7", Port: 8080}

	// Uses TokenDeadline (300 s), not ImageDeadline (70 s).
	deadlineAPI := newAPI(t, solveTimeout(), processing())
	_, err := deadlineAPI.client().AwsWaf(context.Background(), AwsWafTask{
		WebsiteURL: "https://example.com/",
		TaskProxy:  validProxy,
	})
	skipcapError(t, err, KindDeadlineExceeded)
	if got := deadlineAPI.clock.since(); got != 300*time.Second {
		t.Fatalf("deadline %v, want 300s", got)
	}

	// URL-only (and whitespace-only challenge fields) is resendable.
	urlOnlyAPI := newAPI(t, failed(CodeErrorCaptchaUnsolvable), completed("ok"))
	sol, err := urlOnlyAPI.client().AwsWaf(context.Background(), AwsWafTask{
		WebsiteURL: "https://example.com/",
		TaskProxy:  validProxy,
		Key:        "  ",
		IV:         " ",
		Context:    "",
	})
	if err != nil || sol.Answer != "ok" || len(urlOnlyAPI.all()) != 2 {
		t.Fatalf("url-only resend: sol=%v err=%v calls=%d", sol, err, len(urlOnlyAPI.all()))
	}

	// Challenge params (Key, IV, Context) are single-use and never resent.
	challengeAPI := newAPI(t, failed(CodeErrorCaptchaUnsolvable), completed("ok"))
	_, err = challengeAPI.client().AwsWaf(context.Background(), AwsWafTask{
		WebsiteURL: "https://example.com/",
		TaskProxy:  validProxy,
		Key:        "k",
		IV:         "i",
		Context:    "c",
	})
	skipcapError(t, err, KindTaskFailed)
	if len(challengeAPI.all()) != 1 {
		t.Fatalf("challenge resend: got %d calls, want 1", len(challengeAPI.all()))
	}
}

func TestAwsWafRedactionAndErrorCodes(t *testing.T) {
	proxy := &TaskProxy{Type: "http", Host: "203.0.113.7", Port: 8080, Login: "aws-login", Password: "aws-password-1"}
	echo := fmt.Sprintf(`{"error":{"code":"invalid_params","message":"bad http://aws-login:aws-password-1@203.0.113.7:8080 and %s"}}`, testKey)
	api := newAPI(t, respond(422, echo))
	_, err := api.client().AwsWaf(context.Background(), AwsWafTask{
		WebsiteURL: "https://example.com/",
		TaskProxy:  proxy,
	})
	e := skipcapError(t, err, KindInvalidRequest)
	if e.Code != CodeInvalidParams {
		t.Fatalf("code %q, want %q", e.Code, CodeInvalidParams)
	}
	for _, text := range []string{e.Message, string(e.Body), e.Error()} {
		if strings.Contains(text, "aws-login") || strings.Contains(text, "aws-password-1") || strings.Contains(text, testKey) || !strings.Contains(text, redacted) {
			t.Fatalf("not redacted: %q", text)
		}
	}

	// Printing/logging AwsWafTask hides key, iv, context, login and password.
	task := AwsWafTask{
		WebsiteURL: "https://example.com/",
		TaskProxy:  proxy,
		Key:        "key-secret-value",
		IV:         "iv-secret-value",
		Context:    "ctx-secret-value",
	}
	var out bytes.Buffer
	for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q"} {
		fmt.Fprintf(&out, verb+"\n", task)
	}
	slog.New(slog.NewJSONHandler(&out, nil)).Info("x", "task", task)
	slog.New(slog.NewTextHandler(&out, nil)).Info("x", "task", task)
	for _, secret := range []string{"aws-login", "aws-password-1", "key-secret-value", "iv-secret-value", "ctx-secret-value"} {
		if strings.Contains(out.String(), secret) {
			t.Fatalf("AwsWafTask printed %q:\n%s", secret, out.String())
		}
	}

	// 503 aws_waf_not_configured is KindServer and not retried on POST; keeps waiting during poll.
	unconfigured := newAPI(t, apiErr(503, CodeAwsWafNotConfigured), completed("ok"))
	_, err = unconfigured.client().AwsWaf(context.Background(), AwsWafTask{
		WebsiteURL: "https://example.com/",
		TaskProxy:  proxy,
	})
	if e := skipcapError(t, err, KindServer); e.Code != CodeAwsWafNotConfigured || len(unconfigured.all()) != 1 {
		t.Fatalf("503 aws_waf_not_configured: %+v, %d calls", e, len(unconfigured.all()))
	}

	waitAPI := newAPI(t, solveTimeout(), apiErr(503, CodeAwsWafNotConfigured), completed("token"))
	if _, err := waitAPI.client().AwsWaf(context.Background(), AwsWafTask{
		WebsiteURL: "https://example.com/",
		TaskProxy:  proxy,
	}); err != nil {
		t.Fatalf("long wait should continue on 503 aws_waf_not_configured: %v", err)
	}

	// Short proxy credentials (< 8 chars) echoed in explicit JSON credential fields are still redacted.
	shortProxy := &TaskProxy{Type: "http", Host: "203.0.113.7", Port: 8080, Login: "usr", Password: "pass"}
	shortEcho := newAPI(t, respond(422, `{"error":{"code":"invalid_proxy","message":"bad proxy","proxy":{"login":"usr","password":"pass"}}}`))
	_, err = shortEcho.client().AwsWaf(context.Background(), AwsWafTask{
		WebsiteURL: "https://example.com/",
		TaskProxy:  shortProxy,
	})
	se := skipcapError(t, err, KindInvalidRequest)
	if strings.Contains(string(se.Body), `"pass"`) || strings.Contains(string(se.Body), `"usr"`) {
		t.Fatalf("short JSON credential fields not redacted: %s", se.Body)
	}
	if !strings.Contains(string(se.Body), `"[redacted]"`) {
		t.Fatalf("expected [redacted] in body: %s", se.Body)
	}
}
