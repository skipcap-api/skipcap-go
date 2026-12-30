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

const hcaptchaTestSiteKey = "10000000-ffff-ffff-ffff-000000000001"

func TestHCaptchaEncodingAndMetadata(t *testing.T) {
	proxy := &TaskProxy{Type: "http", Host: "203.0.113.7", Port: 8080, Login: "user", Password: "pass"}
	api := newAPI(
		t,
		completedWith("P1_hcaptcha-token", `{"solve_time_ms":420,"user_agent":"Mozilla/5.0 Effective","resp_key":"E0_resp"}`),
		completedWith("P1_hcaptcha-token-2", `{"solve_time_ms":390}`),
		completedWith("P1_hcaptcha-token-3", `{"solve_time_ms":310}`),
	)
	c := api.client()
	ctx := context.Background()

	// Proxyless with blank optional fields omits options.
	sol, err := c.HCaptcha(ctx, HCaptchaTask{
		SiteKey:    "  " + hcaptchaTestSiteKey + "  ",
		WebsiteURL: "  https://example.com/register#/step-1  ",
		Domain:     "   ",
		UserAgent:  "\t",
	})
	if err != nil {
		t.Fatal(err)
	}
	if sol.Answer != "P1_hcaptcha-token" ||
		sol.UserAgent != "Mozilla/5.0 Effective" ||
		sol.RespKey != "E0_resp" ||
		sol.SolveTime != 420*time.Millisecond {
		t.Fatalf("unexpected solution %+v", sol)
	}

	// Empty EnterprisePayload object still enables Enterprise mode.
	sol2, err := c.HCaptcha(ctx, HCaptchaTask{
		SiteKey:           hcaptchaTestSiteKey,
		WebsiteURL:        "https://example.com/enterprise",
		EnterprisePayload: &HCaptchaEnterprisePayload{RqData: "   "},
	})
	if err != nil || sol2.RespKey != "" {
		t.Fatalf("empty enterprise payload: sol=%+v err=%v", sol2, err)
	}

	// Full options with proxy, rqdata, domain, user_agent and fallback_to_actual_ua=false.
	fallback := false
	_, err = c.HCaptcha(ctx, HCaptchaTask{
		SiteKey:            " " + hcaptchaTestSiteKey + " ",
		WebsiteURL:         " https://example.com/full ",
		TaskProxy:          proxy,
		IsInvisible:        true,
		EnterprisePayload:  &HCaptchaEnterprisePayload{RqData: " rqdata-value "},
		Domain:             " hcaptcha.com ",
		UserAgent:          " Mozilla/5.0 Requested ",
		FallbackToActualUA: &fallback,
	})
	if err != nil {
		t.Fatal(err)
	}

	calls := api.all()
	if len(calls) != 3 {
		t.Fatalf("expected 3 calls, got %d", len(calls))
	}
	want := []map[string]string{
		{
			"type":        `"hcaptcha"`,
			"site_key":    `"` + hcaptchaTestSiteKey + `"`,
			"website_url": `"https://example.com/register#/step-1"`,
		},
		{
			"type":        `"hcaptcha"`,
			"site_key":    `"` + hcaptchaTestSiteKey + `"`,
			"website_url": `"https://example.com/enterprise"`,
			"options":     `{"enterprise_payload":{}}`,
		},
		{
			"type":        `"hcaptcha"`,
			"site_key":    `"` + hcaptchaTestSiteKey + `"`,
			"website_url": `"https://example.com/full"`,
			"options":     `{"is_invisible":true,"enterprise_payload":{"rqdata":"rqdata-value"},"domain":"hcaptcha.com","user_agent":"Mozilla/5.0 Requested","fallback_to_actual_ua":false,"proxy":{"type":"http","host":"203.0.113.7","port":8080,"login":"user","password":"pass"}}`,
		},
	}
	for i, call := range calls {
		if got := fields(t, call.body); !reflect.DeepEqual(got, want[i]) {
			t.Fatalf("task %d: got %v, want %v", i, got, want[i])
		}
	}
}

func TestHCaptchaValidationBeforeRequest(t *testing.T) {
	api := newAPI(t, completed("ok"))
	c := api.client()
	ctx := context.Background()

	bad := []HCaptchaTask{
		{SiteKey: "", WebsiteURL: "https://example.com/"},
		{SiteKey: "   \t\n", WebsiteURL: "https://example.com/"},
		{SiteKey: hcaptchaTestSiteKey, WebsiteURL: ""},
		{SiteKey: hcaptchaTestSiteKey, WebsiteURL: "   \t\n"},
		{SiteKey: hcaptchaTestSiteKey, WebsiteURL: "https://example.com/", TaskProxy: &TaskProxy{Type: "ftp", Host: "203.0.113.7", Port: 21}},
		{SiteKey: hcaptchaTestSiteKey, WebsiteURL: "https://example.com/", TaskProxy: &TaskProxy{Type: "http", Host: "203.0.113.7", Port: 0}},
		{SiteKey: hcaptchaTestSiteKey, WebsiteURL: "https://example.com/", TaskProxy: &TaskProxy{Type: "http", Host: "203.0.113.7", Port: 80, Password: "secret-password"}},
	}
	for i, task := range bad {
		_, err := c.HCaptcha(ctx, task)
		if err == nil {
			t.Fatalf("case %d (%+v): expected error", i, task)
		}
		if strings.Contains(err.Error(), "secret-password") {
			t.Fatalf("case %d: error leaked password: %v", i, err)
		}
	}
	if _, err := c.Submit(ctx, bad[0]); err == nil {
		t.Fatal("Submit without site_key must fail")
	}
	if len(api.all()) != 0 {
		t.Fatalf("expected 0 requests, got %d", len(api.all()))
	}
}

func TestHCaptchaTokenDeadlineAndResendability(t *testing.T) {
	// Uses TokenDeadline (300 s), not ImageDeadline (70 s).
	deadlineAPI := newAPI(t, solveTimeout(), processing())
	_, err := deadlineAPI.client().HCaptcha(context.Background(), HCaptchaTask{
		SiteKey:    hcaptchaTestSiteKey,
		WebsiteURL: "https://example.com/",
	})
	skipcapError(t, err, KindDeadlineExceeded)
	if got := deadlineAPI.clock.since(); got != 300*time.Second {
		t.Fatalf("deadline %v, want 300s", got)
	}

	// Resendable after transient task failure.
	resendAPI := newAPI(t, failed(CodeErrorCaptchaUnsolvable), completed("P1_ok"))
	sol, err := resendAPI.client().HCaptcha(context.Background(), HCaptchaTask{
		SiteKey:    hcaptchaTestSiteKey,
		WebsiteURL: "https://example.com/",
	})
	if err != nil || sol.Answer != "P1_ok" || len(resendAPI.all()) != 2 {
		t.Fatalf("resend: sol=%v err=%v calls=%d", sol, err, len(resendAPI.all()))
	}
}

func TestHCaptchaRedactionAndErrorCodes(t *testing.T) {
	proxy := &TaskProxy{Type: "http", Host: "203.0.113.7", Port: 8080, Login: "hc-login", Password: "hc-password-1"}
	payload := &HCaptchaEnterprisePayload{RqData: "secret-rqdata-value"}
	task := HCaptchaTask{
		SiteKey:           hcaptchaTestSiteKey,
		WebsiteURL:        "https://example.com/",
		TaskProxy:         proxy,
		EnterprisePayload: payload,
	}

	// Printing/logging hides rqdata, proxy login and proxy password.
	var out bytes.Buffer
	for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q"} {
		fmt.Fprintf(&out, verb+"\n", task)
		fmt.Fprintf(&out, verb+"\n", payload)
	}
	slog.New(slog.NewJSONHandler(&out, nil)).Info("x", "task", task, "payload", payload)
	slog.New(slog.NewTextHandler(&out, nil)).Info("x", "task", task, "payload", payload)
	for _, secret := range []string{"hc-login", "hc-password-1", "secret-rqdata-value"} {
		if strings.Contains(out.String(), secret) {
			t.Fatalf("HCaptchaTask printed %q:\n%s", secret, out.String())
		}
	}

	// Echoed credentials are redacted in error messages and bodies.
	echo := fmt.Sprintf(`{"error":{"code":"invalid_params","message":"bad http://hc-login:hc-password-1@203.0.113.7:8080 and %s"}}`, testKey)
	api := newAPI(t, respond(422, echo))
	_, err := api.client().HCaptcha(context.Background(), task)
	e := skipcapError(t, err, KindInvalidRequest)
	if e.Code != CodeInvalidParams {
		t.Fatalf("code %q, want %q", e.Code, CodeInvalidParams)
	}
	for _, text := range []string{e.Message, string(e.Body), e.Error()} {
		if strings.Contains(text, "hc-login") || strings.Contains(text, "hc-password-1") || strings.Contains(text, testKey) || !strings.Contains(text, redacted) {
			t.Fatalf("not redacted: %q", text)
		}
	}

	// 503 hcaptcha_not_configured is KindServer and not retried on POST; keeps waiting during poll.
	unconfigured := newAPI(t, apiErr(503, CodeHcaptchaNotConfigured), completed("ok"))
	_, err = unconfigured.client().HCaptcha(context.Background(), task)
	if e := skipcapError(t, err, KindServer); e.Code != CodeHcaptchaNotConfigured || len(unconfigured.all()) != 1 {
		t.Fatalf("503 hcaptcha_not_configured: %+v, %d calls", e, len(unconfigured.all()))
	}

	waitAPI := newAPI(t, solveTimeout(), apiErr(503, CodeHcaptchaNotConfigured), completed("P1_token"))
	if _, err := waitAPI.client().HCaptcha(context.Background(), task); err != nil {
		t.Fatalf("long wait should continue on 503 hcaptcha_not_configured: %v", err)
	}
}
