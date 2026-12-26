package skipcap

import (
	"context"
	"fmt"
	"testing"
)

var billingTask = RecaptchaV2Task{SiteKey: "6Le-test-key", PageURL: "https://example.com/login"}

func completedBilling(billing string) answer {
	return respond(200, fmt.Sprintf(`{"task_id":%q,"status":"completed","answer":"03AF-token","billing":%s}`,
		testTask, billing))
}

func proxyFailed(billing string) answer {
	return respond(200, fmt.Sprintf(`{"task_id":%q,"status":"failed",`+
		`"error":{"code":"proxy_unreachable","message":"ERROR_BAD_PROXY"},"billing":%s}`, testTask, billing))
}

func solveBilling(t *testing.T, a answer) (*Solution, error) {
	t.Helper()
	return newAPI(t, a).client().RecaptchaV2(context.Background(), billingTask)
}

func failedBilling(t *testing.T, a answer) *Billing {
	t.Helper()
	_, err := solveBilling(t, a)
	return skipcapError(t, err, KindTaskFailed).Billing
}

func wantBilling(t *testing.T, got *Billing, want Billing) {
	t.Helper()
	if got == nil || *got != want {
		t.Fatalf("billing %+v, want %+v", got, want)
	}
}

func TestBillingOfCompletedTask(t *testing.T) {
	sol, err := solveBilling(t, completedBilling(`{"charged":true}`))
	if err != nil {
		t.Fatal(err)
	}
	wantBilling(t, sol.Billing, Billing{Charged: true})
}

func TestBillingOfResult(t *testing.T) {
	api := newAPI(t, completedBilling(`{"charged":true}`))
	sol, err := api.client().Result(context.Background(), testTask, 0)
	if err != nil {
		t.Fatal(err)
	}
	wantBilling(t, sol.Billing, Billing{Charged: true})
}

func TestBillingOfFreeProxyFailure(t *testing.T) {
	_, err := solveBilling(t, proxyFailed(`{"charged":false,"reason":"client_proxy_failure"}`))
	e := skipcapError(t, err, KindTaskFailed)
	if e.Code != CodeProxyUnreachable {
		t.Fatalf("code %q", e.Code)
	}
	wantBilling(t, e.Billing, Billing{Charged: false, Reason: "client_proxy_failure"})
}

func TestBillingOfProxyFailureOverLimit(t *testing.T) {
	got := failedBilling(t, proxyFailed(`{"charged":true,"reason":"client_proxy_failure_limit"}`))
	wantBilling(t, got, Billing{Charged: true, Reason: "client_proxy_failure_limit"})
}

func TestBillingUnknownReasonIsKept(t *testing.T) {
	sol, err := solveBilling(t, completedBilling(`{"charged":false,"reason":"promo"}`))
	if err != nil {
		t.Fatal(err)
	}
	wantBilling(t, sol.Billing, Billing{Charged: false, Reason: "promo"})
}

func TestBillingAbsent(t *testing.T) {
	sol, err := solveBilling(t, respond(200, fmt.Sprintf(`{"task_id":%q,"status":"completed","answer":"tok"}`, testTask)))
	if err != nil {
		t.Fatal(err)
	}
	if sol.Billing != nil {
		t.Fatalf("billing %+v", sol.Billing)
	}
	if got := failedBilling(t, failedCode("proxy_unreachable", "ERROR_BAD_PROXY")); got != nil {
		t.Fatalf("billing %+v", got)
	}
}

func pageFailed(billing string) answer {
	return respond(200, fmt.Sprintf(`{"task_id":%q,"status":"failed",`+
		`"error":{"code":"solver_error","message":"ERROR_TURNSTILE_PARAMS"},"billing":%s}`, testTask, billing))
}

func TestBillingOfFreePageFailure(t *testing.T) {
	_, err := solveBilling(t, pageFailed(`{"charged":false,"reason":"client_page_failure"}`))
	e := skipcapError(t, err, KindTaskFailed)
	if e.Code != CodeErrorTurnstileParams {
		t.Fatalf("code %q", e.Code)
	}
	wantBilling(t, e.Billing, Billing{Charged: false, Reason: "client_page_failure"})
}

func TestBillingOfPageFailureOverLimit(t *testing.T) {
	got := failedBilling(t, pageFailed(`{"charged":true,"reason":"client_page_failure_limit"}`))
	wantBilling(t, got, Billing{Charged: true, Reason: "client_page_failure_limit"})
}

func TestBillingMalformed(t *testing.T) {
	for _, billing := range []string{`null`, `"charged"`, `[true]`, `{}`, `{"charged":"true"}`, `{"charged":1}`} {
		sol, err := solveBilling(t, completedBilling(billing))
		if err != nil {
			t.Fatalf("%s: %v", billing, err)
		}
		if sol.Billing != nil {
			t.Fatalf("%s: billing %+v", billing, sol.Billing)
		}
		if got := failedBilling(t, proxyFailed(billing)); got != nil {
			t.Fatalf("%s: failed billing %+v", billing, got)
		}
	}
}

func TestBillingMalformedReasonIsDropped(t *testing.T) {
	sol, err := solveBilling(t, completedBilling(`{"charged":true,"reason":7}`))
	if err != nil {
		t.Fatal(err)
	}
	wantBilling(t, sol.Billing, Billing{Charged: true})
}
