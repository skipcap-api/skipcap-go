package skipcap

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

const onBalance = `{"currency":"USD","limited":true,"real":"9.4820","bonus":"0.6000","frozen":"0.0000",` +
	`"available":"10.0700","bonus_expires_at":"2027-11-27T10:00:00Z","bonus_expiring":"0.6000"}`

func readBalance(t *testing.T, answers ...answer) (*Balance, *fakeAPI, error) {
	t.Helper()
	api := newAPI(t, answers...)
	balance, err := api.client().Balance(context.Background())
	return balance, api, err
}

func TestBalanceOfAnAccountOnBalance(t *testing.T) {
	balance, api, err := readBalance(t, respond(200, onBalance))
	if err != nil {
		t.Fatal(err)
	}
	want := Balance{Limited: true, Real: "9.4820", Bonus: "0.6000", Frozen: "0.0000", Available: "10.0700",
		BonusExpiresAt: "2027-11-27T10:00:00Z", BonusExpiring: "0.6000"}
	if *balance != want {
		t.Fatalf("%+v", *balance)
	}
	calls := api.all()
	if len(calls) != 1 || calls[0].target() != "GET /api/balance" || len(calls[0].query) != 0 || len(calls[0].body) != 0 {
		t.Fatalf("calls %+v", calls)
	}
	if calls[0].header.Get("Authorization") != "Bearer "+testKey {
		t.Fatal("no API key")
	}
}

func TestBalanceWithoutBonus(t *testing.T) {
	balance, _, err := readBalance(t, respond(200, `{"currency":"USD","limited":true,"real":"1.0000","bonus":"0.0000",`+
		`"frozen":"0.0000","available":"0.9500","bonus_expires_at":null,"bonus_expiring":null}`))
	if err != nil {
		t.Fatal(err)
	}
	if !balance.Limited || balance.Available != "0.9500" || balance.BonusExpiresAt != "" || balance.BonusExpiring != "" {
		t.Fatalf("%+v", *balance)
	}
}

func TestBalanceOfAnAccountNotLimited(t *testing.T) {
	balance, _, err := readBalance(t, respond(200, `{"currency":"USD","limited":false}`))
	if err != nil {
		t.Fatal(err)
	}
	if *balance != (Balance{}) {
		t.Fatalf("%+v", *balance)
	}
}

func TestBalanceSumsKeepEveryDigit(t *testing.T) {
	big := "123456789012345678.0001"
	balance, _, err := readBalance(t, respond(200, strings.ReplaceAll(onBalance, `"10.0700"`, `"`+big+`"`)))
	if err != nil {
		t.Fatal(err)
	}
	if balance.Available != big {
		t.Fatalf("available %s", balance.Available)
	}
}

func TestBalanceThatIsNotOneIsUnexpected(t *testing.T) {
	for _, body := range []string{
		strings.ReplaceAll(onBalance, `"9.4820"`, `9.482`),
		strings.ReplaceAll(onBalance, `"9.4820"`, `"9.48"`),
		// A raw string: \n is the JSON escape, so the sum check, not the JSON parser, refuses it.
		strings.ReplaceAll(onBalance, `"9.4820"`, `"9.4820\n"`),
		strings.ReplaceAll(onBalance, `"2027-11-27T10:00:00Z"`, `"soon"`),
		strings.ReplaceAll(onBalance, `"2027-11-27T10:00:00Z"`, `""`),
		strings.ReplaceAll(onBalance, `"2027-11-27T10:00:00Z"`, `"2027-11-27"`),
		strings.ReplaceAll(onBalance, `"2027-11-27T10:00:00Z"`, `"2027-13-01T00:00:00Z"`),
		strings.ReplaceAll(onBalance, `"2027-11-27T10:00:00Z"`, `null`),
		strings.ReplaceAll(onBalance, `"bonus_expiring":"0.6000"`, `"bonus_expiring":null`),
		strings.ReplaceAll(onBalance, `,"bonus_expiring":"0.6000"`, ``),
		strings.ReplaceAll(onBalance, `"9.4820"`, `null`),
		strings.ReplaceAll(onBalance, `"USD"`, `"EUR"`),
		strings.ReplaceAll(onBalance, `"limited":true`, `"limited":"true"`),
		strings.ReplaceAll(onBalance, `"bonus_expiring":"0.6000"`, `"bonus_expiring":"soon"`),
		`{"currency":"USD"}`,
		`{"currency":"USD","limited":true}`,
		`not json`,
	} {
		_, _, err := readBalance(t, respond(200, body))
		if e := skipcapError(t, err, KindAPI); e.Status != 200 || e.Message != "unexpected response" {
			t.Fatalf("%s: %+v", body, e)
		}
	}
}

func TestBalanceUnavailableIsRepeated(t *testing.T) {
	balance, api, err := readBalance(t, apiErr(503, CodeBalanceUnavailable), respond(200, onBalance))
	if err != nil || balance.Available != "10.0700" || len(api.all()) != 2 {
		t.Fatalf("%v, %d calls", err, len(api.all()))
	}

	_, api, err = readBalance(t, apiErr(503, CodeBalanceUnavailable))
	if e := skipcapError(t, err, KindServer); e.Code != CodeBalanceUnavailable || len(api.all()) != 3 {
		t.Fatalf("%+v, %d calls", e, len(api.all()))
	}
}

// The balance limit is per minute: without Retry-After the 429 comes back at once.
func TestBalanceAfterTooManyRequests(t *testing.T) {
	_, api, err := readBalance(t, respond(429, `{"status":0,"request":"ERROR_RATE_LIMIT"}`), respond(200, onBalance))
	skipcapError(t, err, KindRateLimit)
	if len(api.all()) != 1 || len(api.clock.pauses()) != 0 {
		t.Fatalf("%d calls, pauses %v", len(api.all()), api.clock.pauses())
	}

	balance, api, err := readBalance(t, limited("2"), respond(200, onBalance))
	if err != nil || balance.Real != "9.4820" {
		t.Fatal(err)
	}
	if pauses := api.clock.pauses(); len(pauses) != 1 || pauses[0] != 2*time.Second {
		t.Fatalf("pauses %v", pauses)
	}
}

func TestBalanceOfAKeyWithoutTheScope(t *testing.T) {
	_, api, err := readBalance(t, apiErr(403, CodeInsufficientScope))
	if e := skipcapError(t, err, KindAPI); e.Code != CodeInsufficientScope || e.Status != 403 || len(api.all()) != 1 {
		t.Fatalf("%+v, %d calls", e, len(api.all()))
	}
}

func TestInsufficientBalanceIsItsOwnError(t *testing.T) {
	ctx := context.Background()
	calls := map[string]func(*Client) error{
		"solve": func(c *Client) error { _, err := c.RecaptchaV2(ctx, v2Site); return err },
		"submit": func(c *Client) error {
			_, err := c.Submit(ctx, TextTask{Text: "2 + 2"})
			return err
		},
	}
	for name, run := range calls {
		api := newAPI(t, apiErr(402, CodeInsufficientBalance), completed("token"))
		err := run(api.client())
		e := skipcapError(t, err, KindInsufficientBalance)
		if e.Status != 402 || e.Code != CodeInsufficientBalance || e.RequestID != testReqID || len(api.all()) != 1 {
			t.Fatalf("%s: %+v, %d calls", name, e, len(api.all()))
		}
		if !errors.Is(err, KindAPI) || errors.Is(err, KindQuotaExceeded) || errors.Is(err, KindRateLimit) {
			t.Fatalf("%s: errors.Is follows the wrong tree", name)
		}
		if !strings.Contains(err.Error(), "insufficient_balance") {
			t.Fatalf("%s: %v", name, err)
		}
	}
}

func TestA402WithAnotherCodeIsAnAPIError(t *testing.T) {
	api := newAPI(t, apiErr(402, "brand_new_code"))
	_, err := api.client().RecaptchaV2(context.Background(), v2Site)
	skipcapError(t, err, KindAPI)
}

func TestANewTaskAfterAFailedOneMeetsTheBalance(t *testing.T) {
	api := newAPI(t, failed(CodeErrorCaptchaUnsolvable), apiErr(402, CodeInsufficientBalance))
	_, err := api.client().RecaptchaV2(context.Background(), v2Site)
	skipcapError(t, err, KindInsufficientBalance)
	if api.count("POST /api/solve") != 2 {
		t.Fatalf("%d calls", len(api.all()))
	}
}

// A 402 whose body broke off is still final: a repeat could create a paid task.
func TestInsufficientBalanceWithoutItsBody(t *testing.T) {
	for _, body := range []string{`{"error":{"code":"insufficient_bal`, ``} {
		a := respond(402, body)
		a.cut = true
		api := newAPI(t, a, completed("token"))
		_, err := api.client().Submit(context.Background(), TextTask{Text: "2 + 2"})
		if e := skipcapError(t, err, KindInsufficientBalance); e.Code != CodeInsufficientBalance || len(api.all()) != 1 {
			t.Fatalf("%q: %+v, %d calls", body, e, len(api.all()))
		}
	}
}

func TestKindValuesStay(t *testing.T) {
	if KindInvalidRequest != 7 || KindDeadlineExceeded != 11 || KindInsufficientBalance != 12 {
		t.Fatal("the values of the kinds changed")
	}
}

// The same strings in every SDK.
var (
	goodExpiries = []string{"2027-11-27T10:00:00Z", "2027-11-27T10:00:00.123+03:00", "2027-03-28T02:30:00Z",
		"2027-02-30T00:00:00Z", "2027-11-27T23:59:59-23:59"}
	badExpiries = []string{"", "soon", "2027-11-27", "2027-11-27T1:00:00Z", "2027-11-27T24:00:00Z",
		"2027-11-27T10:00:60Z", "2027-11-27T10:00:00+99:99", "2027-11-27T10:00:00+0é:0", "2027-13-01T00:00:00Z",
		"2027-00-10T00:00:00Z", "2027-11-32T00:00:00Z", "2027-11-27t10:00:00z", "２027-11-27T10:00:00Z",
		"2027-11-27T10:00:00Z\n", "2027-11-27T10:00:00"}
)

func TestBalanceExpiryFormat(t *testing.T) {
	for _, expiry := range goodExpiries {
		balance, _, err := readBalance(t, respond(200, strings.ReplaceAll(onBalance, "2027-11-27T10:00:00Z", expiry)))
		if err != nil || balance.BonusExpiresAt != expiry {
			t.Errorf("%q: %v", expiry, err)
		}
	}
	for _, expiry := range badExpiries {
		_, _, err := readBalance(t, respond(200, strings.ReplaceAll(onBalance, "2027-11-27T10:00:00Z", expiry)))
		if e := skipcapError(t, err, KindAPI); e.Message != "unexpected response" {
			t.Errorf("%q: %+v", expiry, e)
		}
	}
}

// A balance 429 whose body broke off is still a 429: no repeat inside the window.
func TestBalanceLimitWithoutItsBody(t *testing.T) {
	a := respond(429, `{"status":0,"requ`)
	a.cut = true
	_, api, err := readBalance(t, a, respond(200, onBalance))
	if e := skipcapError(t, err, KindAPI); e.Status != 429 || len(api.all()) != 1 {
		t.Fatalf("%+v, %d calls", e, len(api.all()))
	}
}

// A cut 429 that still gave its Retry-After is repeated after that pause.
func TestBalanceLimitWithoutItsBodyKeepsItsRetryAfter(t *testing.T) {
	a := respond(429, `{"status":0,"requ`)
	a.cut = true
	a.header = map[string]string{"Retry-After": "1"}
	api := newAPI(t, a, respond(200, onBalance))
	if _, err := api.client().Balance(context.Background()); err != nil {
		t.Fatal(err)
	}
	if pauses := api.clock.pauses(); len(api.all()) != 2 || len(pauses) != 1 || pauses[0] != time.Second {
		t.Fatalf("%d calls, pauses %v", len(api.all()), pauses)
	}
}
