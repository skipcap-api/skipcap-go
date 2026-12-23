package skipcap

import (
	"context"
	"encoding/json"
	"net/http"
	"regexp"
)

// Balance is the balance of the account in US dollars. Sums are decimal
// strings with four fraction digits, such as "1.2345", exactly as the API
// sent them: parse them with a decimal type, never a float.
type Balance struct {
	// Limited is false for an account that a balance does not limit; such an
	// account has no sums, and every sum field is "".
	Limited bool
	// Real is the money you paid in.
	Real string
	// Bonus is bonus money, spent after Real.
	Bonus string
	// Frozen is the part of Real set aside for a refund you asked for.
	Frozen string
	// Available is what new tasks may cost: a task is created when its price
	// is not above Available.
	Available string
	// BonusExpiresAt is when the bonus that expires first expires, in RFC 3339
	// (UTC); "" without a bonus.
	BonusExpiresAt string
	// BonusExpiring is the unused remainder of the bonus with the nearest
	// expiry (BonusExpiresAt); what is not spent by then expires. "" without a
	// bonus.
	BonusExpiring string
}

var sumFormat = regexp.MustCompile(`^[0-9]+\.[0-9]{4}$`)

// timeFormat is the shape and the ranges of an RFC 3339 time, the same rule in
// every SDK: no calendar check (2027-02-30 passes) and no local time zone.
var timeFormat = regexp.MustCompile(`^[0-9]{4}-(0[1-9]|1[0-2])-(0[1-9]|[12][0-9]|3[01])T([01][0-9]|2[0-3]):[0-5][0-9]:[0-5][0-9](\.[0-9]+)?(Z|[+-]([01][0-9]|2[0-3]):[0-5][0-9])$`)

// Balance reads the balance of the account. It is free and creates no task.
// When the balance is too low for a task, Solve and Submit return a
// KindInsufficientBalance error.
func (c *Client) Balance(ctx context.Context, opts ...Option) (*Balance, error) {
	s, err := c.settings(opts)
	if err != nil {
		return nil, err
	}
	r := request{method: http.MethodGet, path: "/api/balance", timeout: s.timeouts.Request}
	rep, err := c.call(ctx, &s, r, true, c.end(ctx, 0), "")
	if err != nil {
		return nil, err
	}
	balance, ok := balanceOf(rep.body)
	if !ok {
		return nil, unexpected(&s, rep)
	}
	return balance, nil
}

// balanceOf reads an answer of GET /api/balance; false when it is not one.
func balanceOf(body []byte) (*Balance, bool) {
	var wire struct {
		Currency       string  `json:"currency"`
		Limited        *bool   `json:"limited"`
		Real           string  `json:"real"`
		Bonus          string  `json:"bonus"`
		Frozen         string  `json:"frozen"`
		Available      string  `json:"available"`
		BonusExpiresAt *string `json:"bonus_expires_at"`
		BonusExpiring  *string `json:"bonus_expiring"`
	}
	// Sums in another currency would be misread as dollars.
	if json.Unmarshal(body, &wire) != nil || wire.Currency != "USD" || wire.Limited == nil {
		return nil, false
	}
	if !*wire.Limited {
		return &Balance{}, true
	}
	b := &Balance{Limited: true, Real: wire.Real, Bonus: wire.Bonus, Frozen: wire.Frozen, Available: wire.Available}
	// The expiry and its sum come together, or neither does.
	if (wire.BonusExpiresAt == nil) != (wire.BonusExpiring == nil) {
		return nil, false
	}
	if wire.BonusExpiresAt != nil {
		b.BonusExpiresAt, b.BonusExpiring = *wire.BonusExpiresAt, *wire.BonusExpiring
		if !timeFormat.MatchString(b.BonusExpiresAt) || !sumFormat.MatchString(b.BonusExpiring) {
			return nil, false
		}
	}
	for _, sum := range []string{b.Real, b.Bonus, b.Frozen, b.Available} {
		if !sumFormat.MatchString(sum) {
			return nil, false
		}
	}
	return b, true
}
