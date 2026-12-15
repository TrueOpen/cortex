package txclient

import "context"

// DefaultFeeCap fills a request's FeeCap with cap when the caller left it
// zero. The broadcaster refuses a request without a fee cap, and several
// callers (receipt self-rescue, omission challenge, compensation claim, the
// Worker's receipt-only rescue) never set one, so an honest Worker's rescue
// could not be sent (package C round 1, 问题 14). A caller's own cap wins.
func DefaultFeeCap(c Client, cap Coin) Client {
	if c == nil || cap.Amount == 0 || cap.Denom == "" {
		return c
	}
	return defaultFeeCap{next: c, cap: cap}
}

type defaultFeeCap struct {
	next Client
	cap  Coin
}

func (d defaultFeeCap) Submit(ctx context.Context, req Request) (Observation, error) {
	if req.FeeCap == (Coin{}) {
		req.FeeCap = d.cap
	}
	return d.next.Submit(ctx, req)
}
