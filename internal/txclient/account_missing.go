package txclient

import (
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"time"
)

// AlertSignerAccountMissing marks the log line of a node whose signing address has no account on
// the chain.
const AlertSignerAccountMissing = "signer_account_missing"

// AccountMissingError reports that the chain has no account for a signing address. The chain
// creates an account when an address first receives coins, so a service key that never received
// any cannot send a transaction, not even one the chain takes without a fee. Waiting does not
// help, and trying again does not create it: someone has to send coins to the address.
type AccountMissingError struct{ Address string }

func (e *AccountMissingError) Error() string {
	return fmt.Sprintf("the signing address %s has no account on the chain, so none of its transactions can be sent: send any amount of coins to %s once to create the account",
		e.Address, e.Address)
}

// cosmosNotFoundError is an HTTP 404 of the Cosmos REST API with the gRPC status in its body.
type cosmosNotFoundError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

func (e *cosmosNotFoundError) Error() string { return "Cosmos REST HTTP status 404" }

// noAccount reports whether the 404 is the auth module's own "account <address> not found". Any
// other 404 (a wrong endpoint, a proxy) says nothing about the account.
func (e *cosmosNotFoundError) noAccount(address string) bool {
	const grpcNotFound = 5
	return e.Code == grpcNotFound && strings.Contains(e.Message, address) && strings.Contains(e.Message, "not found")
}

// missingAccountAlertInterval is how often one address is reported: callers submit again every
// few blocks.
const missingAccountAlertInterval = 5 * time.Minute

type missingAccountAlert struct {
	mu   sync.Mutex
	last map[string]time.Time
}

func (a *missingAccountAlert) due(address string, now time.Time) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	if last, ok := a.last[address]; ok && now.Sub(last) < missingAccountAlertInterval {
		return false
	}
	if a.last == nil {
		a.last = map[string]time.Time{}
	}
	a.last[address] = now
	return true
}

// reportMissingAccount logs an AccountMissingError with what to do about it. It changes nothing
// about the submission, which fails as before.
func (b *Broadcaster) reportMissingAccount(req Request, err error) {
	var missing *AccountMissingError
	if !errors.As(err, &missing) || !b.missingAccount.due(missing.Address, time.Now()) {
		return
	}
	slog.Error("the signing address has no account on the chain: no transaction of this node can be sent until coins are sent to it once",
		"alert", AlertSignerAccountMissing, "address", missing.Address, "kind", string(req.Kind), "task_id", req.TaskID)
}
