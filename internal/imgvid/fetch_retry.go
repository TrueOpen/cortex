package imgvid

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// A panel member reads the Worker's material more than once before it gives
// up on it. The Worker's data endpoint admits a member only once its own view
// of the chain lists the member, so a read that lands a few blocks early is
// refused (403) or told to come back (503); a restart or a dropped connection
// fails a read that the next one would serve. Voting UNAVAILABLE on the first
// such answer would fault an honest Worker for a delay of seconds, so a read
// that may succeed later is retried with backoff until the fetch deadline
// (the context's), and only a read that still fails then counts against the
// Worker.

// StatusError is a source's answer other than 200.
type StatusError struct {
	Address string
	Code    int
	Status  string
	// RetryAfter is the delay the source asked for (Retry-After in seconds),
	// zero when it asked for none.
	RetryAfter time.Duration
}

func (e *StatusError) Error() string { return fmt.Sprintf("%s answered %s", e.Address, e.Status) }

func statusError(address string, response *http.Response) *StatusError {
	e := &StatusError{Address: address, Code: response.StatusCode, Status: response.Status}
	if seconds, err := strconv.Atoi(strings.TrimSpace(response.Header.Get("Retry-After"))); err == nil && seconds > 0 {
		e.RetryAfter = time.Duration(seconds) * time.Second
	}
	return e
}

// finalReadError is a read that fails the same way however often it is
// repeated: an address that is not http(s), a body past the bound a member
// reads, no source at all.
type finalReadError struct{ msg string }

func (e *finalReadError) Error() string { return e.msg }

func finalRead(format string, args ...any) error {
	return &finalReadError{fmt.Sprintf(format, args...)}
}

// retryableRead reports whether a failed read of the Worker's material may
// succeed if repeated: a refusal while the Worker's chain view catches up
// (403), a request to come back (408, 425, 429, 503), a server error, or a
// transport failure. A missing object, a refused or malformed request, a body
// past the bound and this node's own failure are final.
func retryableRead(err error) bool {
	var local *localIOError
	var final *finalReadError
	var status *StatusError
	switch {
	case err == nil, errors.As(err, &local), errors.As(err, &final):
		return false
	case errors.As(err, &status):
		switch status.Code {
		case http.StatusForbidden, http.StatusRequestTimeout, http.StatusTooEarly, http.StatusTooManyRequests,
			http.StatusInternalServerError, http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout:
			return true
		}
		return false
	}
	return true
}

// The backoff between reads of the Worker's material; variables so tests can
// shorten them.
var (
	readRetryFirst = time.Second
	readRetryMax   = 15 * time.Second
)

// retryRead calls read until it succeeds, fails in a way a repeat cannot fix,
// or ctx has no time left for another attempt. Without a deadline on ctx it
// reads once. The error returned is the last read's, except that a read the
// deadline cuts short does not replace the answer before it.
func retryRead[T any](ctx context.Context, read func(context.Context) (T, error)) (T, error) {
	value, err := read(ctx)
	if _, bounded := ctx.Deadline(); !bounded {
		return value, err
	}
	delay := readRetryFirst
	for attempt := 1; err != nil && retryableRead(err); attempt++ {
		wait := delay
		var status *StatusError
		if errors.As(err, &status) && status.RetryAfter > wait {
			wait = min(status.RetryAfter, readRetryMax)
		}
		if deadline, _ := ctx.Deadline(); time.Until(deadline) <= wait {
			return value, fmt.Errorf("%w (gave up at the fetch deadline after %d attempts)", err, attempt)
		}
		timer := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			timer.Stop()
			return value, fmt.Errorf("%w (gave up at the fetch deadline after %d attempts)", err, attempt)
		case <-timer.C:
		}
		delay = min(2*delay, readRetryMax)
		next, nextErr := read(ctx)
		if nextErr != nil && retryableRead(nextErr) && ctx.Err() != nil {
			// The deadline cut this read short: it is not an answer, so the
			// last answer stands. A final or local failure is still returned.
			return value, fmt.Errorf("%w (gave up at the fetch deadline after %d attempts)", err, attempt+1)
		}
		value, err = next, nextErr
	}
	return value, err
}
