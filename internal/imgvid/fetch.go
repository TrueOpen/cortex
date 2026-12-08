package imgvid

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
)

// Fetching the three files of an audited task (§7). The opening and the order
// input come from the Worker's own addresses; the input and the delivered file
// also come from the Task Builders. Either source counts for the input, so a
// Worker cannot block an audit by withholding it.
//
// Everything fetched here is checked against a hash the chain recorded, by the
// caller, so this layer only has to be honest about failing: it must not
// return a truncated body as if it were whole, and it must not spend the vote
// window on one unreachable address.

// MaxOpeningBytes bounds what a member will read for one opening. The chain
// records the opening's size, and the profile caps it, so a body past the
// recorded size is already wrong.
const MaxOpeningBytes = 1 << 31

// HTTPMaterial fetches a task's files over HTTP.
type HTTPMaterial struct {
	Client *http.Client
	// OpeningURI and AnchorCommitURI are the Worker's addresses from its
	// opening submission.
	OpeningURI      string
	AnchorCommitURI string
	// BuilderInput and BuilderDelivered read the Task Builders' copies. Either
	// may be nil, which simply means that source is unavailable to this node.
	BuilderInput     func(ctx context.Context) ([]byte, error)
	BuilderDelivered func(ctx context.Context) ([]byte, error)
	// Limit bounds a single body. Zero means MaxOpeningBytes.
	Limit int64
}

// Input prefers the Task Builders and falls back to the Worker's address. The
// caller checks the bytes against the order's input_hash, so taking the first
// source that answers is safe and keeps one slow source from costing the vote.
// A pass that the Worker's answer says may succeed later is repeated until
// the context's deadline (retryRead), asking the Builders again each time.
func (m HTTPMaterial) Input(ctx context.Context) ([]byte, error) {
	return retryRead(ctx, m.inputOnce)
}

func (m HTTPMaterial) inputOnce(ctx context.Context) ([]byte, error) {
	var failures []string
	var workerErr error
	if m.BuilderInput != nil {
		body, err := m.BuilderInput(ctx)
		if err == nil {
			return body, nil
		}
		failures = append(failures, "Task Builders: "+err.Error())
	}
	if m.AnchorCommitURI != "" {
		body, err := m.get(ctx, m.AnchorCommitURI)
		if err == nil {
			return body, nil
		}
		workerErr = err
		failures = append(failures, "anchor_commit_uri: "+err.Error())
	}
	if len(failures) == 0 {
		return nil, finalRead("no source for the order input")
	}
	if workerErr != nil {
		// The Worker's answer decides whether another pass may help.
		return nil, fmt.Errorf("no source served the order input (%s): %w", strings.Join(failures, "; "), workerErr)
	}
	return nil, errors.New("no source served the order input (" + strings.Join(failures, "; ") + ")")
}

// Opening reads the Worker's address. No Builder serves it, so a failure here
// is the Worker's and the member votes UNAVAILABLE, once repeated reads have
// failed until the context's deadline (retryRead).
func (m HTTPMaterial) Opening(ctx context.Context) ([]byte, error) {
	if m.OpeningURI == "" {
		return nil, errors.New("the opening submission records no opening_uri")
	}
	return retryRead(ctx, func(ctx context.Context) ([]byte, error) { return m.get(ctx, m.OpeningURI) })
}

// Delivered reads the Task Builders' copy.
func (m HTTPMaterial) Delivered(ctx context.Context) ([]byte, error) {
	if m.BuilderDelivered == nil {
		return nil, errors.New("no Task Builder source for the delivered file")
	}
	return m.BuilderDelivered(ctx)
}

func (m HTTPMaterial) get(ctx context.Context, address string) ([]byte, error) {
	parsed, err := url.Parse(address)
	if err != nil {
		return nil, finalRead("parse %q: %v", address, err)
	}
	// The address comes from the Worker's own submission, so it is attacker
	// controlled: only the two schemes the contract allows are dialled.
	if parsed.Scheme != "https" && parsed.Scheme != "http" {
		return nil, finalRead("%q is not an http or https address", address)
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, address, nil)
	if err != nil {
		return nil, err
	}
	client := m.Client
	if client == nil {
		client = http.DefaultClient
	}
	response, err := client.Do(request)
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return nil, statusError(address, response)
	}
	limit := m.Limit
	if limit <= 0 {
		limit = MaxOpeningBytes
	}
	// One byte past the limit, so a body that would have been truncated is an
	// error rather than a short file the caller hashes and refuses as the
	// Worker's fault.
	body, err := io.ReadAll(io.LimitReader(response.Body, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(body)) > limit {
		return nil, finalRead("%s served more than the %d bytes a member will read", address, limit)
	}
	return body, nil
}
