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
	// BuilderLoras lists the Task Builders' LoRA stores in the chain's frozen
	// order (wire ANCHOR_DIFFUSION_LORA_V1 section 5.4). Nil, or an error,
	// leaves only the Worker's endpoint.
	BuilderLoras func(ctx context.Context) ([]LoraSource, error)
	// TaskID is the audited task. SignWorkerRead signs a read of the Worker's
	// /input/ or /lora/ (method WorkerInputMethod or WorkerLoraMethod, name
	// the task id or the file's SHA-256): the Worker serves those only to
	// the task's panel members. Nil sends the read unsigned.
	TaskID         string
	SignWorkerRead func(ctx context.Context, method, name string) (http.Header, error)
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
		body, err := m.getSigned(ctx, m.AnchorCommitURI, WorkerInputMethod, m.TaskID)
		if err == nil {
			return body, nil
		}
		var local *localIOError
		if errors.As(err, &local) {
			// This member could not even ask: its own failure, not the Worker's.
			return nil, err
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

var _ LoraMaterial = HTTPMaterial{}

// Lora obtains one LoRA file of the request into dir (wire
// ANCHOR_DIFFUSION_LORA_V1 section 5.4): the Task Builders' stores first, in
// the chain's order, then the Worker's data endpoint at <base>/lora/<sha256>,
// <base> being the opening_uri's prefix before /opening/. Only bytes that hash
// to the name and are at most maxBytes long are kept.
func (m HTTPMaterial) Lora(ctx context.Context, sha256Hex string, maxBytes int64, dir string) error {
	var sources []LoraSource
	var listErr error
	if m.BuilderLoras != nil {
		builders, err := m.BuilderLoras(ctx)
		if err != nil {
			listErr = err
		}
		sources = append(sources, builders...)
	}
	if base, ok := WorkerDataBase(m.OpeningURI); ok {
		sources = append(sources, LoraSource{Name: "Worker " + base, Open: func(ctx context.Context, sha256Hex string) (io.ReadCloser, error) {
			header, err := m.workerReadHeader(ctx, WorkerLoraMethod, sha256Hex)
			if err != nil {
				return nil, err
			}
			return m.open(ctx, base+loraRoute+sha256Hex, header)
		}})
	}
	_, err := FetchLoraFileRetrying(ctx, dir, sha256Hex, maxBytes, sources)
	if err != nil && listErr != nil {
		err = fmt.Errorf("%w (the Task Builders could not be listed: %v)", err, listErr)
	}
	return err
}

// WorkerDataBase is the Worker's data endpoint base, the prefix of an
// opening_uri before its last /opening/.
func WorkerDataBase(openingURI string) (string, bool) {
	i := strings.LastIndex(openingURI, openingRoute)
	if i <= 0 {
		return "", false
	}
	return openingURI[:i], true
}

// WorkerInputMethod and WorkerLoraMethod are the methods a signed read of a
// Worker's /input/ and /lora/ names (builderclient.ServiceRequestWorkerInput
// and ServiceRequestWorkerLora).
const (
	WorkerInputMethod = "/cortex.v1.WorkerData/GetInput"
	WorkerLoraMethod  = "/cortex.v1.WorkerData/GetLora"
)

func (m HTTPMaterial) workerReadHeader(ctx context.Context, method, name string) (http.Header, error) {
	if m.SignWorkerRead == nil {
		return nil, nil
	}
	header, err := m.SignWorkerRead(ctx, method, name)
	if err != nil {
		return nil, &localIOError{fmt.Errorf("sign the read of the Worker's data endpoint: %w", err)}
	}
	return header, nil
}

func (m HTTPMaterial) getSigned(ctx context.Context, address, method, name string) ([]byte, error) {
	header, err := m.workerReadHeader(ctx, method, name)
	if err != nil {
		return nil, err
	}
	return m.read(ctx, address, header)
}

func (m HTTPMaterial) get(ctx context.Context, address string) ([]byte, error) {
	return m.read(ctx, address, nil)
}

func (m HTTPMaterial) read(ctx context.Context, address string, header http.Header) ([]byte, error) {
	body, err := m.open(ctx, address, header)
	if err != nil {
		return nil, err
	}
	defer body.Close()
	limit := m.Limit
	if limit <= 0 {
		limit = MaxOpeningBytes
	}
	// One byte past the limit, so a body that would have been truncated is an
	// error rather than a short file the caller hashes and refuses as the
	// Worker's fault.
	raw, err := io.ReadAll(io.LimitReader(body, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(raw)) > limit {
		return nil, finalRead("%s served more than the %d bytes a member will read", address, limit)
	}
	return raw, nil
}

// open GETs an address the Worker published and returns the body of a 200.
func (m HTTPMaterial) open(ctx context.Context, address string, header http.Header) (io.ReadCloser, error) {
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
	for key, values := range header {
		request.Header[key] = values
	}
	client := m.Client
	if client == nil {
		client = http.DefaultClient
	}
	response, err := client.Do(request)
	if err != nil {
		return nil, err
	}
	if response.StatusCode != http.StatusOK {
		response.Body.Close()
		return nil, statusError(address, response)
	}
	return response.Body, nil
}
