package chainclient

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

type EventPosition struct {
	Height     uint64
	TxIndex    uint32
	MsgIndex   uint32
	EventIndex uint32
}

// CursorAheadOfChainError reports a durable event cursor above the chain tip.
// The local store therefore describes a chain the configured endpoint has never
// reached -- in practice a chain that was reset and restarted from height 1
// while keeping its chain id. It is deliberately not retryable: no amount of
// waiting brings a tip back up to a cursor recorded on a dead chain.
type CursorAheadOfChainError struct {
	ChainID      string
	CursorHeight uint64
	ChainHeight  uint64
}

func (e *CursorAheadOfChainError) Error() string {
	return fmt.Sprintf(
		"Keeper event cursor height %d is above chain %q tip %d: the local store describes a chain that no longer exists "+
			"(a chain reset keeps its chain id). Stop the node and move the store aside -- back up and remove the Pebble directory, "+
			"keeping config.yaml, keystore/, secrets/ and data/evidence/ -- so the cursor replays from height 0, "+
			"or repoint node.rpc_endpoint at the chain this store was populated against",
		e.CursorHeight, e.ChainID, e.ChainHeight)
}

func BlockEndPosition(height uint64) EventPosition {
	return EventPosition{Height: height, TxIndex: ^uint32(0), MsgIndex: ^uint32(0), EventIndex: ^uint32(0)}
}

func (p EventPosition) String() string {
	return fmt.Sprintf("%d:%d:%d:%d", p.Height, p.TxIndex, p.MsgIndex, p.EventIndex)
}

type CometEventClientConfig struct {
	RPCURL        string
	ChainID       string
	FinalityDepth uint64
	HTTPClient    *http.Client
	// Transport carries the node's TLS trust (node.tls) when HTTPClient is nil.
	// Nil means http.DefaultTransport and the system root CAs.
	Transport http.RoundTripper
	// Identifier decides which protocol event each raw chain event is. Nil
	// selects released message names and the typed protocol event envelope.
	Identifier EventIdentifier
	// MaxBlocksPerPage bounds how many blocks one FinalizedEvents call reads.
	// Zero selects defaultMaxBlocksPerPage.
	MaxBlocksPerPage uint64
	// FetchConcurrency is how many blocks of a page are read at once. Zero
	// selects defaultFetchConcurrency.
	FetchConcurrency int
}

// A node that fell behind -- down for a day while the chain kept producing --
// used to read the whole backlog as one page, one block after another, before
// the poller could commit anything or report progress. Against a remote chain
// at about 0.9s per block a 48k-block backlog took more than ten hours for the
// first page alone, readiness said "Keeper event lag is not known yet" the
// whole time, and one failed request threw the page away and started over.
// A bounded page lets the poller commit and report each step, and reading the
// blocks of a page concurrently takes the round trip off the critical path.
//
// Each block read is bound by the round trip, not by the chain node, so the
// default runs 32 at a time: CometBFT accepts hundreds of RPC connections, and
// at 8 a page from the vast.ai nodes still took ten seconds for 200 blocks.
const (
	defaultMaxBlocksPerPage = 500
	defaultFetchConcurrency = 32
)

type CometEventClient struct {
	rpcURL           string
	chainID          string
	finalityDepth    uint64
	http             *http.Client
	identifier       EventIdentifier
	maxBlocksPerPage uint64
	fetchConcurrency int
	tip              CommittedTipSource
}

// CommittedTipSource answers the newest height the application has committed
// and the chain id of the node it was read from, from a reading the process
// already holds. ok is false when it holds none that is recent and identified.
type CommittedTipSource interface {
	CommittedTip() (height uint64, network string, ok bool)
}

// FollowTip makes FinalizedEvents take the tip from source instead of asking
// /status on every scan. Call it before the client is used.
func (c *CometEventClient) FollowTip(source CommittedTipSource) { c.tip = source }

func NewCometEventClient(cfg CometEventClientConfig) *CometEventClient {
	maxBlocks := cfg.MaxBlocksPerPage
	if maxBlocks == 0 {
		maxBlocks = defaultMaxBlocksPerPage
	}
	concurrency := cfg.FetchConcurrency
	if concurrency <= 0 {
		concurrency = defaultFetchConcurrency
	}
	httpClient := cfg.HTTPClient
	if httpClient == nil {
		httpClient = &http.Client{Timeout: 10 * time.Second, Transport: pooledTransport(cfg.Transport, concurrency)}
	}
	identifier := cfg.Identifier
	if identifier == nil {
		identifier = MessageNameEventIdentifier()
	}
	return &CometEventClient{
		rpcURL:           strings.TrimRight(strings.TrimSpace(cfg.RPCURL), "/"),
		chainID:          strings.TrimSpace(cfg.ChainID),
		finalityDepth:    cfg.FinalityDepth,
		http:             httpClient,
		identifier:       identifier,
		maxBlocksPerPage: maxBlocks,
		fetchConcurrency: concurrency,
	}
}

// pooledTransport keeps enough idle connections for concurrent block reads.
// http.Transport keeps two per host by default, so the other readers would
// open a fresh TLS connection for nearly every block -- a full handshake to a
// remote chain each time. A transport that is not an *http.Transport is used
// as given.
func pooledTransport(base http.RoundTripper, concurrency int) http.RoundTripper {
	if base == nil {
		base = http.DefaultTransport
	}
	transport, ok := base.(*http.Transport)
	if !ok {
		return base
	}
	pooled := transport.Clone()
	if pooled.MaxIdleConnsPerHost < concurrency {
		pooled.MaxIdleConnsPerHost = concurrency
	}
	return pooled
}

func (c *CometEventClient) FinalizedEvents(ctx context.Context, after EventPosition) (KeeperEventsPage, error) {
	depth := c.finalityDepth
	chainHeight, network, committed := uint64(0), "", false
	if c.tip != nil {
		chainHeight, network, committed = c.tip.CommittedTip()
	}
	if committed && after.Height <= chainHeight {
		// CometBFT stores a block's results before the application commits
		// it, so every committed height is readable. finalityDepth counts
		// from the block store, which may already hold the next block: one
		// block of it is covered by reading the committed height instead,
		// and the scan never stops below where /status would have put it.
		if depth > 0 {
			depth--
		}
	} else {
		// No recent reading, or one below the cursor: that can be a reading
		// taken before the cursor moved, so only /status may decide that the
		// chain went back.
		var err error
		if chainHeight, network, err = c.status(ctx); err != nil {
			return KeeperEventsPage{}, err
		}
	}
	if c.chainID == "" || network != c.chainID {
		return KeeperEventsPage{}, fmt.Errorf("CometBFT chain id %q does not match configured %q", network, c.chainID)
	}
	// A cursor above the tip cannot describe this chain. The chain id check
	// above does not catch it, because a chain reset keeps its chain id: the
	// node then reads an empty page forever, writes the same cursor back, and
	// reports zero lag because the cursor is at or above the tip. Refusing here
	// turns that silent idle into a diagnosable stop.
	if after.Height > chainHeight {
		return KeeperEventsPage{}, &CursorAheadOfChainError{
			ChainID:      network,
			CursorHeight: after.Height,
			ChainHeight:  chainHeight,
		}
	}
	finalizedHeight := chainHeight
	if depth >= finalizedHeight {
		finalizedHeight = 0
	} else {
		finalizedHeight -= depth
	}
	page := KeeperEventsPage{ChainHeight: chainHeight, FinalizedHeight: finalizedHeight, ReadableHeight: finalizedHeight, RangeComplete: true}
	if finalizedHeight == 0 || after.Height >= finalizedHeight {
		page.RangeEndHeight = finalizedHeight
		return page, nil
	}
	startHeight := after.Height + 1
	endHeight := finalizedHeight
	if endHeight-startHeight+1 > c.maxBlocksPerPage {
		endHeight = startHeight + c.maxBlocksPerPage - 1
	}
	// A bounded page answers for the blocks through endHeight and nothing
	// beyond, so that is the height it reports as finalized: the poller commits
	// its cursor there and the next call continues from it. ChainHeight stays
	// the tip, so the page's lag still tells how far there is to go.
	page.FinalizedHeight = endHeight
	page.RangeStartHeight = startHeight
	page.RangeEndHeight = endHeight
	blocks, err := c.readBlocks(ctx, startHeight, endHeight)
	if err != nil {
		// A page that could not be read in full still answers for the blocks
		// before the one that failed, and dropping them is what turned a
		// single unreadable height into no progress at all: the cursor stayed
		// where it was, the poller backed off, and the lag grew until the
		// readiness gate stopped the node's duties. Keeping the prefix means a
		// height that cannot be read costs one block of delay rather than the
		// whole page.
		//
		// readBlocks has already cut the result back to the contiguous blocks
		// before the failure; it never returns one past a height it did not
		// read, because the cursor only moves forward and a committed hole is
		// a block skipped for good.
		if len(blocks) == 0 {
			return KeeperEventsPage{}, err
		}
		endHeight = startHeight + uint64(len(blocks)) - 1
		page.FinalizedHeight = endHeight
		page.RangeEndHeight = endHeight
	}
	for i, events := range blocks {
		page.Events = append(page.Events, events...)
		if len(events) > 0 {
			page.LastEventHeight = startHeight + uint64(i)
		}
	}
	page.LastPosition = BlockEndPosition(endHeight)
	return page, nil
}

// readBlocks reads the events of every block in [start, end], up to
// fetchConcurrency at a time, and returns them in height order. The first
// failure cancels the reads still in flight and is returned.
//
// With an error it also returns the blocks from start up to the first height
// that was not read -- never past it. A read that was cancelled mid-flight
// leaves holes above the failure, because the reads are concurrent, and a
// forward-only cursor committed past a hole would skip that block forever.
// An empty block and an unread block are both an empty slice, so which
// heights were read is tracked separately rather than inferred.
func (c *CometEventClient) readBlocks(parent context.Context, start, end uint64) ([][]KeeperEvent, error) {
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	blocks := make([][]KeeperEvent, end-start+1)
	read := make([]bool, len(blocks))
	heights := make(chan uint64)
	// stop ends the feed on the first failure without cancelling the reads
	// already in flight. Cancelling them is what made the salvage worthless:
	// the feed runs in increasing height order, so when a height fails every
	// height below it has already been handed out, and aborting those threw
	// away precisely the blocks worth keeping. The reads left running are at
	// most fetchConcurrency, each under the client's own timeout.
	stop := make(chan struct{})
	var (
		wg       sync.WaitGroup
		errOnce  sync.Once
		firstErr error
	)
	for i := 0; i < c.fetchConcurrency && i < len(blocks); i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for height := range heights {
				events, err := c.blockEvents(ctx, height)
				if err != nil {
					errOnce.Do(func() { firstErr = err; close(stop) })
					continue
				}
				blocks[height-start] = events
				read[height-start] = true
			}
		}()
	}
feed:
	for height := start; height <= end; height++ {
		select {
		case heights <- height:
		case <-stop:
			break feed
		case <-ctx.Done():
			break feed
		}
	}
	close(heights)
	wg.Wait()
	if firstErr == nil {
		firstErr = ctx.Err()
	}
	if firstErr != nil {
		// The node is shutting down, not failing to read a block. There is
		// nothing to salvage and nothing that wants the salvage.
		if parent.Err() != nil {
			return nil, firstErr
		}
		prefix := 0
		for prefix < len(read) && read[prefix] {
			prefix++
		}
		return blocks[:prefix], firstErr
	}
	return blocks, nil
}

func (c *CometEventClient) ChainStatus(ctx context.Context) (uint64, string, error) {
	return c.status(ctx)
}

func (c *CometEventClient) status(ctx context.Context) (uint64, string, error) {
	var response struct {
		Result struct {
			NodeInfo struct {
				Network string `json:"network"`
			} `json:"node_info"`
			SyncInfo struct {
				LatestBlockHeight string `json:"latest_block_height"`
			} `json:"sync_info"`
		} `json:"result"`
	}
	if err := c.get(ctx, "/status", nil, &response); err != nil {
		return 0, "", err
	}
	height, err := strconv.ParseUint(response.Result.SyncInfo.LatestBlockHeight, 10, 64)
	if err != nil || height == 0 {
		return 0, "", fmt.Errorf("invalid CometBFT latest block height %q", response.Result.SyncInfo.LatestBlockHeight)
	}
	return height, strings.TrimSpace(response.Result.NodeInfo.Network), nil
}

// onlyBareTxEvents reports whether events holds nothing but the "tx" and
// "message" events the SDK writes for every transaction (fee, signature,
// action). Nothing in this node reads the transaction hash of those.
func onlyBareTxEvents(events []cometEvent) bool {
	for _, event := range events {
		if event.Type != "tx" && event.Type != "message" {
			return false
		}
	}
	return true
}

type cometAttribute struct {
	Key   string `json:"key"`
	Value string `json:"value"`
}

type cometEvent struct {
	Type       string           `json:"type"`
	Attributes []cometAttribute `json:"attributes"`
}

func (c *CometEventClient) blockEvents(ctx context.Context, height uint64) ([]KeeperEvent, error) {
	query := url.Values{"height": []string{strconv.FormatUint(height, 10)}}
	var resultsResponse struct {
		Result struct {
			Height     string `json:"height"`
			TxsResults []struct {
				Code   uint32       `json:"code"`
				Events []cometEvent `json:"events"`
			} `json:"txs_results"`
			FinalizeBlockEvents []cometEvent `json:"finalize_block_events"`
		} `json:"result"`
	}
	if err := c.get(ctx, "/block_results", query, &resultsResponse); err != nil {
		return nil, err
	}
	if resultsResponse.Result.Height != strconv.FormatUint(height, 10) {
		return nil, fmt.Errorf("CometBFT block results height %q does not match requested %d", resultsResponse.Result.Height, height)
	}

	// The block itself is read only for the bytes of successful transactions,
	// to name each one by its hash. Most blocks carry no event anything here
	// names that way, and skipping the read for them halves the round trips.
	// The chain identity the block header would confirm was already checked
	// for this page.
	needHashes := false
	for _, result := range resultsResponse.Result.TxsResults {
		if result.Code == 0 && !onlyBareTxEvents(result.Events) {
			needHashes = true
			break
		}
	}
	if !needHashes {
		var out []KeeperEvent
		for txIndex, result := range resultsResponse.Result.TxsResults {
			if result.Code != 0 {
				continue
			}
			events, err := parseCometEvents(c.identifier, c.chainID, height, uint32(txIndex), "", result.Events)
			if err != nil {
				return nil, err
			}
			out = append(out, events...)
		}
		if len(resultsResponse.Result.FinalizeBlockEvents) == 0 {
			return out, nil
		}
		events, err := parseCometEvents(c.identifier, c.chainID, height, ^uint32(0), "", resultsResponse.Result.FinalizeBlockEvents)
		if err != nil {
			return nil, err
		}
		return append(out, events...), nil
	}

	var blockResponse struct {
		Result struct {
			Block struct {
				Header struct {
					ChainID string `json:"chain_id"`
					Height  string `json:"height"`
				} `json:"header"`
				Data struct {
					Txs []string `json:"txs"`
				} `json:"data"`
			} `json:"block"`
		} `json:"result"`
	}
	if err := c.get(ctx, "/block", query, &blockResponse); err != nil {
		return nil, err
	}
	if blockResponse.Result.Block.Header.ChainID != c.chainID || blockResponse.Result.Block.Header.Height != strconv.FormatUint(height, 10) {
		return nil, fmt.Errorf("CometBFT block identity does not match requested chain/height")
	}
	if len(blockResponse.Result.Block.Data.Txs) < len(resultsResponse.Result.TxsResults) {
		return nil, fmt.Errorf("CometBFT block has fewer transactions than block results")
	}

	var out []KeeperEvent
	for txIndex, result := range resultsResponse.Result.TxsResults {
		if result.Code != 0 {
			continue
		}
		txBytes, err := base64.StdEncoding.DecodeString(blockResponse.Result.Block.Data.Txs[txIndex])
		if err != nil {
			return nil, fmt.Errorf("decode CometBFT transaction %d: %w", txIndex, err)
		}
		txDigest := sha256.Sum256(txBytes)
		txHash := hex.EncodeToString(txDigest[:])
		events, err := parseCometEvents(c.identifier, c.chainID, height, uint32(txIndex), txHash, result.Events)
		if err != nil {
			return nil, err
		}
		out = append(out, events...)
	}
	if len(resultsResponse.Result.FinalizeBlockEvents) > 0 {
		events, err := parseCometEvents(c.identifier, c.chainID, height, ^uint32(0), "", resultsResponse.Result.FinalizeBlockEvents)
		if err != nil {
			return nil, err
		}
		out = append(out, events...)
	}
	return out, nil
}

// parseCometEvents turns raw ABCI events into KeeperEvents. It asks identifier
// which protocol event each one is and what it concerns, and never inspects the
// wire type itself beyond carrying it as RawType.
func parseCometEvents(identifier EventIdentifier, chainID string, height uint64, txIndex uint32, txHash string, rawEvents []cometEvent) ([]KeeperEvent, error) {
	var out []KeeperEvent
	var msgIndex uint32
	seenMessage := false
	for eventIndex, rawEvent := range rawEvents {
		attributes := decodeCometAttributes(rawEvent.Attributes)
		if rawEvent.Type == "message" {
			if seenMessage {
				msgIndex++
			}
			seenMessage = true
			continue
		}
		identity := identifier.Identify(RawChainEvent{ABCIType: rawEvent.Type, Attributes: attributes})
		if identity.Attributes != nil {
			attributes = identity.Attributes
		}
		event := KeeperEvent{
			Type:            identity.Type,
			ContractVersion: KeeperEventContractVersionV1,
			RawType:         rawEvent.Type,
			Known:           identity.Known,
			ChainID:         chainID,
			Height:          height,
			Position:        EventPosition{Height: height, TxIndex: txIndex, MsgIndex: msgIndex, EventIndex: uint32(eventIndex)},
			TxHash:          txHash,
			Attributes:      attributes,
			TaskID:          identity.TaskID,
			SessionID:       identity.SessionID,
			// Keeper names operator attributes <role>_operator_address --
			// worker_operator_address appears on six task events and
			// verifier_operator_address on four. Omitting them left Worker empty
			// on a real assignment_finalized, which Validate rejects, and the
			// poller treats that as terminal: every node died on the block
			// carrying the first genuine assignment.
			Worker:      firstAttribute(attributes, "worker_operator_address", "winner_worker", "worker", "worker_address", "operator_address", "operator"),
			Verifier:    firstAttribute(attributes, "verifier_operator_address", "verifier", "verifier_address"),
			ChallengeID: attributes["challenge_id"],
			// model_id is a Hash32, and a typed event is a ProtoJSON fragment,
			// so a `bytes` field arrives base64 -- the same encoding task_id
			// and session_id arrive in, and the same reason they are converted
			// above. Everything that consumes a model id below this line
			// speaks canonical hex: identity.ModelIDBytes, which every Keeper
			// model query goes through, refuses anything but 64 lowercase hex
			// characters. The envelope path already rewrites this attribute to
			// hex, so this is the one path that was left reading the chain's
			// own encoding. CanonicalEventHash32 is idempotent on hex and
			// passes anything that is neither encoding through untouched.
			ModelID:        CanonicalEventHash32(attributes["model_id"]),
			ProfileVersion: attributes["profile_version"],
			Phase:          firstAttribute(attributes, "status", "phase"),
		}
		event.OrderSequence, _ = strconv.ParseUint(attributes["order_sequence"], 10, 64)
		event.WinnerConfirmHeight, _ = strconv.ParseUint(attributes["winner_confirm_height"], 10, 64)
		event.InferDeadlineHeight, _ = strconv.ParseUint(firstAttribute(attributes, "infer_deadline_height", "infer_deadline"), 10, 64)
		if identity.Known {
			if identity.Error != "" || identity.BlockHeight != 0 && identity.BlockHeight != height {
				event.Quarantined = true
				event.QuarantineReason = "invalid protocol event envelope: " + identity.Error
				if identity.BlockHeight != 0 && identity.BlockHeight != height {
					event.QuarantineReason += " block height mismatch"
				}
			}
			// A recognized event that fails validation is quarantined rather
			// than failing the page. The event is permanent chain history, so
			// rejecting the page only prevents the cursor from ever advancing
			// past it -- which turned one unmapped attribute name into every
			// node exiting on the same block, and exiting again on restart.
			if err := event.Validate(); err != nil {
				event.Quarantined = true
				event.QuarantineReason = fmt.Sprintf("invalid Keeper event %q at %s: %v", rawEvent.Type, event.Position.String(), err)
			}
			out = append(out, event)
			continue
		}
		if rawEvent.Type != "" {
			out = append(out, event)
		}
	}
	return out, nil
}

func decodeCometAttributes(raw []cometAttribute) map[string]string {
	out := make(map[string]string, len(raw))
	for _, attribute := range raw {
		key := decodeCometText(attribute.Key)
		if sensitiveEventAttribute(key) {
			continue
		}
		out[key] = normalizeTypedEventValue(decodeCometText(attribute.Value))
	}
	return out
}

// normalizeTypedEventValue converts a Cosmos SDK typed-event attribute value
// into the plain string the parser below expects. Typed events carry ProtoJSON
// fragments rather than an independent string schema: string and uint64 fields
// keep their JSON quoting, uint32 and bool fields do not, and repeated or
// nested fields arrive as JSON arrays/objects. Unquoting here keeps every
// downstream consumer working on plain scalars while leaving composite values
// as raw JSON for callers that want to decode them.
func normalizeTypedEventValue(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return raw
	}
	if trimmed[0] != '"' {
		// Numbers, booleans, arrays, objects and legacy plain text all pass
		// through unchanged. Only JSON strings carry quoting to strip.
		return trimmed
	}
	var decoded string
	if err := json.Unmarshal([]byte(trimmed), &decoded); err != nil {
		return trimmed
	}
	return decoded
}

func decodeCometText(raw string) string {
	decoded, err := base64.StdEncoding.DecodeString(raw)
	if err == nil && utf8.Valid(decoded) {
		printable := true
		for _, r := range string(decoded) {
			if r < 0x20 || r == 0x7f {
				printable = false
				break
			}
		}
		if printable {
			return string(decoded)
		}
	}
	return raw
}

func sensitiveEventAttribute(key string) bool {
	switch strings.ToLower(strings.TrimSpace(key)) {
	case "prompt", "input", "output", "prompt_plaintext", "input_plaintext", "output_plaintext":
		return true
	default:
		return false
	}
}
func firstAttribute(attributes map[string]string, keys ...string) string {
	for _, key := range keys {
		if value := attributes[key]; value != "" {
			return value
		}
	}
	return ""
}

func (c *CometEventClient) get(ctx context.Context, path string, query url.Values, out any) error {
	rawURL := c.rpcURL + path
	if len(query) > 0 {
		rawURL += "?" + query.Encode()
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return fmt.Errorf("create CometBFT request: %w", err)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return retryableError{err: fmt.Errorf("CometBFT %s request failed: %w", path, err)}
	}
	defer closeResponse(resp.Body)
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		// The status alone does not say why. A node that is still executing
		// the newest block, one that has been rolled back, and one that is
		// genuinely down all answer 5xx, and they call for different actions.
		// The body carries that distinction and was being thrown away, so the
		// log said only that the read failed.
		err := fmt.Errorf("CometBFT %s returned %s%s", path, resp.Status, errorBodySuffix(resp.Body))
		if resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500 {
			return retryableError{err: err}
		}
		return err
	}
	if err := json.NewDecoder(resp.Body).Decode(out); err != nil {
		return fmt.Errorf("decode CometBFT %s response: %w", path, err)
	}
	return nil
}

// errorBodyLimit bounds how much of a refused response reaches the log. A
// CometBFT error body is one short JSON-RPC envelope; anything longer is a
// proxy's HTML page, which says nothing worth filling a log line with.
const errorBodyLimit = 512

// errorBodySuffix renders a refused response's body for an error message, or
// nothing at all when there is no body to show. It never fails: a body that
// cannot be read leaves the status to speak for itself.
func errorBodySuffix(body io.Reader) string {
	raw, err := io.ReadAll(io.LimitReader(body, errorBodyLimit+1))
	if err != nil && len(raw) == 0 {
		return ""
	}
	truncated := len(raw) > errorBodyLimit
	if truncated {
		raw = raw[:errorBodyLimit]
	}
	text := strings.Join(strings.Fields(string(raw)), " ")
	if text == "" {
		return ""
	}
	if truncated {
		text += "..."
	}
	return ": " + text
}
