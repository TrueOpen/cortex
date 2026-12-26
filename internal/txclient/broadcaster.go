package txclient

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math/big"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/TrueOpen/cortex/internal/chainclient"
	"github.com/TrueOpen/cortex/internal/codec"
	signerclient "github.com/TrueOpen/cortex/internal/signer"
)

const (
	CodeOK              uint32 = 0
	CodeWrongSequence   uint32 = 32
	CodeMempoolRejected uint32 = 33
	// CodeInsufficientFee is the SDK's ErrInsufficientFee: the fee is below gas × the node's
	// minimum-gas-prices.
	CodeInsufficientFee   uint32 = 13
	CodeInsufficientFunds uint32 = 34
	// CodeTxInMempoolCache is the SDK's ErrTxInMempoolCache: the node already holds these bytes.
	CodeTxInMempoolCache uint32 = 19
)

// ErrInclusionTimeout and ErrConfirmationTimeout end a Submit whose transaction was broadcast but
// not seen included, or included but not seen confirmed by the Keeper, within the poll window
// (PollAttempts × PollInterval). Neither says the transaction failed: a node behind the chain head
// shows an included transaction only once it has caught up. The Broadcaster keeps such a
// transaction and a later Submit of the same message takes it up again (see pending.go).
var (
	ErrInclusionTimeout    = errors.New("transaction inclusion timeout")
	ErrConfirmationTimeout = errors.New("Keeper confirmation timeout")
)

type Signer interface {
	Address(context.Context, Kind) (string, error)
	Sign(context.Context, SignRequest) ([]byte, error)
}

type RPC interface {
	Account(context.Context, string) (Account, error)
	BroadcastTx(context.Context, []byte) (BroadcastResult, error)
	Tx(context.Context, string) (InclusionResult, error)
}

// GasSimulator is an RPC that can simulate a signed transaction (CosmosHTTPClient): the gas
// it would use on the chain's current state.
type GasSimulator interface {
	Simulate(ctx context.Context, txRaw []byte) (uint64, error)
}

// Sizing the gas of a transaction from its simulation: gas used x 1.3 + 20000, plus the kind's
// reserve for what the simulation cannot see (unsimulatedGasReserve), never above
// maxSimulatedGas. BroadcasterConfig.GasLimit is the gas of a transaction that cannot be
// simulated; it no longer floors a simulated one, whose fee is its gas × the chain's price (I3).
const (
	simulatedGasMarginNum = 13
	simulatedGasMarginDen = 10
	simulatedGasHeadroom  = 20_000
	maxSimulatedGas       = 20_000_000
	simulateGasTimeout    = 2 * time.Second
)

// unsimulatedGasReserve is the gas a kind may need beyond its simulation because the path it takes
// depends on transactions the simulation cannot see: the commit or result of a round that the
// block executes last starts the reveal or closes the round (D9 measurement, three Verifiers:
// commit 141,840 -> 201,832, result 169,460 -> 291,124; a panel reveal that completes the panel
// also settles it, PC: 251,394 against a 250,000 limit). The reserves are about 1.6 times the
// measured extra cost.
//
// A V1 panel reveal (MsgSubmitVerifyResult with a schema_version 4 receipt) and a reference
// verdict are sized apart (I4 item 4). I3 found the reveal that completes a V1 panel paying for the
// whole conclusion (up to 1,359,629 gas against about 100,000-125,000 for one that does not
// close) and raised every result's reserve to 1,200,000 (signed at about 1,700,000 gas). The chain
// now runs that conclusion under an infinite gas meter (node 3b72435), so a closing reveal costs
// what any reveal costs; the reserves below are the largest gas a V1 reveal / verdict used beyond
// its simulation in the I4 runs, plus about 30%.
func unsimulatedGasReserve(kind Kind, payload []byte) uint64 {
	switch k := string(kind); {
	case kind == MsgSubmitVerifyResult:
		if isV1PanelResult(payload) {
			return v1PanelResultGasReserve
		}
		return 200_000
	case kind == MsgSubmitReferenceVerdict:
		return v1ReferenceVerdictGasReserve
	case kind == MsgSubmitVerifyCommit:
		return 100_000
	case strings.Contains(k, "Reveal"), strings.Contains(k, "Verdict"):
		return 200_000
	default:
		return 0
	}
}

// requestGasReserve is the reserve of a request: a V1 panel seat's commit (Request.V1Panel) takes
// v1PanelCommitGasReserve, everything else unsimulatedGasReserve.
func requestGasReserve(req Request) uint64 {
	if req.Kind == MsgSubmitVerifyCommit && req.V1Panel {
		return v1PanelCommitGasReserve
	}
	return unsimulatedGasReserve(req.Kind, req.Payload)
}

// v1PanelCommitGasReserve is the reserve of a V1 panel seat's commit (I5 item 3). The D9 commit
// reserve (100,000) was sized for the legacy rounds, whose last commit started the reveal of the
// whole round. A V1 commit that completes its panel only opens the reveals (v1RefreshRevealOpen):
// the I5 measurement run (0 uusdc/gas, 75 V1 commits by the independent and reference Verifiers)
// saw at most 10,745 gas beyond the simulation (4,905 for the independent seats); the reserve is
// that plus about 30%. Commits of anchor panels and legacy rounds keep 100,000.
const v1PanelCommitGasReserve = 14_000

// The reserves of a V1 panel reveal and a reference verdict (see unsimulatedGasReserve). I4
// measured on the integration stack after the chain fix (0.005 uusdc/gas, three independent and
// three reference Verifiers, 84 orders, 138 V1 reveals of which 34 closed a panel, 3 reference
// verdicts): a reveal used 109,515-123,108 gas whether or not it closed its panel, at most 4,903
// beyond its simulation; a verdict 65,371-65,374, at most 4,783 beyond. The reserve is the larger,
// plus about 30%: a V1 reveal is now signed at about 170,000-190,000 gas instead of 1,700,000.
const (
	v1PanelResultGasReserve      = 6_500
	v1ReferenceVerdictGasReserve = 6_500
)

// isV1PanelResult reports whether a MsgSubmitVerifyResult payload carries a V1 panel receipt
// (schema_version 4); a schema 3 receipt (an anchor panel or a legacy round) keeps the D9 reserve.
func isV1PanelResult(payload []byte) bool {
	var msg struct {
		Receipt struct {
			SchemaVersion ProtoUint32 `json:"schema_version"`
		} `json:"receipt"`
	}
	return json.Unmarshal(payload, &msg) == nil && msg.Receipt.SchemaVersion == ResultReceiptSchemaVersionV1Panel
}

type Account struct {
	Address       string
	AccountNumber uint64
	Sequence      uint64
}

type InclusionResult struct {
	Code   uint32
	Height uint64
	TxHash string
	Log    string
}

type Confirmer interface {
	Confirm(context.Context, Request, InclusionResult) (bool, error)
}

type ConfirmFunc func(context.Context, Request, InclusionResult) (bool, error)

func (f ConfirmFunc) Confirm(ctx context.Context, req Request, included InclusionResult) (bool, error) {
	return f(ctx, req, included)
}

type LifecycleState string

const (
	LifecycleBroadcast       LifecycleState = "BROADCAST"
	LifecycleIncluded        LifecycleState = "INCLUDED"
	LifecycleKeeperConfirmed LifecycleState = "KEEPER_CONFIRMED"
	LifecycleRejected        LifecycleState = "REJECTED"
)

type LifecycleRecord struct {
	TaskID         string
	Kind           Kind
	TxHash         string
	State          LifecycleState
	Height         uint64
	Reason         string
	PayloadDigest  codec.Hash
	MaterialDigest codec.Hash
}

type LifecycleRecorder interface {
	RecordTxLifecycle(context.Context, LifecycleRecord) error
}

type BroadcastResult struct {
	Code   uint32
	TxHash string
	Log    string
}

type SignRequest struct {
	ChainID         string
	TaskID          string
	Kind            Kind
	Payload         []byte
	GasPayer        string
	Fee             Coin
	FeeGrant        string
	Memo            string
	AccountSequence uint64
	AccountNumber   uint64
	GasLimit        uint64
	DeadlineHeight  uint64
	MaterialDigest  codec.Hash
	PayloadDigest   codec.Hash
}

type BroadcasterConfig struct {
	ChainID      string
	GasPayer     string
	MaxFeeAmount uint64
	FeeDenom     string
	MaxAttempts  int
	PollAttempts int
	PollInterval time.Duration
	GasLimit     uint64
	// GasPrice, fee_denom per unit of gas (tx.gas_price), is the least price a transaction pays:
	// it pays its gas limit × max(GasPrice, the chain's minimum gas price read from the node when
	// the RPC is a ChainGasPricer) rounded up, within its fee cap (D9 round-01 #6, I3 item 2).
	// The fee cap is a cap only: at a price of 0 the fee is 0.
	GasPrice  *big.Rat
	Signer    Signer
	RPC       RPC
	Confirmer Confirmer
	Lifecycle LifecycleRecorder
	// Heights reads the chain height before a transaction with a deadline is
	// signed, so one whose window already closed is never broadcast (see
	// deadline.go). Nil: only the chain's code 30 refusal is seen.
	Heights HeightReader
	// RenewBlocks is how far past the current height a transaction whose
	// validity bound passed is signed again; 0 means DefaultRenewBlocks.
	RenewBlocks uint64
	// RebroadcastBlocks is how many blocks a broadcast transaction that is in no block yet is
	// waited for before the same bytes are sent again; 0 means DefaultRebroadcastBlocks. It needs
	// Heights.
	RebroadcastBlocks uint64
	// Sequences is shared by the Broadcasters that may sign as the same account; nil: every
	// transaction takes the sequence the node answers.
	Sequences *AccountSequences
}

type Broadcaster struct {
	cfg BroadcasterConfig

	pendingMu  sync.Mutex
	pending    map[codec.Hash]pendingTx
	pendingSeq uint64
}

func NewBroadcaster(cfg BroadcasterConfig) *Broadcaster {
	if cfg.MaxAttempts <= 0 {
		cfg.MaxAttempts = 3
	}
	if cfg.PollAttempts <= 0 {
		cfg.PollAttempts = 20
	}
	if cfg.PollInterval <= 0 {
		cfg.PollInterval = 100 * time.Millisecond
	}
	return &Broadcaster{cfg: cfg}
}

// Probe performs a read-only account query to verify the broadcaster's node
// dependency. It never signs or broadcasts a transaction.
func (b *Broadcaster) Probe(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if b == nil {
		return fmt.Errorf("tx broadcaster is required")
	}
	if err := b.validateConfig(); err != nil {
		return err
	}
	gasPayer := strings.TrimSpace(b.cfg.GasPayer)
	if gasPayer == "" {
		return fmt.Errorf("gas payer is required")
	}
	account, err := b.cfg.RPC.Account(ctx, gasPayer)
	if err != nil {
		return err
	}
	if !strings.EqualFold(strings.TrimSpace(account.Address), gasPayer) {
		return fmt.Errorf("gas payer account address mismatch")
	}
	return nil
}

func (b *Broadcaster) Submit(ctx context.Context, req Request) (Observation, error) {
	if err := ctx.Err(); err != nil {
		return Observation{}, err
	}
	if b == nil {
		return Observation{}, fmt.Errorf("tx broadcaster is required")
	}
	if err := ValidateRequest(req); err != nil {
		return Observation{}, err
	}
	if err := b.validateConfig(); err != nil {
		return Observation{}, err
	}
	gasPayer := strings.TrimSpace(req.GasPayer)
	if gasPayer == "" {
		gasPayer = strings.TrimSpace(b.cfg.GasPayer)
	}
	if gasPayer == "" {
		return Observation{}, fmt.Errorf("gas payer is required")
	}
	fee := req.FeeCap
	if fee.Denom == "" {
		fee.Denom = b.cfg.FeeDenom
	}
	if err := b.validateFee(fee); err != nil {
		return Observation{}, err
	}
	address, err := b.cfg.Signer.Address(ctx, req.Kind)
	if err != nil {
		return Observation{}, err
	}
	if strings.TrimSpace(address) == "" {
		return Observation{}, fmt.Errorf("signer address is required")
	}
	if !strings.EqualFold(strings.TrimSpace(address), gasPayer) {
		return Observation{}, fmt.Errorf("gas payer must equal the current service signer address")
	}

	payloadDigest := codec.HashWithDomain("TRUEOPEN_TXCLIENT_REQUEST_V1", []byte(req.TaskID), []byte(req.Kind), req.Payload)
	// A transaction of this very message that an earlier Submit broadcast and never saw end is
	// taken up again before anything new is signed.
	// differ: the next signature must not be the previous one again, which the same sequence with
	// the same timeout height would be. The chain's index and the node's mempool know those bytes
	// by how they ended.
	differ := false
	if p, ok := b.pendingFor(payloadDigest); ok {
		if obs, done, err := b.resumePending(ctx, req, payloadDigest, p); done {
			return obs, err
		}
		differ = true
	}
	sequence := uint64(0)
	requestedSequence := req.AccountSequence
	useRequestedSequence := requestedSequence != 0
	var accountNumber uint64
	var lastRejected Observation
	var timeout, seenHeight uint64
	// gasLimit starts at the configured limit and is raised once to the transaction's simulation
	// (sizeGas); later attempts keep it.
	gasLimit, gasSized, unsimulated := b.cfg.GasLimit, false, false
	// feeFloor is the fee a node refused a lower one with (CodeInsufficientFee); 0 before.
	var feeFloor uint64
	// zeroFee: a V1 protocol transaction is first signed with no fee while the chain charges one
	// (ProtocolFeeExempt); a node that refuses it for its fee turns this off for the remaining
	// attempts, which pay gas × price as before.
	zeroFee := ProtocolFeeExempt(req.Kind)
	// The turn covers the account read, the signature and the broadcast, never a wait.
	account := b.cfg.Sequences.of(address)
	turn := &sendTurn{account: account}
	defer turn.give()
	var expected uint64
	sequenceWaits := 0
	// pinned: the attempts sign pinnedAt again (errTxRefused), which release still holds.
	pinned, pinnedAt, release := false, uint64(0), func() {}
	unpin := func() { release(); pinned, release = false, func() {} }
	defer func() { unpin() }()
	for attempt := 0; attempt < b.cfg.MaxAttempts; attempt++ {
		if err := ctx.Err(); err != nil {
			return Observation{}, err
		}
		// Checked before anything is signed: a transaction whose window is
		// closed is dropped, not broadcast to be refused again.
		var err error
		if timeout, err = b.timeoutFor(ctx, req, timeout, seenHeight); err != nil {
			if sequenceWaits > 0 {
				account.giveUp(req, sequenceWaits, err)
			}
			return Observation{}, err
		}
		if differ && b.cfg.Sequences != nil && timeout > 0 {
			timeout--
		}
		differ = false
		if err := turn.take(ctx); err != nil {
			return Observation{}, err
		}
		if sequence == 0 || attempt > 0 {
			// The height is read first: the account is then at least that of this height.
			height := uint64(0)
			if account != nil && b.cfg.Heights != nil {
				height, _ = b.cfg.Heights.CommittedHeight(ctx)
			}
			state, err := b.cfg.RPC.Account(ctx, address)
			if err != nil {
				turn.give()
				if retryableDependencyError(err) && attempt+1 < b.cfg.MaxAttempts {
					if err := waitPoll(ctx, b.cfg.PollInterval); err != nil {
						return Observation{}, err
					}
					continue
				}
				return Observation{}, err
			}
			accountNumber = state.AccountNumber
			if useRequestedSequence {
				sequence = requestedSequence
				useRequestedSequence = false
			} else if pinned && state.Sequence <= pinnedAt {
				sequence = pinnedAt
			} else {
				unpin()
				account.lower(state.Sequence, height)
				var free bool
				refused := expected != 0
				sequence, free = account.next(state.Sequence, expected, height)
				expected = 0
				if !free {
					// The node lost the transaction that has this sequence, or too many are in
					// flight. A lost one is sent again by its own Submit; after a poll the next
					// free sequence is tried, which the node takes once it has the other one back.
					// The message waits until its window closes (timeoutFor), one without a
					// deadline as long as it would wait for its inclusion.
					if sequenceWaits++; req.DeadlineHeight == 0 && sequenceWaits > b.cfg.PollAttempts {
						if lastRejected.RejectReason == "" {
							lastRejected = Observation{TaskID: req.TaskID, Kind: req.Kind, GasPayer: gasPayer, PayloadDigest: payloadDigest, MaterialDigest: req.MaterialDigest}
						}
						lastRejected.RejectReason = strings.TrimSpace("no account sequence became free; " + lastRejected.RejectReason)
						account.giveUp(req, sequenceWaits, errors.New(lastRejected.RejectReason))
						break
					}
					// Neither this wait nor the refusal that led to it is a used attempt: the other
					// Submit sends its transaction again only every few blocks.
					attempt--
					if refused {
						attempt--
					}
					sequence = 0
					turn.give()
					if err := waitPoll(ctx, b.cfg.PollInterval); err != nil {
						return Observation{}, err
					}
					continue
				}
			}
		}
		price := b.gasPrice(ctx, fee.Denom)
		exemptAt := func(gas uint64) bool {
			return zeroFee && price != nil && price.Sign() > 0 && gas <= ProtocolFeeExemptMaxGas
		}
		exempt := exemptAt(gasLimit)
		paid, err := b.feeOrExempt(exempt, fee, gasLimit, feeFloor, price)
		if err != nil {
			return Observation{}, err
		}
		signReq := SignRequest{
			ChainID:         b.cfg.ChainID,
			TaskID:          req.TaskID,
			Kind:            req.Kind,
			Payload:         append([]byte(nil), req.Payload...),
			GasPayer:        gasPayer,
			Fee:             paid,
			FeeGrant:        req.FeeGrant,
			Memo:            req.Memo,
			AccountSequence: sequence,
			AccountNumber:   accountNumber,
			GasLimit:        gasLimit,
			DeadlineHeight:  timeout,
			MaterialDigest:  req.MaterialDigest,
			PayloadDigest:   payloadDigest,
		}
		signed, err := b.cfg.Signer.Sign(ctx, signReq)
		if err == nil && !gasSized {
			gasSized = true
			var sized uint64
			if sized, unsimulated = b.sizeGas(ctx, req, signed, gasLimit); sized != gasLimit {
				gasLimit, signReq.GasLimit = sized, sized
				// The fee follows the gas (gas × price), within the fee cap.
				exempt = exemptAt(gasLimit)
				if paid, err = b.feeOrExempt(exempt, fee, gasLimit, feeFloor, price); err != nil {
					return Observation{}, err
				}
				signReq.Fee = paid
				signed, err = b.cfg.Signer.Sign(ctx, signReq)
			}
		}
		if err != nil {
			if retryableDependencyError(err) && attempt+1 < b.cfg.MaxAttempts {
				turn.give()
				if err := waitPoll(ctx, b.cfg.PollInterval); err != nil {
					return Observation{}, err
				}
				continue
			}
			return Observation{}, err
		}
		result, unanswered, err := b.broadcastSigned(ctx, signed)
		obs := Observation{
			TaskID:          req.TaskID,
			Kind:            req.Kind,
			TxHash:          result.TxHash,
			RejectReason:    result.Log,
			PayloadDigest:   payloadDigest,
			AccountSequence: sequence,
			Fee:             signReq.Fee,
			GasPayer:        gasPayer,
			DeadlineHeight:  timeout,
			MaterialDigest:  req.MaterialDigest,
		}
		if unanswered {
			// The chain may already have this transaction. Unless the node judged these very
			// bytes and refused them, keep them: signing the message again could put it on the
			// chain twice.
			obs.TxHash = cosmosTxHash(signed)
			if err != nil || result.Code == CodeWrongSequence || result.Code == CodeTxInMempoolCache || result.Code == CodeMempoolFull {
				b.rememberPending(payloadDigest, pendingTx{signed: signed, obs: obs, address: address})
			}
			if err == nil && result.Code == CodeTxInMempoolCache {
				result = BroadcastResult{Code: CodeOK, TxHash: obs.TxHash}
			}
			if err == nil && (result.Code == CodeWrongSequence || result.Code == CodeMempoolFull) {
				// This transaction, by now in a block or in the node's mempool, or another one
				// took the sequence; or the node takes nothing right now, which says nothing about
				// this one. Give the index of the block time to appear, then find out.
				held := account.hold(sequence, timeout)
				turn.give()
				if err := waitPoll(ctx, b.cfg.PollInterval); err != nil {
					held()
					return obs, err
				}
				p, _ := b.pendingFor(payloadDigest)
				out, done, err := b.resumePending(ctx, req, payloadDigest, p)
				held()
				if done || err != nil {
					return out, err
				}
				differ = true
				unpin()
			}
		}
		if err != nil {
			if unanswered {
				account.hold(sequence, timeout)() // it may still land
			}
			return Observation{}, err
		}
		switch {
		case result.Code == CodeOK:
			if strings.TrimSpace(obs.TxHash) == "" {
				return Observation{}, fmt.Errorf("BroadcastTx response transaction hash is required")
			}
			obs.Status = LifecycleBroadcast
			if err := b.record(ctx, req, obs, LifecycleBroadcast, 0, ""); err != nil {
				return obs, err
			}
			b.rememberPending(payloadDigest, pendingTx{signed: signed, obs: obs, address: address})
			held := account.hold(sequence, timeout)
			unpin()
			turn.give()
			out, err := b.awaitPending(ctx, req, payloadDigest, obs)
			if errors.Is(err, errTxRefused) {
				pinned, pinnedAt, release = true, sequence, held
				gasSized = false
			} else {
				held()
			}
			if errors.Is(err, errTxDead) {
				seenHeight = max(seenHeight, out.IncludedHeight)
				lastRejected = obs
				lastRejected.RejectReason = err.Error()
				sequence, differ = 0, true
				continue
			}
			return out, err
		case result.Code == CodeMempoolFull:
			// The node takes nothing right now (its mempool is full, or it has just started and
			// has not run a block yet). The sequence is unused.
			lastRejected = obs
			sequence = 0
			turn.give()
			if err := waitPoll(ctx, b.cfg.PollInterval); err != nil {
				return obs, err
			}
			continue
		case retryableBroadcastCode(result.Code):
			lastRejected = obs
			sequence = 0
			if result.Code == CodeWrongSequence {
				expected = expectedSequence(result.Log)
				unpin()
				if account != nil && unsimulated {
					gasSized = false // a simulation checks the sequence too: tried again with the next one
				}
			}
			continue
		case result.Code == CodeInsufficientFee && exempt:
			// The chain did not exempt this zero-fee protocol transaction (this signer does not
			// hold the role, it is past its per-block allowance, the gas is over the exempt cap,
			// or the chain has no exemption). CheckTx refused it, so the sequence is unused: the
			// next attempt pays gas × price, or what the node asked for, within the cap.
			slog.Warn("zero-fee protocol transaction refused for its fee; signing it again with the fee",
				"kind", string(req.Kind), "task_id", req.TaskID, "signer", address, "sequence", sequence, "log", result.Log)
			zeroFee = false
			b.raiseFee(fee, signReq.Fee, result.Log, &feeFloor)
			lastRejected = obs
			continue
		case result.Code == CodeInsufficientFee && b.raiseFee(fee, signReq.Fee, result.Log, &feeFloor):
			// The node's minimum-gas-prices is above tx.gas_price: signed again with the fee it
			// asked for, still within the cap. CheckTx refused it, so the sequence is unused.
			lastRejected = obs
			continue
		case result.Code == CodeTxTimeoutHeight:
			// The chain is past this bound: the same bytes are refused for
			// ever. The next attempt signs a later bound if the window is
			// still open; otherwise the message is dropped. The sequence was
			// not consumed by a CheckTx refusal.
			obs.Rejected, obs.Status = true, LifecycleRejected
			if err := b.record(ctx, req, obs, LifecycleRejected, 0, result.Log); err != nil {
				return obs, err
			}
			seenHeight = max(seenHeight, heightFromTimeoutLog(result.Log), timeout)
			if seenHeight < windowClose(req) || account != nil && windowOpen(req, seenHeight) {
				lastRejected = obs
				continue
			}
			passed := &DeadlinePassedError{TaskID: req.TaskID, Kind: req.Kind, DeadlineHeight: timeout,
				WindowCloseHeight: windowClose(req), Height: seenHeight, TxHash: obs.TxHash}
			if sequenceWaits > 0 {
				account.giveUp(req, sequenceWaits, passed)
			}
			return obs, passed
		default:
			if pinned {
				// Neither signature is taken: the sequence is for the transactions after it.
				account.settle(sequence, 0)
			}
			obs.Rejected = true
			obs.Status = LifecycleRejected
			if err := b.record(ctx, req, obs, LifecycleRejected, 0, result.Log); err != nil {
				return obs, err
			}
			return obs, nil
		}
	}
	if lastRejected.RejectReason == "" {
		lastRejected.RejectReason = "tx broadcast retry attempts exhausted"
	}
	lastRejected.Rejected = true
	lastRejected.Status = LifecycleRejected
	if err := b.record(ctx, req, lastRejected, LifecycleRejected, 0, lastRejected.RejectReason); err != nil {
		return lastRejected, err
	}
	return lastRejected, nil
}

// gasPrice is the price per gas a transaction pays: the larger of tx.gas_price and the chain's
// minimum gas price (ChainGasPricer); nil when neither is above 0.
func (b *Broadcaster) gasPrice(ctx context.Context, denom string) *big.Rat {
	var price *big.Rat
	if configured := b.cfg.GasPrice; configured != nil && configured.Sign() > 0 {
		price = configured
	}
	if pricer, ok := b.cfg.RPC.(ChainGasPricer); ok {
		if chain, known := pricer.ChainGasPrice(ctx, denom); known && chain != nil && chain.Sign() > 0 &&
			(price == nil || chain.Cmp(price) > 0) {
			price = chain
		}
	}
	return price
}

// feeOrExempt is no fee for a V1 protocol transaction the chain may exempt (exempt), otherwise
// feeFor.
func (b *Broadcaster) feeOrExempt(exempt bool, capFee Coin, gasLimit, floor uint64, price *big.Rat) (Coin, error) {
	if exempt {
		return Coin{Denom: capFee.Denom}, nil
	}
	return b.feeFor(capFee, gasLimit, floor, price)
}

// feeFor is the fee a transaction with gasLimit pays: gasLimit × price rounded up, 0 without a
// price; never below floor (the fee a node asked for), never above the cap. The cap is only a
// bound: I3 item 2 found every V1 transaction paying it on a chain whose price is 0.
func (b *Broadcaster) feeFor(capFee Coin, gasLimit, floor uint64, price *big.Rat) (Coin, error) {
	paid := Coin{Denom: capFee.Denom}
	if price != nil && price.Sign() > 0 {
		amount := new(big.Rat).Mul(new(big.Rat).SetUint64(gasLimit), price)
		q, r := new(big.Int).QuoRem(amount.Num(), amount.Denom(), new(big.Int))
		if r.Sign() != 0 {
			q.Add(q, big.NewInt(1))
		}
		if !q.IsUint64() || q.Uint64() > capFee.Amount {
			return Coin{}, fmt.Errorf("fee cap exceeded: %d gas at gas_price %s %s needs %s, cap %d (raise tx.max_fee_amount to at least %d × gas_price)",
				gasLimit, price.FloatString(6), capFee.Denom, q, capFee.Amount, uint64(maxSimulatedGas))
		}
		paid.Amount = q.Uint64()
	}
	paid.Amount = max(paid.Amount, floor)
	if paid.Amount > capFee.Amount {
		return Coin{}, fmt.Errorf("fee cap exceeded: %d > %d %s", paid.Amount, capFee.Amount, capFee.Denom)
	}
	return paid, nil
}

// insufficientFeeRequired matches the SDK's "insufficient fees; got: X required: Y" refusal.
var insufficientFeeRequired = regexp.MustCompile(`required:\s*([0-9A-Za-z/:._,-]+)`)

// raiseFee sets floor to the fee the node asked for in an insufficient-fee refusal when that is
// above what was paid and within the cap, and reports whether it did.
func (b *Broadcaster) raiseFee(capFee, paid Coin, log string, floor *uint64) bool {
	m := insufficientFeeRequired.FindStringSubmatch(log)
	if m == nil {
		return false
	}
	for _, coin := range strings.Split(strings.TrimRight(m[1], ":,"), ",") {
		coin = strings.TrimSpace(coin)
		if !strings.HasSuffix(coin, capFee.Denom) {
			continue
		}
		amount, err := strconv.ParseUint(strings.TrimSuffix(coin, capFee.Denom), 10, 64)
		if err != nil || amount <= paid.Amount || amount > capFee.Amount {
			return false
		}
		*floor = amount
		return true
	}
	return false
}

// sizeGas is the gas the signed transaction calls for when the RPC can simulate it: its simulated
// gas with margin and the kind's reserve. A fixed tx.gas_limit ran Verifier results, panel
// reveals and reference verdicts out of gas (D9 / PC: 250,000 against 251,394), and a chain
// state the limit was not chosen for does the same to any kind. current (tx.gas_limit) is
// returned only when the RPC cannot simulate or the simulation fails: a simulated transaction is
// signed with its simulated gas even below tx.gas_limit, since its fee is that gas × the price.
// The bool reports a failed simulation.
func (b *Broadcaster) sizeGas(ctx context.Context, req Request, signed []byte, current uint64) (uint64, bool) {
	sim, ok := b.cfg.RPC.(GasSimulator)
	if !ok {
		return current, false
	}
	simCtx, cancel := context.WithTimeout(ctx, simulateGasTimeout)
	defer cancel()
	used, err := sim.Simulate(simCtx, signed)
	if err != nil || used == 0 {
		return current, true
	}
	need := (used+requestGasReserve(req))*simulatedGasMarginNum/simulatedGasMarginDen + simulatedGasHeadroom
	return min(need, uint64(maxSimulatedGas)), false
}

// broadcastSigned broadcasts signed, again after a transport failure. The bool reports that an
// attempt ended without an answer, so the node may hold the transaction whatever came after.
func (b *Broadcaster) broadcastSigned(ctx context.Context, signed []byte) (BroadcastResult, bool, error) {
	expectedHash := cosmosTxHash(signed)
	var lastErr error
	for attempt := 0; attempt < b.cfg.MaxAttempts; attempt++ {
		result, err := b.cfg.RPC.BroadcastTx(ctx, signed)
		if err == nil {
			return result, attempt > 0, nil
		}
		if !retryableDependencyError(err) {
			return BroadcastResult{}, attempt > 0 || ctx.Err() != nil, err
		}
		lastErr = err

		// A transport failure can occur after the node accepted the bytes. Query
		// the deterministic TxRaw hash before rebroadcasting the identical tx.
		included, txErr := b.cfg.RPC.Tx(ctx, expectedHash)
		if txErr == nil {
			if !strings.EqualFold(strings.TrimSpace(included.TxHash), expectedHash) {
				return BroadcastResult{}, true, fmt.Errorf("included transaction hash mismatch")
			}
			return BroadcastResult{Code: CodeOK, TxHash: expectedHash}, true, nil
		}
		if !errors.Is(txErr, ErrTxNotFound) && !retryableDependencyError(txErr) {
			return BroadcastResult{}, true, txErr
		}
		if attempt+1 < b.cfg.MaxAttempts {
			if err := waitPoll(ctx, b.cfg.PollInterval); err != nil {
				return BroadcastResult{}, true, err
			}
		}
	}
	return BroadcastResult{}, true, lastErr
}

func (b *Broadcaster) waitForInclusionAndConfirmation(ctx context.Context, req Request, obs Observation, again *rebroadcaster) (Observation, error) {
	var included InclusionResult
	for attempt := 0; attempt < b.cfg.PollAttempts; attempt++ {
		result, err := b.cfg.RPC.Tx(ctx, obs.TxHash)
		if err == nil {
			included = result
			break
		}
		if !errors.Is(err, ErrTxNotFound) && !retryableDependencyError(err) {
			return obs, err
		}
		if errors.Is(err, ErrTxNotFound) {
			if err := again.tick(ctx); err != nil {
				return obs, err
			}
		}
		if err := waitPoll(ctx, b.cfg.PollInterval); err != nil {
			return obs, err
		}
	}
	if included.Height == 0 {
		return obs, fmt.Errorf("%w for %s", ErrInclusionTimeout, obs.TxHash)
	}
	if !strings.EqualFold(strings.TrimSpace(included.TxHash), strings.TrimSpace(obs.TxHash)) {
		return obs, fmt.Errorf("included transaction hash mismatch")
	}
	obs.IncludedHeight = included.Height
	if b.cfg.Sequences != nil && (included.Code == CodeWrongSequence || included.Code == CodeTxTimeoutHeight && windowOpen(req, included.Height)) {
		// In a block, but refused before its messages ran: it had no effect and its sequence is
		// not used. Those after it in the same block are refused for their sequence.
		slog.Warn("transaction is in a block without effect; signing the message again",
			"kind", string(req.Kind), "task_id", req.TaskID, "tx_hash", obs.TxHash, "sequence", obs.AccountSequence, "height", included.Height, "code", included.Code)
		return obs, errTxDead
	}
	if included.Code == CodeTxTimeoutHeight && included.Height >= windowClose(req) {
		obs.Rejected, obs.RejectReason, obs.Status = true, included.Log, LifecycleRejected
		if err := b.record(ctx, req, obs, LifecycleRejected, included.Height, included.Log); err != nil {
			return obs, err
		}
		return obs, &DeadlinePassedError{TaskID: req.TaskID, Kind: req.Kind, DeadlineHeight: obs.DeadlineHeight,
			WindowCloseHeight: windowClose(req), Height: included.Height, TxHash: obs.TxHash}
	}
	if included.Code != CodeOK {
		obs.Rejected = true
		obs.RejectReason = included.Log
		obs.Status = LifecycleRejected
		if err := b.record(ctx, req, obs, LifecycleRejected, included.Height, included.Log); err != nil {
			return obs, err
		}
		return obs, nil
	}
	obs.Status = LifecycleIncluded
	if err := b.record(ctx, req, obs, LifecycleIncluded, included.Height, ""); err != nil {
		return obs, err
	}
	for attempt := 0; attempt < b.cfg.PollAttempts; attempt++ {
		confirmed, err := b.cfg.Confirmer.Confirm(ctx, req, included)
		if err != nil {
			if !retryableDependencyError(err) {
				return obs, err
			}
			confirmed = false
		}
		if confirmed {
			obs.Accepted = true
			obs.Status = LifecycleKeeperConfirmed
			if err := b.record(ctx, req, obs, LifecycleKeeperConfirmed, included.Height, ""); err != nil {
				return obs, err
			}
			return obs, nil
		}
		if err := waitPoll(ctx, b.cfg.PollInterval); err != nil {
			return obs, err
		}
	}
	return obs, fmt.Errorf("%w for %s", ErrConfirmationTimeout, obs.TxHash)
}

func (b *Broadcaster) record(ctx context.Context, req Request, obs Observation, state LifecycleState, height uint64, reason string) error {
	if b.cfg.Lifecycle == nil {
		return nil
	}
	return b.cfg.Lifecycle.RecordTxLifecycle(ctx, LifecycleRecord{TaskID: req.TaskID, Kind: req.Kind, TxHash: obs.TxHash, State: state, Height: height, Reason: reason, PayloadDigest: obs.PayloadDigest, MaterialDigest: req.MaterialDigest})
}

func waitPoll(ctx context.Context, interval time.Duration) error {
	timer := time.NewTimer(interval)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

func (b *Broadcaster) validateConfig() error {
	if strings.TrimSpace(b.cfg.ChainID) == "" {
		return fmt.Errorf("chain id is required")
	}
	if b.cfg.Signer == nil {
		return fmt.Errorf("signer is required")
	}
	if b.cfg.RPC == nil {
		return fmt.Errorf("rpc is required")
	}
	if b.cfg.Confirmer == nil {
		return fmt.Errorf("Keeper confirmer is required")
	}
	if b.cfg.GasLimit == 0 {
		return fmt.Errorf("gas limit is required")
	}
	if strings.TrimSpace(b.cfg.FeeDenom) == "" {
		return fmt.Errorf("fee denom is required")
	}
	if b.cfg.MaxFeeAmount == 0 {
		return fmt.Errorf("max fee amount is required")
	}
	return nil
}

func (b *Broadcaster) validateFee(fee Coin) error {
	if fee.Amount == 0 {
		return fmt.Errorf("fee cap is required")
	}
	if strings.TrimSpace(fee.Denom) == "" {
		return fmt.Errorf("fee denom is required")
	}
	if fee.Denom != b.cfg.FeeDenom {
		return fmt.Errorf("fee denom %q does not match configured denom %q", fee.Denom, b.cfg.FeeDenom)
	}
	if fee.Amount > b.cfg.MaxFeeAmount {
		return fmt.Errorf("fee cap exceeded: %d > %d %s", fee.Amount, b.cfg.MaxFeeAmount, b.cfg.FeeDenom)
	}
	return nil
}

func retryableBroadcastCode(code uint32) bool {
	return code == CodeWrongSequence || code == CodeMempoolRejected
}

func retryableDependencyError(err error) bool {
	return errors.Is(err, ErrRetryableCosmos) || errors.Is(err, signerclient.ErrRetryable) || chainclient.IsRetryable(err)
}
