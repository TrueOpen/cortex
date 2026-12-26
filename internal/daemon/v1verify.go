package daemon

// The daemon side of the V1 Verifier path (off-chain wiring package C): the
// adapters that give internal/v1verify the chain, the holding Task Builder's
// download, this node's service key and its own transactions. Nothing here is
// built unless v1_verify.enabled is set and the chain locks this operator to
// the Verifier role (or the node is a configured reference Verifier).

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"connectrpc.com/connect"
	"github.com/TrueOpen/wire/auditmaterial"
	"github.com/TrueOpen/wire/dispatch"
	"google.golang.org/protobuf/proto"

	"github.com/TrueOpen/cortex/internal/builderclient"
	"github.com/TrueOpen/cortex/internal/chainclient"
	"github.com/TrueOpen/cortex/internal/codec"
	"github.com/TrueOpen/cortex/internal/dispatchwire"
	"github.com/TrueOpen/cortex/internal/nodewire"
	"github.com/TrueOpen/cortex/internal/txclient"
	"github.com/TrueOpen/cortex/internal/v1verify"
	hubv1 "github.com/TrueOpen/cortex/proto/hub/v1"
	nexusv1 "github.com/TrueOpen/cortex/proto/nexus/v1"
	taskv1 "github.com/TrueOpen/cortex/proto/task/v1"
)

// V1VerifyKeeper is the Keeper surface the V1 Verifier path reads.
type V1VerifyKeeper interface {
	CommittedHeight(ctx context.Context) (uint64, error)
	V1AuditMaterial(ctx context.Context, taskID []byte) (*taskv1.V1AuditMaterialViewV1, error)
	V1TaskFacts(ctx context.Context, taskID []byte) (*taskv1.TaskCoreState, *taskv1.InferReceiptState, error)
	TaskBillingAttestation(ctx context.Context, taskID []byte) (*taskv1.QueryTaskBillingAttestationResponse, error)
	V1DrawHeightSeed(ctx context.Context, anchorHeight uint64) (*taskv1.DrawHeightSeedState, error)
	CommittedCurrentServiceKey(ctx context.Context, participantType, operatorAddress string) (chainclient.ServiceKeySnapshot, uint64, error)
	CurrentModelProfile(ctx context.Context, modelID, profileVersion string) (chainclient.CurrentModelProfileSnapshot, error)
	ServiceRoleLock(ctx context.Context, operatorAddress string) (hubv1.ServiceRoleLockV1, error)
	HubParamsSchemaVersion(ctx context.Context) (uint32, error)
}

// V1VerifyChain adapts the Keeper to v1verify.Chain.
type V1VerifyChain struct{ Keeper V1VerifyKeeper }

func (c V1VerifyChain) Height(ctx context.Context) (uint64, error) {
	return c.Keeper.CommittedHeight(ctx)
}

// BlockTimeKeeper is an optional V1VerifyKeeper extension serving committed
// block header timestamps at height (F-4 / 中-4).
type BlockTimeKeeper interface {
	BlockTime(ctx context.Context, height uint64) (time.Time, error)
}

// BlockTime implements v1verify.BlockTimeReader when Keeper supports BlockTime.
func (c V1VerifyChain) BlockTime(ctx context.Context, height uint64) (time.Time, error) {
	bt, ok := c.Keeper.(BlockTimeKeeper)
	if !ok {
		return time.Time{}, errors.New("Keeper client does not serve block header timestamps")
	}
	return bt.BlockTime(ctx, height)
}

// SelectedTaskBuilders implements v1verify.TaskBuilderLister when the Keeper
// client reads a task's Task Builders.
func (c V1VerifyChain) SelectedTaskBuilders(ctx context.Context, taskID [32]byte) ([]string, error) {
	keeper, ok := c.Keeper.(taskBuildersKeeper)
	if !ok {
		return nil, errors.New("the Keeper client does not read a task's Task Builders")
	}
	return keeper.SelectedTaskBuilders(ctx, hex.EncodeToString(taskID[:]))
}

type taskBuildersKeeper interface {
	SelectedTaskBuilders(ctx context.Context, taskID string) ([]string, error)
}

func (c V1VerifyChain) View(ctx context.Context, taskID [32]byte) (*taskv1.V1AuditMaterialViewV1, error) {
	view, err := c.Keeper.V1AuditMaterial(ctx, taskID[:])
	if errors.Is(err, chainclient.ErrNotFound) {
		return nil, v1verify.ErrTaskNotFound
	}
	return view, err
}

func (c V1VerifyChain) Facts(ctx context.Context, taskID [32]byte) (v1verify.Facts, error) {
	core, receipt, err := c.Keeper.V1TaskFacts(ctx, taskID[:])
	if err != nil {
		return v1verify.Facts{}, err
	}
	f := v1verify.Facts{TaskType: core.GetTaskType(), AcceptedTaskHash: core.GetAcceptedTaskHash(),
		AcceptedInputHash: core.GetAcceptedInputHash(), ModelID: core.GetModelId(), ProfileVersion: core.GetProfileVersion(), Receipt: receipt}
	billing, err := c.Keeper.TaskBillingAttestation(ctx, taskID[:])
	switch {
	case err == nil:
		f.Billing = billing
	case errors.Is(err, chainclient.ErrNotFound):
	case errors.Is(err, chainclient.ErrBillingQueryMissing):
		// Only a chain that declares the C6 billing check off may lack the
		// query; anywhere else a missing query would vote PASSED on a
		// suspected billing mismatch (package C round 1, 问题 13).
		if err := c.billingQueryMayBeMissing(ctx); err != nil {
			return v1verify.Facts{}, err
		}
	default:
		return v1verify.Facts{}, fmt.Errorf("billing attestation: %w", err)
	}
	return f, nil
}

// BillingCheckDeclarer reads whether the chain's task params declare the C6
// billing check (chainclient.KeeperABCIClient.BillingCheckDeclared).
type BillingCheckDeclarer interface {
	BillingCheckDeclared(ctx context.Context) (enabled, declared bool, err error)
}

func (c V1VerifyChain) billingQueryMayBeMissing(ctx context.Context) error {
	d, ok := c.Keeper.(BillingCheckDeclarer)
	if !ok {
		return fmt.Errorf("%w: ALARM: the chain serves no billing attestation query and this node cannot read whether the billing check is off", v1verify.ErrLocalFault)
	}
	enabled, declared, err := d.BillingCheckDeclared(ctx)
	switch {
	case err != nil:
		return fmt.Errorf("%w: read the billing check flag: %v", v1verify.ErrLocalFault, err)
	case !declared:
		return fmt.Errorf("%w: ALARM: the chain serves no billing attestation query and its params do not declare the billing check off (%s)",
			v1verify.ErrLocalFault, chainclient.BillingCheckFieldName)
	case enabled:
		return fmt.Errorf("%w: ALARM: the chain declares the billing check on but serves no billing attestation query", v1verify.ErrLocalFault)
	}
	return nil
}

// DrawHeightSeed implements v1verify.SeedReader.
func (c V1VerifyChain) DrawHeightSeed(ctx context.Context, anchorHeight uint64) ([]byte, error) {
	seed, err := c.Keeper.V1DrawHeightSeed(ctx, anchorHeight)
	if err != nil {
		return nil, err
	}
	return seed.GetHeightSeed(), nil
}

// CurrentModelProfile implements v1verify.ProfileReader.
func (c V1VerifyChain) CurrentModelProfile(ctx context.Context, modelID, version string) (chainclient.CurrentModelProfileSnapshot, error) {
	return c.Keeper.CurrentModelProfile(ctx, modelID, version)
}

// serviceNonce is the current CORTEX service key's authorization nonce.
func serviceNonce(ctx context.Context, keeper V1VerifyKeeper, operator string) (uint64, error) {
	snap, _, err := keeper.CommittedCurrentServiceKey(ctx, chainclient.ParticipantTypeCortexNode, operator)
	if err != nil {
		return 0, err
	}
	if snap.OperatorAddress != operator || snap.Status != "ACTIVE" || snap.AuthorizationNonce.Uint64() == 0 {
		return 0, fmt.Errorf("this node's Cortex service key is not active on chain")
	}
	return snap.AuthorizationNonce.Uint64(), nil
}

// V1VerifyIdentity signs with this node's current service key.
type V1VerifyIdentity struct {
	Keeper   V1VerifyKeeper
	Operator string
	Sign     dispatchwire.DigestSigner
}

func (i V1VerifyIdentity) ServiceNonce(ctx context.Context) (uint64, error) {
	return serviceNonce(ctx, i.Keeper, i.Operator)
}

func (i V1VerifyIdentity) SignDigest(ctx context.Context, digest codec.Hash) ([]byte, error) {
	sig, err := i.Sign(ctx, [32]byte(digest))
	if err != nil {
		return nil, err
	}
	if len(sig) != 64 {
		return nil, fmt.Errorf("service signature is %d bytes", len(sig))
	}
	return sig, nil
}

// AuditMaterialDialer dials a Task Builder's AuditMaterialService.
type AuditMaterialDialer interface {
	AuditMaterialClient(ctx context.Context, builder string) (AuditMaterialDownloadClient, error)
}

// AuditMaterialDownloadClient is the download RPC of the service.
type AuditMaterialDownloadClient interface {
	GetAuditDownloadURL(ctx context.Context, req *connect.Request[nexusv1.AuditDownloadRequestV1]) (*connect.Response[nexusv1.AuditDownloadResponseV1], error)
}

type auditMaterialDownloadDialer struct{ b auditMaterialBuilders }

func (d auditMaterialDownloadDialer) AuditMaterialClient(ctx context.Context, builder string) (AuditMaterialDownloadClient, error) {
	return d.b.AuditMaterialClient(ctx, builder)
}

// V1VerifyFetcher asks a Task Builder for the version-pinned download address
// with a request signed by this node's service key, and downloads the
// envelope. It never re-routes on its own: a NOT_HOLDER answer comes back as
// v1verify.NotHolderError for the engine to re-read the chain's holder.
type V1VerifyFetcher struct {
	ChainID  string
	Operator string
	Keeper   V1VerifyKeeper
	Sign     dispatchwire.DigestSigner
	Builders AuditMaterialDialer
	// HTTP downloads the presigned object.
	HTTP     *http.Client
	MaxBytes uint64
	Now      func() time.Time
	// RPCTimeout bounds the GetAuditDownloadURL call (default 20 s); the
	// download itself ends with the caller's context (the seat's deadline).
	RPCTimeout time.Duration
	// DownloadHosts limits the presigned URL to these hosts (a host or a
	// ".suffix"); empty: any public host, and private, loopback and
	// link-local addresses only when AllowPrivateHosts (a dev stack).
	DownloadHosts     []string
	AllowPrivateHosts bool
}

var (
	notHolderPattern = regexp.MustCompile(`NOT_HOLDER: the locked material is held by Task Builder (\S+)`)
	notHolderCode    = regexp.MustCompile(`NOT_HOLDER`)
)

// Fetch implements v1verify.Fetcher.
func (f V1VerifyFetcher) Fetch(ctx context.Context, holder string, taskID [32]byte) (v1verify.Download, error) {
	nonce, err := serviceNonce(ctx, f.Keeper, f.Operator)
	if err != nil {
		return v1verify.Download{}, fmt.Errorf("%w: service key nonce: %v", v1verify.ErrLocalFault, err)
	}
	now := time.Now
	if f.Now != nil {
		now = f.Now
	}
	req := &nexusv1.AuditDownloadRequestV1{SchemaVersion: 1, ChainId: f.ChainID, TaskId: append([]byte(nil), taskID[:]...),
		VerifierOperatorAddress: f.Operator, VerifyRound: nodewire.V1PanelVerifyRound, IssuedUnixMs: uint64(now().UnixMilli()),
		ServiceAuthorizationNonce: nonce}
	digest, err := dispatchwire.Digest(req)
	if err != nil {
		return v1verify.Download{}, fmt.Errorf("%w: %v", v1verify.ErrLocalFault, err)
	}
	sig, err := f.Sign(ctx, digest)
	if err != nil {
		return v1verify.Download{}, fmt.Errorf("%w: sign the download request: %v", v1verify.ErrLocalFault, err)
	}
	if len(sig) != dispatch.SignatureSize {
		return v1verify.Download{}, fmt.Errorf("%w: download request signature is %d bytes", v1verify.ErrLocalFault, len(sig))
	}
	req.ServiceSignature = sig
	client, err := f.Builders.AuditMaterialClient(ctx, holder)
	if err != nil {
		// Resolving the holder's ingress from the chain and building the
		// client are this node's steps.
		return v1verify.Download{}, fmt.Errorf("%w: resolve holder %s: %v", v1verify.ErrLocalFault, holder, err)
	}
	rpcTimeout := f.RPCTimeout
	if rpcTimeout <= 0 {
		rpcTimeout = 20 * time.Second
	}
	rpcCtx, rpcCancel := context.WithTimeout(ctx, rpcTimeout)
	resp, err := client.GetAuditDownloadURL(rpcCtx, connect.NewRequest(req))
	rpcCancel()
	if err != nil {
		if m := notHolderPattern.FindStringSubmatch(err.Error()); m != nil || connect.CodeOf(err) == connect.CodeFailedPrecondition && notHolderCode.MatchString(err.Error()) {
			named := ""
			if m != nil {
				named = m[1]
			}
			return v1verify.Download{}, &v1verify.NotHolderError{Asked: holder, Holder: named}
		}
		return v1verify.Download{}, fmt.Errorf("GetAuditDownloadURL from %s: %w", holder, err)
	}
	m := resp.Msg
	if m.GetLockedVersionId() == "" || m.GetGetUrl() == "" {
		return v1verify.Download{}, fmt.Errorf("holder %s answered without a version-pinned address", holder)
	}
	key, err := auditmaterial.KeyFromBytes(m.GetAuditKey())
	if err != nil {
		return v1verify.Download{}, fmt.Errorf("holder %s audit key: %w", holder, err)
	}
	limit := f.MaxBytes
	if limit == 0 || limit > auditmaterial.MaxEnvelopeBytes {
		limit = auditmaterial.MaxEnvelopeBytes
	}
	if m.GetBundleSizeBytes() > limit {
		key.Zero()
		if limit < auditmaterial.MaxEnvelopeBytes && m.GetBundleSizeBytes() <= auditmaterial.MaxEnvelopeBytes {
			// Within the protocol's limit, above this node's own.
			return v1verify.Download{}, fmt.Errorf("%w: holder %s announces a %d-byte envelope, above this node's max_bundle_bytes %d",
				v1verify.ErrLocalFault, holder, m.GetBundleSizeBytes(), limit)
		}
		return v1verify.Download{}, fmt.Errorf("holder %s announces a %d-byte envelope, above %d", holder, m.GetBundleSizeBytes(), limit)
	}
	if err := f.checkDownloadHost(m.GetGetUrl()); err != nil {
		key.Zero()
		return v1verify.Download{}, fmt.Errorf("holder %s: %w", holder, err)
	}
	httpClient := f.HTTP
	if httpClient == nil {
		// No overall timeout: the caller's context ends the attempt at the
		// seat's deadline less the report margin.
		httpClient = &http.Client{}
	}
	body, err := f.readEnvelope(ctx, httpClient, m.GetGetUrl(), m.GetDcId(), limit)
	if err != nil {
		key.Zero()
		return v1verify.Download{}, err
	}
	return v1verify.Download{Envelope: body, Key: key}, nil
}

// Drain bounds of readEnvelope: once the attempt ends, a read that still
// makes progress may run on for at most V1DownloadDrainMax, and stops after
// V1DownloadDrainIdle without a byte.
var (
	V1DownloadDrainIdle = time.Second
	V1DownloadDrainMax  = 10 * time.Second
	// V1DownloadStall ends a download that brought no byte for this long, so
	// that a Task Builder that hangs does not keep the seat from reporting.
	V1DownloadStall = 60 * time.Second
)

// readEnvelope downloads the presigned object. The holder takes its TCP
// stack's acknowledgement of every byte as proof of delivery (package B
// nexus N6), so this node must never give up on bytes that already reached
// its own socket: the request is not bound to the attempt's end. When the
// attempt ends the read drains -- it keeps going while bytes still arrive --
// and is cut only after V1DownloadDrainIdle without one (the holder
// stopped sending: no proof of full delivery exists) or V1DownloadDrainMax.
// Before that it is cut only after V1DownloadStall without a byte (no proof of
// full delivery exists then either). A node shutdown (ctx's parent) is handled by the caller, which reports
// nothing then.
func (f V1VerifyFetcher) readEnvelope(ctx context.Context, client *http.Client, url, dc string, limit uint64) ([]byte, error) {
	reqCtx, cancelReq := context.WithCancel(context.WithoutCancel(ctx))
	defer cancelReq()
	var progress atomic.Int64
	type result struct {
		body []byte
		err  error
	}
	done := make(chan result, 1)
	go func() {
		get, err := http.NewRequestWithContext(reqCtx, http.MethodGet, url, nil)
		if err != nil {
			done <- result{err: err}
			return
		}
		res, err := client.Do(get)
		if err != nil {
			done <- result{err: fmt.Errorf("download from %s: %w", dc, err)}
			return
		}
		defer res.Body.Close()
		if res.StatusCode != http.StatusOK {
			done <- result{err: fmt.Errorf("download from %s: HTTP %d", dc, res.StatusCode)}
			return
		}
		var buf bytes.Buffer
		chunk := make([]byte, 256<<10)
		r := io.LimitReader(res.Body, int64(limit)+1)
		for {
			n, rerr := r.Read(chunk)
			if n > 0 {
				buf.Write(chunk[:n])
				progress.Add(int64(n))
			}
			if rerr == io.EOF {
				break
			}
			if rerr != nil {
				done <- result{err: fmt.Errorf("download from %s: %w", dc, rerr)}
				return
			}
		}
		if uint64(buf.Len()) > limit {
			done <- result{err: fmt.Errorf("download from %s exceeds %d bytes", dc, limit)}
			return
		}
		done <- result{body: buf.Bytes()}
	}()
	stall := time.NewTicker(V1DownloadStall)
	defer stall.Stop()
	for last := int64(-1); ctx.Err() == nil; {
		select {
		case r := <-done:
			return r.body, r.err
		case <-ctx.Done():
		case <-stall.C:
			now := progress.Load()
			if now == last {
				cancelReq()
				r := <-done
				if r.err == nil {
					return r.body, nil
				}
				return nil, fmt.Errorf("download from %s brought no byte for %s (%d bytes read)", dc, V1DownloadStall, now)
			}
			last = now
		}
	}
	// The attempt ended: drain while bytes still arrive.
	deadline := time.NewTimer(V1DownloadDrainMax)
	defer deadline.Stop()
	tick := time.NewTicker(V1DownloadDrainIdle)
	defer tick.Stop()
	last := progress.Load()
	for {
		select {
		case r := <-done:
			return r.body, r.err
		case <-deadline.C:
			cancelReq()
			r := <-done
			if r.err == nil {
				return r.body, nil
			}
			return nil, fmt.Errorf("download from %s still running %s after the attempt ended: %w", dc, V1DownloadDrainMax, ctx.Err())
		case <-tick.C:
			now := progress.Load()
			if now == last {
				cancelReq()
				r := <-done
				if r.err == nil {
					return r.body, nil
				}
				return nil, fmt.Errorf("download from %s stalled (%d bytes read) when the attempt ended: %w", dc, now, ctx.Err())
			}
			last = now
		}
	}
}

// checkDownloadHost refuses a presigned address outside the allowed hosts
// (round 1, 问题 19): the holder names the address, so an address that would
// make this node probe its own network is the holder's fault.
func (f V1VerifyFetcher) checkDownloadHost(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || (u.Scheme != "https" && u.Scheme != "http") {
		return fmt.Errorf("the download address is not an http(s) URL")
	}
	host := strings.ToLower(u.Hostname())
	if len(f.DownloadHosts) > 0 {
		for _, allowed := range f.DownloadHosts {
			allowed = strings.ToLower(strings.TrimSpace(allowed))
			if allowed == "" {
				continue
			}
			if host == allowed || (strings.HasPrefix(allowed, ".") && strings.HasSuffix(host, allowed)) {
				return nil
			}
		}
		return fmt.Errorf("the download host %q is not one of v1_verify.download_hosts", host)
	}
	if f.AllowPrivateHosts {
		return nil
	}
	if host == "localhost" || strings.HasSuffix(host, ".localhost") {
		return fmt.Errorf("the download host %q is local", host)
	}
	if ip := net.ParseIP(host); ip != nil && (ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsUnspecified()) {
		return fmt.Errorf("the download host %s is a private, loopback or link-local address", host)
	}
	return nil
}

// V1VerifyTx submits this node's own V1 transactions: commit, reveal and
// report under the current service address (never relayed by a Task
// Builder), the reference verdict under the reference operator key.
type V1VerifyTx struct {
	Runtime *Runtime
	// Reference / ReferenceAddress sign MsgSubmitReferenceVerdict; nil when
	// this node is not a reference Verifier.
	Reference        txclient.Client
	ReferenceAddress string
	// WorkloadSerial / ReferenceSerial serialise the transactions of each
	// signer: Submit waits for inclusion, so one at a time keeps the
	// account sequence in order (round 1, 问题 11). nil: no serialisation.
	WorkloadSerial, ReferenceSerial *sync.Mutex
}

// referenceSerial is the lock of the reference verdicts' signer: the
// workload's own when the reference operator signs as the current service
// address too (one account, one sequence: two locks let a verdict and a seat
// transaction race for the same sequence, I5 item 2), ReferenceSerial
// otherwise.
func (t V1VerifyTx) referenceSerial() *sync.Mutex {
	if t.Runtime != nil {
		if _, addr := t.Runtime.WorkloadSubmitter(); addr != "" && addr == t.ReferenceAddress && t.WorkloadSerial != nil {
			return t.WorkloadSerial
		}
	}
	return t.ReferenceSerial
}

func lockSerial(m *sync.Mutex) func() {
	if m == nil {
		return func() {}
	}
	m.Lock()
	return m.Unlock
}

// feeCap is the per-transaction fee ceiling (tx.max_fee_amount): the
// broadcaster refuses a request without one.
func (t V1VerifyTx) feeCap() txclient.Coin { return t.Runtime.TxFeeCap() }

func (t V1VerifyTx) workload() (txclient.Client, string, error) {
	tx, addr := t.Runtime.WorkloadSubmitter()
	if tx == nil || addr == "" {
		return nil, "", builderclient.Retryable(errors.New("workload is not active: no service address to submit as"))
	}
	return tx, addr, nil
}

func outcome(obs txclient.Observation) v1verify.TxOutcome {
	return v1verify.TxOutcome{Accepted: obs.Accepted && !obs.Rejected, Reason: obs.RejectReason}
}

func hex32(b []byte) txclient.ProtoBytes32 { return txclient.ProtoBytes32(hex.EncodeToString(b)) }

// SubmitCommit implements v1verify.Tx.
func (t V1VerifyTx) SubmitCommit(ctx context.Context, c nodewire.VerifyCommitV1, deadline uint64) (v1verify.TxOutcome, error) {
	tx, addr, err := t.workload()
	if err != nil {
		return v1verify.TxOutcome{}, err
	}
	payload, err := txclient.MarshalMessage(txclient.MsgSubmitVerifyCommit, txclient.SubmitVerifyCommitMessage{
		Commit: txclient.VerifyCommitMessage{SchemaVersion: txclient.ProtoUint32(c.SchemaVersion), ChainID: c.ChainID, TaskID: hex32(c.TaskID),
			VerifyRound: txclient.ProtoUint32(c.VerifyRound), VerifierOperatorAddress: c.VerifierOperatorAddress,
			ServiceAuthorizationNonce: txclient.ProtoUint64(c.ServiceAuthorizationNonce), CommitHash: hex32(c.CommitHash),
			ExpiryHeight: txclient.ProtoUint64(c.ExpiryHeight), ServiceSignature: txclient.ProtoBytes(hex.EncodeToString(c.ServiceSignature))},
		SubmitterAddress: addr,
	})
	if err != nil {
		return v1verify.TxOutcome{}, err
	}
	unlock := lockSerial(t.WorkloadSerial)
	obs, err := tx.Submit(ctx, txclient.Request{TaskID: hex.EncodeToString(c.TaskID), Kind: txclient.MsgSubmitVerifyCommit, Payload: payload,
		DeadlineHeight: deadline, FeeCap: t.feeCap(), MaterialDigest: codec.HashWithDomain("TRUEOPEN_V1_PANEL_COMMIT_SELF_SUBMIT_V1", c.CommitHash),
		V1Panel: true})
	unlock()
	if err != nil {
		return v1verify.TxOutcome{}, err
	}
	return outcome(obs), nil
}

func summaryMessage(m nodewire.MetricSummaryV1) txclient.MetricSummaryMessage {
	out := txclient.MetricSummaryMessage{FiniteCount: txclient.ProtoUint32(m.FiniteCount), MissingComparedCount: txclient.ProtoUint32(m.MissingComparedCount),
		MeanAbsLogprobDiffFP1e6: txclient.ProtoUint32(m.MeanAbsLogprobDiffFP1e6), AbsLogprobDiffP95FP1e6: txclient.ProtoUint32(m.AbsLogprobDiffP95FP1e6),
		AbsLogprobDiffP99FP1e6: txclient.ProtoUint32(m.AbsLogprobDiffP99FP1e6), RankDeltaNonzeroRateFP1e6: txclient.ProtoUint32(m.RankDeltaNonzeroRateFP1e6),
		ComparedTopkCount: txclient.ProtoUint32(m.ComparedTopkCount), ComparedRankCount: txclient.ProtoUint32(m.ComparedRankCount)}
	if m.TopkJaccardMeanFP1e6.Present {
		v := txclient.ProtoUint32(m.TopkJaccardMeanFP1e6.Value)
		out.TopkJaccardMeanFP1e6 = &v
	}
	if m.UnionJSP99FP1e6.Present {
		v := txclient.ProtoUint32(m.UnionJSP99FP1e6.Value)
		out.UnionJSP99FP1e6 = &v
	}
	return out
}

// BillingVerdictName is the ProtoJSON name of a billing verdict.
func BillingVerdictName(v uint32) string {
	return taskv1.BillingCheckVerdictV1(v).String()
}

// SubmitResult implements v1verify.Tx.
func (t V1VerifyTx) SubmitResult(ctx context.Context, r nodewire.ResultReceiptV3, deadline uint64) (v1verify.TxOutcome, error) {
	tx, addr, err := t.workload()
	if err != nil {
		return v1verify.TxOutcome{}, err
	}
	msg := txclient.ResultReceiptMessage{SchemaVersion: txclient.ProtoUint32(r.SchemaVersion), ChainID: r.ChainID, TaskID: hex32(r.TaskID),
		VerifyRound: txclient.ProtoUint32(r.VerifyRound), VerifierOperatorAddress: r.VerifierOperatorAddress,
		ServiceAuthorizationNonce: txclient.ProtoUint64(r.ServiceAuthorizationNonce), GenerationParamsDigest: hex32(r.GenerationParamsDigest),
		MetricRoot: hex32(r.MetricRoot), MetricSummary: summaryMessage(r.MetricSummary), AggregateProofHash: hex32(r.AggregateProofHash),
		VerifierEvidenceBundleHash: hex32(r.VerifierEvidenceBundleHash), VerifierEvidenceManifestSizeBytes: txclient.ProtoUint64(r.VerifierEvidenceManifestSizeBytes),
		Salt: hex32(r.Salt), ExpiryHeight: txclient.ProtoUint64(r.ExpiryHeight), ServiceSignature: txclient.ProtoBytes(hex.EncodeToString(r.ServiceSignature)),
		VerifierValueRoot: hex32(r.VerifierValueRoot), MetricLeafCount: txclient.ProtoUint32(r.MetricLeafCount),
		VerifierEvidenceKeyCommitment: hex32(r.VerifierEvidenceKeyCommitment),
		BillingCheckVerdict:           BillingVerdictName(r.BillingCheckVerdict), VerifiedBillingUnits: txclient.ProtoUint64(r.VerifiedBillingUnits)}
	if len(r.V1PrimaryMetrics) > 0 || r.V1IsolatedPositionBreach {
		pv := &txclient.ProofVerdictResultMessage{IsolatedPositionBreach: r.V1IsolatedPositionBreach}
		for _, v := range r.V1PrimaryMetrics {
			pv.PrimaryMetricsFP1e6 = append(pv.PrimaryMetricsFP1e6, txclient.ProtoUint32(v))
		}
		msg.ProofVerdict = pv
	}
	payload, err := txclient.MarshalMessage(txclient.MsgSubmitVerifyResult, txclient.SubmitVerifyResultMessage{Receipt: msg, SubmitterAddress: addr})
	if err != nil {
		return v1verify.TxOutcome{}, err
	}
	unlock := lockSerial(t.WorkloadSerial)
	obs, err := tx.Submit(ctx, txclient.Request{TaskID: hex.EncodeToString(r.TaskID), Kind: txclient.MsgSubmitVerifyResult, Payload: payload,
		DeadlineHeight: deadline, FeeCap: t.feeCap(), MaterialDigest: codec.HashWithDomain("TRUEOPEN_V1_PANEL_REVEAL_SELF_SUBMIT_V1", r.VerifierValueRoot)})
	unlock()
	if err != nil {
		return v1verify.TxOutcome{}, err
	}
	return outcome(obs), nil
}

// SubmitReport implements v1verify.Tx: a V1 MsgReportDataUnavailable (round 1,
// no bitmap, evidence_kind UNSPECIFIED, a reason) under the service address.
func (t V1VerifyTx) SubmitReport(ctx context.Context, taskID [32]byte, reason uint32, deadline uint64) (v1verify.TxOutcome, error) {
	tx, addr, err := t.workload()
	if err != nil {
		return v1verify.TxOutcome{}, err
	}
	name := txclient.DataUnavailableReasonBuilderUnavailable
	if reason == v1verify.ReasonWorkerEvidenceInvalid {
		name = txclient.DataUnavailableReasonWorkerEvidenceInvalid
	}
	payload, err := txclient.MarshalMessage(txclient.MsgReportDataUnavailable, txclient.ReportDataUnavailableMessage{
		TaskID: hex32(taskID[:]), VerifyRound: 1, SubmitterAddress: addr, EvidenceKind: txclient.EvidenceKindUnspecified, Reason: name})
	if err != nil {
		return v1verify.TxOutcome{}, err
	}
	unlock := lockSerial(t.WorkloadSerial)
	obs, err := tx.Submit(ctx, txclient.Request{TaskID: hex.EncodeToString(taskID[:]), Kind: txclient.MsgReportDataUnavailable, Payload: payload,
		DeadlineHeight: deadline, FeeCap: t.feeCap(), MaterialDigest: codec.HashWithDomain("TRUEOPEN_V1_MATERIAL_REPORT_V1", append(taskID[:], byte(reason)))})
	unlock()
	if err != nil {
		return v1verify.TxOutcome{}, err
	}
	return outcome(obs), nil
}

// SubmitReferenceVerdict implements v1verify.Tx.
func (t V1VerifyTx) SubmitReferenceVerdict(ctx context.Context, msg *taskv1.MsgSubmitReferenceVerdict, deadline uint64, open v1verify.ReferenceStillOpen) (v1verify.TxOutcome, error) {
	if t.Reference == nil || t.ReferenceAddress == "" {
		return v1verify.TxOutcome{}, fmt.Errorf("this node has no reference operator key: it cannot submit a reference verdict")
	}
	m := proto.Clone(msg).(*taskv1.MsgSubmitReferenceVerdict)
	m.ReferenceOperator = t.ReferenceAddress
	payload, err := txclient.MarshalDispatchMessage(txclient.MsgSubmitReferenceVerdict, m)
	if err != nil {
		return v1verify.TxOutcome{}, err
	}
	unlock := lockSerial(t.referenceSerial())
	if open != nil {
		// I5 item 2: the last check, under the signer's lock, right before
		// signing (the verdict may have waited for this node's other
		// transactions).
		if ok, err := open(ctx); err != nil || !ok {
			unlock()
			return v1verify.TxOutcome{Skipped: true}, err
		}
	}
	obs, err := t.Reference.Submit(ctx, txclient.Request{TaskID: hex.EncodeToString(m.GetTaskId()), Kind: txclient.MsgSubmitReferenceVerdict,
		Payload: payload, DeadlineHeight: deadline, FeeCap: t.feeCap(), MaterialDigest: codec.HashWithDomain("TRUEOPEN_V1_REFERENCE_VERDICT_V1", payload)})
	unlock()
	if err != nil {
		return v1verify.TxOutcome{}, err
	}
	return outcome(obs), nil
}

// TxFeeCap is the fee ceiling of this node's own transactions.
func (r *Runtime) TxFeeCap() txclient.Coin {
	if r == nil {
		return txclient.Coin{}
	}
	return txclient.Coin{Amount: r.cfg.Tx.MaxFeeAmount, Denom: r.cfg.Tx.FeeDenom}
}

// OperatorTxClient builds a transaction client that signs with keyRef of
// signingClient as address (the reference Verifier's operator key).
func (r *Runtime) OperatorTxClient(signingClient txclient.CosmosSigningClient, keyRef, address string) (txclient.Client, error) {
	if r == nil || r.operatorBroadcaster == nil {
		return nil, fmt.Errorf("this node cannot broadcast transactions (tx.enabled and a Keeper client are required)")
	}
	s := txclient.NewCosmosSigner(txclient.CosmosSignerConfig{Client: signingClient, KeyRef: keyRef, SignerAddress: address})
	return r.operatorBroadcaster(s, address), nil
}

// SetV1VerifyObserver registers the V1 Verifier path's event handler.
func (r *Runtime) SetV1VerifyObserver(fn func(context.Context, chainclient.KeeperEvent) error) {
	if r == nil || r.v1VerifyObserver == nil || fn == nil {
		return
	}
	r.v1VerifyObserver.fn.Store(&fn)
}

// V1VerifyRoleAllowed decides whether this node may run the V1 Verifier
// path: the chain locks the operator to the Verifier role, or the node is a
// configured reference Verifier. A Worker-locked or unlocked node never
// starts it (plan 包 C: no V1 verifier goroutine on a Worker node).
func V1VerifyRoleAllowed(ctx context.Context, keeper V1VerifyKeeper, operator string, reference bool) (bool, string, error) {
	// The V1 path needs the V1 Hub params (schema 3: role lock, Verifier
	// pause and capacity); an older chain has no V1 panels.
	schema, err := keeper.HubParamsSchemaVersion(ctx)
	if err != nil {
		return false, "", err
	}
	if schema < chainclient.HubParamsSchemaVersionV1 {
		return false, fmt.Sprintf("hub params schema %d (the V1 path needs %d)", schema, chainclient.HubParamsSchemaVersionV1), nil
	}
	role, err := keeper.ServiceRoleLock(ctx, operator)
	if err != nil {
		return false, "", err
	}
	switch {
	case role == hubv1.ServiceRoleLockV1_SERVICE_ROLE_LOCK_V1_VERIFIER:
		return true, role.String(), nil
	case reference && role != hubv1.ServiceRoleLockV1_SERVICE_ROLE_LOCK_V1_WORKER:
		return true, "reference:" + role.String(), nil
	}
	return false, role.String(), nil
}

// WatchV1VerifyRole re-reads the role lock at every new block (polled every
// `every`) and returns the role once this node may no longer run the V1
// Verifier path (LEAD_DECISIONS 第 4 条: a role switched away from VERIFIER stops
// the path at the next block, not at the next restart). A read error keeps the
// path running (the chain, not a failed read, decides). It returns "" when ctx
// ends.
func WatchV1VerifyRole(ctx context.Context, keeper V1VerifyKeeper, operator string, reference bool, every time.Duration) string {
	if every <= 0 {
		every = 500 * time.Millisecond
	}
	ticker := time.NewTicker(every)
	defer ticker.Stop()
	last := uint64(0)
	for {
		select {
		case <-ctx.Done():
			return ""
		case <-ticker.C:
		}
		h, err := keeper.CommittedHeight(ctx)
		if err != nil || h == last {
			continue
		}
		last = h
		allowed, role, err := V1VerifyRoleAllowed(ctx, keeper, operator, reference)
		if err == nil && !allowed {
			return role
		}
	}
}

// NewV1VerifyFetcher builds the fetcher over this runtime's Builder
// endpoints and pinned TLS.
func NewV1VerifyFetcher(rt *Runtime, keeper V1VerifyKeeper, chainID, operator string, transport builderclient.TaskDataTransport, maxBytes uint64) (V1VerifyFetcher, error) {
	if rt == nil || rt.BuilderEndpoints == nil {
		return V1VerifyFetcher{}, fmt.Errorf("the V1 Verifier path needs the Builder endpoint resolver")
	}
	return V1VerifyFetcher{ChainID: chainID, Operator: operator, Keeper: keeper, Sign: rt.DispatchSigner(),
		Builders: auditMaterialDownloadDialer{b: auditMaterialBuilders{endpoints: rt.BuilderEndpoints, transport: transport,
			http: builderclient.NewLoraStoreHTTPClient()}},
		HTTP: &http.Client{Timeout: 5 * time.Minute}, MaxBytes: maxBytes}, nil
}

// KeeperCursorHeight is the Keeper event poller's processed height (the V1
// engine alarms when it lags the chain).
func (r *Runtime) KeeperCursorHeight(context.Context) (uint64, error) {
	progress, known := r.chainProgressSnapshot()
	if !known {
		return 0, fmt.Errorf("the Keeper poller has not run yet")
	}
	return progress.CursorHeight, nil
}

// BalanceReader reads a bank balance (chainclient.KeeperABCIClient.Balance).
type BalanceReader interface {
	Balance(ctx context.Context, address, denom string) (*big.Int, error)
}

// V1VerifyLowBalanceTxs is how many transactions at the fee cap the service
// address must be able to pay before the balance alarm fires.
const V1VerifyLowBalanceTxs = 20

// V1VerifyLowBalance reports whether the current service address holds less
// than V1VerifyLowBalanceTxs fee caps (round 1, 问题 21): a Verifier that
// cannot pay misses its commits and reveals.
func V1VerifyLowBalance(rt *Runtime, bank BalanceReader) func(ctx context.Context) (string, bool, error) {
	return func(ctx context.Context) (string, bool, error) {
		_, addr := rt.WorkloadSubmitter()
		feeCap := rt.TxFeeCap()
		if addr == "" || feeCap.Denom == "" || feeCap.Amount == 0 {
			return "", false, nil
		}
		have, err := bank.Balance(ctx, addr, feeCap.Denom)
		if err != nil {
			return "", false, err
		}
		need := new(big.Int).Mul(new(big.Int).SetUint64(feeCap.Amount), big.NewInt(V1VerifyLowBalanceTxs))
		return fmt.Sprintf("%s%s at %s (alarm below %s%s)", have, feeCap.Denom, addr, need, feeCap.Denom), have.Cmp(need) < 0, nil
	}
}

// V1TaskLister lists the V1 tasks the chain names a verifier for
// (chainclient.KeeperABCIClient.V1VerifierTasks, CHAINFIX1 G2).
type V1TaskLister interface {
	V1VerifierTasks(ctx context.Context, verifier string) ([]*taskv1.V1VerifierTaskEntryV1, bool, error)
}

// V1VoteReader reads a seat's vote row (CHAINFIX1 G3).
type V1VoteReader interface {
	V1PanelVote(ctx context.Context, taskID []byte, verifier string) (*taskv1.V1PanelVoteState, bool, error)
}

// V1BillingInputsReader reads a task's billed input tokens and W (CHAINFIX1
// G5, G6).
type V1BillingInputsReader interface {
	V1TaskBillingInputs(ctx context.Context, taskID []byte) (*taskv1.QueryV1TaskBillingInputsResponse, error)
}

var (
	_ v1verify.SeatLister       = V1VerifyChain{}
	_ v1verify.SeatCommitReader = V1VerifyChain{}
)

// InFlightSeats implements v1verify.SeatLister; a Keeper client without the
// query lists nothing.
func (c V1VerifyChain) InFlightSeats(ctx context.Context, verifier string) ([]v1verify.SeatRef, bool, error) {
	l, ok := c.Keeper.(V1TaskLister)
	if !ok {
		return nil, false, nil
	}
	tasks, truncated, err := l.V1VerifierTasks(ctx, verifier)
	if err != nil {
		return nil, false, err
	}
	out := make([]v1verify.SeatRef, 0, len(tasks))
	for _, t := range tasks {
		if len(t.GetTaskId()) != 32 {
			continue
		}
		out = append(out, v1verify.SeatRef{TaskID: hex.EncodeToString(t.GetTaskId()), Reference: t.GetIsReference(),
			Standing: !t.GetSeated() && !t.GetIsReference()})
	}
	return out, truncated, nil
}

// SeatCommit implements v1verify.SeatCommitReader: the commit the chain
// holds on this seat's vote row; a Keeper client without the query reads
// none.
func (c V1VerifyChain) SeatCommit(ctx context.Context, taskID [32]byte, verifier string) ([]byte, bool, error) {
	r, ok := c.Keeper.(V1VoteReader)
	if !ok {
		return nil, false, nil
	}
	vote, found, err := r.V1PanelVote(ctx, taskID[:], verifier)
	if err != nil || !found || len(vote.GetCommitHash()) != 32 {
		return nil, false, err
	}
	return bytes.Clone(vote.GetCommitHash()), true, nil
}

// BilledInputTokens is the order's attested input token count when the
// chain recorded one.
func (c V1VerifyChain) BilledInputTokens(ctx context.Context, taskID [32]byte) (uint64, bool, error) {
	r, ok := c.Keeper.(V1BillingInputsReader)
	if !ok {
		return 0, false, nil
	}
	in, err := r.V1TaskBillingInputs(ctx, taskID[:])
	if err != nil {
		return 0, false, err
	}
	return in.GetInputTokenCount(), in.GetInputTokenCountKnown(), nil
}

// WorkUnits is the order's W.
func (c V1VerifyChain) WorkUnits(ctx context.Context, taskID [32]byte) (uint64, error) {
	r, ok := c.Keeper.(V1BillingInputsReader)
	if !ok {
		return 0, errors.New("this Keeper client cannot read the order's W")
	}
	in, err := r.V1TaskBillingInputs(ctx, taskID[:])
	if err != nil {
		return 0, err
	}
	if in.GetWorkUnits() == 0 {
		return 0, errors.New("the chain states no W for the task")
	}
	return in.GetWorkUnits(), nil
}

// ServesWorkUnits reports whether this Keeper client reads the order's W.
func (c V1VerifyChain) ServesWorkUnits() bool {
	_, ok := c.Keeper.(V1BillingInputsReader)
	return ok
}

// V1WithdrawSupport sends MsgWithdrawModelSupport under this node's service
// address (CHAINFIX1 K): a V1 Verifier withdraws support for a model it
// cannot judge (package C round 3 R1). The chain takes it from the operator
// or its current Cortex service address; a withdrawal already applied is a
// no-op.
func V1WithdrawSupport(rt *Runtime, operator string) func(ctx context.Context, modelID string) error {
	return func(ctx context.Context, modelID string) error {
		tx, addr := rt.WorkloadSubmitter()
		if tx == nil || addr == "" {
			return builderclient.Retryable(errors.New("workload is not active: no service address to submit as"))
		}
		model, err := hex.DecodeString(modelID)
		if err != nil || len(model) != 32 {
			return fmt.Errorf("model id %q is not 32-byte hex", modelID)
		}
		payload, err := txclient.MarshalDispatchMessage(txclient.MsgWithdrawModelSupport,
			&hubv1.MsgWithdrawModelSupport{SubmitterAddress: addr, OperatorAddress: operator, ModelId: model})
		if err != nil {
			return err
		}
		obs, err := tx.Submit(ctx, txclient.Request{TaskID: "model-support-withdraw:" + operator + ":" + modelID, Kind: txclient.MsgWithdrawModelSupport,
			Payload: payload, FeeCap: rt.TxFeeCap(), MaterialDigest: codec.HashWithDomain("TRUEOPEN_V1_SUPPORT_WITHDRAW_V1", []byte(operator), model)})
		if err != nil {
			return err
		}
		if !obs.Accepted || obs.Rejected {
			return fmt.Errorf("the chain refused the support withdrawal: %s", obs.RejectReason)
		}
		return nil
	}
}
