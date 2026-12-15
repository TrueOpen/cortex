package auditmat

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"connectrpc.com/connect"
	"github.com/TrueOpen/wire/auditmaterial"
	"github.com/TrueOpen/wire/dispatch"

	"github.com/TrueOpen/cortex/internal/dispatchwire"
	cortexv1 "github.com/TrueOpen/cortex/proto/cortex/v1"
	"github.com/TrueOpen/cortex/proto/cortex/v1/cortexv1connect"
	taskv1 "github.com/TrueOpen/cortex/proto/task/v1"
)

// DefaultRequestWindow bounds |now - issued_unix_ms| of a FetchAuditKey request.
const DefaultRequestWindow = 2 * time.Minute

// KeyServer serves cortex.v1.AuditKeyService: a Task Builder of the task gets
// back the key of the material the chain has locked, and nothing else. The key
// never enters a log line.
type KeyServer struct {
	ChainID        string
	WorkerOperator string
	Keys           *KeyStore
	Chain          Chain
	Now            func() time.Time
	Window         time.Duration
}

var _ cortexv1connect.AuditKeyServiceHandler = (*KeyServer)(nil)

func (k *KeyServer) now() time.Time {
	if k.Now != nil {
		return k.Now()
	}
	return time.Now()
}

// FetchAuditKey implements cortexv1connect.AuditKeyServiceHandler.
func (k *KeyServer) FetchAuditKey(ctx context.Context, req *connect.Request[cortexv1.FetchAuditKeyRequestV1]) (*connect.Response[cortexv1.FetchAuditKeyResponseV1], error) {
	m := req.Msg
	if m.GetSchemaVersion() != 1 || m.GetChainId() != k.ChainID || len(m.GetTaskId()) != 32 || len(m.GetServiceSignature()) != dispatch.SignatureSize {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("malformed FetchAuditKey request"))
	}
	window := k.Window
	if window == 0 {
		window = DefaultRequestWindow
	}
	issued := time.UnixMilli(int64(m.GetIssuedUnixMs()))
	if d := k.now().Sub(issued); d > window || d < -window {
		return nil, connect.NewError(connect.CodeFailedPrecondition, errors.New("request is outside the replay window"))
	}
	var taskID [32]byte
	copy(taskID[:], m.GetTaskId())
	builder := m.GetBuilderOperatorAddress()
	// The caller must be a selected Task Builder of this task, signing with its
	// current ACTIVE service key.
	builders, err := k.Chain.TaskBuilders(ctx, taskID)
	if err != nil {
		return nil, connect.NewError(connect.CodeUnavailable, fmt.Errorf("task builders: %w", err))
	}
	if !slices.Contains(builders, builder) {
		return nil, connect.NewError(connect.CodePermissionDenied, errors.New("caller is not a Task Builder of the task"))
	}
	sk, err := k.Chain.ServiceKey(ctx, "BUILDER", builder)
	if err != nil {
		return nil, connect.NewError(connect.CodeUnavailable, fmt.Errorf("builder service key: %w", err))
	}
	if !sk.CurrentActive || m.GetServiceAuthorizationNonce() == 0 || m.GetServiceAuthorizationNonce() != sk.CurrentNonce {
		return nil, connect.NewError(connect.CodePermissionDenied, errors.New("caller's service key is not current and ACTIVE"))
	}
	digest, err := dispatchwire.Digest(m)
	if err != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, err)
	}
	if err := dispatch.VerifyDigestSignature(sk.Current, digest[:], m.GetServiceSignature()); err != nil {
		return nil, connect.NewError(connect.CodePermissionDenied, errors.New("signature does not verify"))
	}
	view, err := k.Chain.AuditMaterial(ctx, taskID)
	if err != nil {
		return nil, connect.NewError(connect.CodeUnavailable, fmt.Errorf("audit material: %w", err))
	}
	if !view.GetSampled() || view.GetWorker() != k.WorkerOperator ||
		view.GetConclusion() != taskv1.AuditConclusionV1_AUDIT_CONCLUSION_V1_UNSPECIFIED || !view.GetMaterialKnown() {
		return nil, connect.NewError(connect.CodeFailedPrecondition, errors.New("task is not an open sampled audit of this Worker"))
	}
	locked := view.GetMaterial().GetKeyFingerprint()
	if len(locked) != 32 {
		return nil, connect.NewError(connect.CodeFailedPrecondition, errors.New("no material is locked yet"))
	}
	var fp [32]byte
	copy(fp[:], locked)
	key, err := k.Keys.Key(k.ChainID, taskID, fp)
	if errors.Is(err, ErrKeyNotFound) {
		return nil, connect.NewError(connect.CodeNotFound, errors.New("the locked key is not retained"))
	}
	if err != nil {
		return nil, connect.NewError(connect.CodeInternal, errors.New("key store read failed"))
	}
	defer key.Zero()
	if got := auditmaterial.Fingerprint(k.ChainID, taskID, key); !bytes.Equal(got[:], locked) {
		return nil, connect.NewError(connect.CodeInternal, errors.New("retained key does not match the locked fingerprint"))
	}
	return connect.NewResponse(&cortexv1.FetchAuditKeyResponseV1{AuditKey: key.Bytes(), AuditKeyFingerprint: append([]byte(nil), locked...)}), nil
}
