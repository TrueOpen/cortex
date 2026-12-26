package chainclient

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/TrueOpen/cortex/internal/identity"
	hubv1 "github.com/TrueOpen/cortex/proto/hub/v1"
	sharedv1 "github.com/TrueOpen/cortex/proto/shared/v1"
	taskv1 "github.com/TrueOpen/cortex/proto/task/v1"
)

const (
	hubQuery  = "/hub.v1.Query/"
	taskQuery = "/task.v1.Query/"
)

// ChainHeight reports CometBFT's block store height: the height of the newest
// /header, or of /status on a node that does not serve /header. /status loads
// the validator set, which costs the node up to 100000 rounds of proposer
// rotation since its last stored copy. It answers liveness and lag questions only:
// "is this node moving, and how far behind is our cursor".
//
// It MUST NOT be used as a query height. CometBFT saves a block to the block
// store before the application commits it, so this value can be one ahead of the
// newest height the application can serve, and pinning it makes the SDK reject
// the query with "cannot query with height in the future" (codespace "sdk" code
// 26). Use CommittedHeight for that.
func (c *KeeperABCIClient) ChainHeight(ctx context.Context) (uint64, error) {
	var header cometRPCResponse
	if err := c.getRPC(ctx, "/header", nil, &header); err == nil && header.Error == nil {
		var latest struct {
			Header struct {
				Height string `json:"height"`
			} `json:"header"`
		}
		if err := json.Unmarshal(header.Result, &latest); err == nil {
			if height, err := strconv.ParseUint(latest.Header.Height, 10, 64); err == nil && height != 0 {
				return height, nil
			}
		}
	}
	var rpc cometRPCResponse
	if err := c.getRPC(ctx, "/status", nil, &rpc); err != nil {
		return 0, err
	}
	if rpc.Error != nil {
		return 0, fmt.Errorf("Keeper status RPC error %d: %s", rpc.Error.Code, rpc.Error.Message)
	}
	var result struct {
		SyncInfo struct {
			LatestBlockHeight string `json:"latest_block_height"`
		} `json:"sync_info"`
	}
	if err := json.Unmarshal(rpc.Result, &result); err != nil {
		return 0, fmt.Errorf("decode Keeper status result: %w", err)
	}
	height, err := strconv.ParseUint(result.SyncInfo.LatestBlockHeight, 10, 64)
	if err != nil || height == 0 {
		return 0, fmt.Errorf("Keeper status response missing latest block height")
	}
	return height, nil
}

// CommittedHeight reports the newest height the application itself has
// committed, which is the newest height its state can be queried at and the only
// height a caller may pin a read to. It comes from /abci_info, which the
// application answers from its own store, so it can lag the block store but can
// never lead it. With EnableGRPC it is read from the node's gRPC endpoint
// instead (see committedHeightGRPC), which reports the same height.
func (c *KeeperABCIClient) CommittedHeight(ctx context.Context) (uint64, error) {
	return c.committedHeight(ctx)
}

func (c *KeeperABCIClient) readCommittedHeight(ctx context.Context) (uint64, error) {
	if g := c.grpcReads; g != nil {
		height, ok, err := c.committedHeightGRPC(ctx, g)
		if ok {
			return height, err
		}
	}
	return c.readCommittedHeightABCI(ctx)
}

// readCommittedHeightABCI is readCommittedHeight over CometBFT /abci_info.
func (c *KeeperABCIClient) readCommittedHeightABCI(ctx context.Context) (uint64, error) {
	var rpc cometRPCResponse
	if err := c.getRPC(ctx, "/abci_info", nil, &rpc); err != nil {
		return 0, err
	}
	if rpc.Error != nil {
		return 0, fmt.Errorf("Keeper abci_info RPC error %d: %s", rpc.Error.Code, rpc.Error.Message)
	}
	var result struct {
		Response struct {
			LastBlockHeight string `json:"last_block_height"`
		} `json:"response"`
	}
	if err := json.Unmarshal(rpc.Result, &result); err != nil {
		return 0, fmt.Errorf("decode Keeper abci_info result: %w", err)
	}
	height, err := strconv.ParseUint(strings.TrimSpace(result.Response.LastBlockHeight), 10, 64)
	if err != nil || height == 0 {
		return 0, fmt.Errorf("Keeper abci_info response missing a committed block height")
	}
	return height, nil
}

// BlockTime reads the CometBFT block header timestamp at height (1-indexed)
// via /header?height=<h> (falling back to /block?height=<h> if /header is not
// served), so V1 MM7 step verification can measure real on-chain block cadence
// instead of assuming 1s/block (F-4 / 中-4).
func (c *KeeperABCIClient) BlockTime(ctx context.Context, height uint64) (time.Time, error) {
	if height == 0 {
		return time.Time{}, errors.New("block header height must be >= 1")
	}
	wantH := strconv.FormatUint(height, 10)
	params := url.Values{"height": {wantH}}

	parseHeader := func(hdr struct {
		Height string `json:"height"`
		Time   string `json:"time"`
	}) (time.Time, error) {
		if h := strings.TrimSpace(hdr.Height); h != "" && h != wantH {
			return time.Time{}, fmt.Errorf("Keeper header height %q != requested %s", h, wantH)
		}
		rawTime := strings.TrimSpace(hdr.Time)
		if rawTime == "" {
			return time.Time{}, errors.New("Keeper block header missing time")
		}
		ts, err := time.Parse(time.RFC3339Nano, rawTime)
		if err != nil {
			return time.Time{}, fmt.Errorf("parse Keeper block header time %q: %w", rawTime, err)
		}
		return ts, nil
	}

	var hdrRPC cometRPCResponse
	if err := c.getRPC(ctx, "/header", params, &hdrRPC); err == nil && hdrRPC.Error == nil {
		var result struct {
			Header struct {
				Height string `json:"height"`
				Time   string `json:"time"`
			} `json:"header"`
		}
		if err := json.Unmarshal(hdrRPC.Result, &result); err == nil {
			if ts, pErr := parseHeader(result.Header); pErr == nil {
				return ts, nil
			}
		}
	}

	var blkRPC cometRPCResponse
	if err := c.getRPC(ctx, "/block", params, &blkRPC); err != nil {
		return time.Time{}, err
	}
	if blkRPC.Error != nil {
		return time.Time{}, fmt.Errorf("Keeper block RPC error %d: %s", blkRPC.Error.Code, blkRPC.Error.Message)
	}
	var blkResult struct {
		Block struct {
			Header struct {
				Height string `json:"height"`
				Time   string `json:"time"`
			} `json:"header"`
		} `json:"block"`
	}
	if err := json.Unmarshal(blkRPC.Result, &blkResult); err != nil {
		return time.Time{}, fmt.Errorf("decode Keeper block result: %w", err)
	}
	return parseHeader(blkResult.Block.Header)
}

func (c *KeeperABCIClient) Params(ctx context.Context) (ParamsSnapshot, error) {
	var response hubv1.QueryHubParamsResponse
	if err := c.query(ctx, hubQuery+"Params", 0, &hubv1.QueryHubParamsRequest{}, &response); err != nil {
		return ParamsSnapshot{}, err
	}
	params := response.Params
	if !HubParamsSchemaSupported(params.GetSchemaVersion()) {
		return ParamsSnapshot{}, fmt.Errorf("Keeper Hub params schema version %d is not supported (want >= %d)", params.GetSchemaVersion(), HubParamsSchemaVersionBase)
	}
	epochLength := params.GetEpoch().GetEpochLengthBlocks()
	supportWindowEpochs := uint64(params.GetSupport().GetSupportWindowEpochs())
	if epochLength == 0 || supportWindowEpochs == 0 || epochLength > ^uint64(0)/supportWindowEpochs {
		return ParamsSnapshot{}, fmt.Errorf("Keeper daily support window is invalid")
	}
	if params.GetService().GetServiceUnbondingPeriodBlocks() == 0 {
		return ParamsSnapshot{}, fmt.Errorf("Keeper service unbonding period is required")
	}
	if params.GetModel().GetMaxManifestUriBytes() == 0 {
		return ParamsSnapshot{}, fmt.Errorf("Keeper model max_manifest_uri_bytes is required")
	}
	return ParamsSnapshot{
		ServiceUnbondingPeriodBlocks: Uint64String(params.Service.ServiceUnbondingPeriodBlocks),
		DailySupportWindowBlocks:     Uint64String(epochLength * supportWindowEpochs),
		MaxManifestURIBytes:          params.GetModel().GetMaxManifestUriBytes(),
	}, nil
}

func (c *KeeperABCIClient) CortexNode(ctx context.Context, operatorAddress string) (CortexNodeSnapshot, error) {
	return c.cortexNodeAt(ctx, operatorAddress, 0)
}

// CortexNodeAt is CortexNode pinned to height, which must have come from
// CommittedHeight.
func (c *KeeperABCIClient) CortexNodeAt(ctx context.Context, operatorAddress string, height uint64) (CortexNodeSnapshot, error) {
	if height == 0 {
		return CortexNodeSnapshot{}, fmt.Errorf("Cortex node query height is required")
	}
	return c.cortexNodeAt(ctx, operatorAddress, height)
}

func (c *KeeperABCIClient) cortexNodeAt(ctx context.Context, operatorAddress string, height uint64) (CortexNodeSnapshot, error) {
	operatorAddress = strings.TrimSpace(operatorAddress)
	request := &hubv1.QueryCortexNodeRequest{OperatorAddress: operatorAddress}
	var response hubv1.QueryCortexNodeResponse
	if err := c.query(ctx, hubQuery+"CortexNode", height, request, &response); err != nil {
		return CortexNodeSnapshot{}, err
	}
	node := response.Node
	if node == nil {
		return CortexNodeSnapshot{}, fmt.Errorf("Keeper Cortex node response is missing its node")
	}
	if node.SchemaVersion != 1 {
		return CortexNodeSnapshot{}, fmt.Errorf("Keeper Cortex node schema version %d is unsupported", node.SchemaVersion)
	}
	var status string
	switch node.ServiceKeyStatus {
	case hubv1.ServiceKeyStatus_SERVICE_KEY_STATUS_ACTIVE:
		status = "ACTIVE"
	case hubv1.ServiceKeyStatus_SERVICE_KEY_STATUS_REVOKED:
		status = "REVOKED"
	default:
		return CortexNodeSnapshot{}, fmt.Errorf("Keeper Cortex node service key status %d is unsupported", node.ServiceKeyStatus)
	}
	snapshot := CortexNodeSnapshot{
		OperatorAddress:          node.OperatorAddress,
		CurrentServiceAddress:    node.CurrentServiceAddress,
		CurrentServicePubkey:     hex.EncodeToString(node.CurrentServicePubkey),
		AuthorizationNonce:       Uint64String(node.ServiceAuthorizationNonce),
		Status:                   status,
		RegisteredHeight:         Uint64String(node.RegisteredHeight),
		UpdatedHeight:            Uint64String(node.UpdatedHeight),
		CurrentDescriptorVersion: Uint64String(node.CurrentDescriptorVersion),
	}
	if snapshot.OperatorAddress != operatorAddress {
		return CortexNodeSnapshot{}, fmt.Errorf("Keeper Cortex node response does not match query identity")
	}
	return snapshot, snapshot.Validate()
}

func (c *KeeperABCIClient) ServiceBond(ctx context.Context, operatorAddress string) (ServiceBondSnapshot, error) {
	return c.serviceBondAt(ctx, operatorAddress, 0)
}

// ServiceBondAt is ServiceBond pinned to height, which must have come from
// CommittedHeight.
func (c *KeeperABCIClient) ServiceBondAt(ctx context.Context, operatorAddress string, height uint64) (ServiceBondSnapshot, error) {
	if height == 0 {
		return ServiceBondSnapshot{}, fmt.Errorf("service bond query height is required")
	}
	return c.serviceBondAt(ctx, operatorAddress, height)
}

func (c *KeeperABCIClient) serviceBondAt(ctx context.Context, operatorAddress string, height uint64) (ServiceBondSnapshot, error) {
	operatorAddress = strings.TrimSpace(operatorAddress)
	request := &hubv1.QueryServiceBondRequest{OperatorAddress: operatorAddress}
	var response hubv1.QueryServiceBondResponse
	if err := c.query(ctx, hubQuery+"ServiceBond", height, request, &response); err != nil {
		return ServiceBondSnapshot{}, err
	}
	if response.Bond == nil {
		return ServiceBondSnapshot{}, fmt.Errorf("Keeper service bond response is missing its bond")
	}
	var status string
	switch response.Bond.Status {
	case hubv1.ServiceBondStatus_SERVICE_BOND_STATUS_REGISTERED:
		status = "REGISTERED"
	case hubv1.ServiceBondStatus_SERVICE_BOND_STATUS_ACTIVE:
		status = "ACTIVE"
	case hubv1.ServiceBondStatus_SERVICE_BOND_STATUS_JAILED:
		status = "JAILED"
	case hubv1.ServiceBondStatus_SERVICE_BOND_STATUS_UNBONDING:
		status = "UNBONDING"
	case hubv1.ServiceBondStatus_SERVICE_BOND_STATUS_EXITED:
		status = "EXITED"
	case hubv1.ServiceBondStatus_SERVICE_BOND_STATUS_TOMBSTONED:
		status = "TOMBSTONED"
	default:
		return ServiceBondSnapshot{}, fmt.Errorf("Keeper service bond status %d is unsupported", response.Bond.Status)
	}
	snapshot := ServiceBondSnapshot{
		OperatorAddress:       response.Bond.OperatorAddress,
		ActiveBond:            Uint64String(response.Bond.ActiveBond),
		EffectiveActiveBond:   Uint64String(response.Bond.EffectiveActiveBond),
		ReservedLiability:     Uint64String(response.Bond.ReservedLiability),
		PendingUnbondingTotal: Uint64String(response.Bond.PendingUnbondingTotal),
		BondVersion:           Uint64String(response.Bond.BondVersion),
		EffectiveBondEpoch:    Uint64String(response.Bond.EffectiveBondEpoch),
		Status:                status,
		NodeJailCount:         Uint64String(response.Bond.JailCount),
	}
	if snapshot.OperatorAddress != operatorAddress {
		return ServiceBondSnapshot{}, fmt.Errorf("Keeper service bond response does not match query identity")
	}
	return snapshot, snapshot.Validate()
}

// CurrentServiceKey reads the current service key. snapshotHeight 0 reads the
// latest committed state; a non-zero height pins the read and MUST have come from
// CommittedHeight. Callers that bind a decision to the height the key was read at
// must use CommittedCurrentServiceKey instead of pairing this with a height of
// their own.
func (c *KeeperABCIClient) CurrentServiceKey(ctx context.Context, participantType, operatorAddress string, snapshotHeight uint64) (ServiceKeySnapshot, error) {
	binding, _, err := c.currentServiceKeyAt(ctx, participantType, operatorAddress, snapshotHeight)
	return binding, err
}

// CommittedCurrentServiceKey reads the current service key from the latest
// committed state and reports the height it was served at. The height is
// queryable by construction, and every check the caller derives from it (expiry,
// revocation) is bound to the same read that produced the key material.
func (c *KeeperABCIClient) CommittedCurrentServiceKey(ctx context.Context, participantType, operatorAddress string) (ServiceKeySnapshot, uint64, error) {
	committed, err := c.CommittedHeight(ctx)
	if err != nil {
		return ServiceKeySnapshot{}, 0, err
	}
	return c.currentServiceKeyAt(ctx, participantType, operatorAddress, committed)
}

func (c *KeeperABCIClient) currentServiceKeyAt(ctx context.Context, participantType, operatorAddress string, snapshotHeight uint64) (ServiceKeySnapshot, uint64, error) {
	wireParticipant, err := encodeParticipantType(participantType)
	if err != nil {
		return ServiceKeySnapshot{}, 0, err
	}
	operatorAddress = strings.TrimSpace(operatorAddress)
	if wireParticipant == sharedv1.ParticipantType_PARTICIPANT_TYPE_BUILDER && snapshotHeight == 0 {
		snapshotHeight, err = c.CommittedHeight(ctx)
		if err != nil {
			return ServiceKeySnapshot{}, 0, err
		}
	}
	memoKey := serviceKeyMemoKey{participant: wireParticipant, operator: operatorAddress, height: snapshotHeight}
	entry, err := c.memoServiceKey(ctx, memoKey, func(ctx context.Context) (serviceKeyMemoEntry, error) {
		request := &hubv1.QueryCurrentServiceKeyRequest{
			ParticipantType: wireParticipant,
			OperatorAddress: operatorAddress,
		}
		var response hubv1.QueryCurrentServiceKeyResponse
		served, err := c.queryServed(ctx, hubQuery+"CurrentServiceKey", snapshotHeight, request, &response)
		if err != nil {
			return serviceKeyMemoEntry{}, err
		}
		binding, err := serviceKeySnapshotFromWire(response.Binding)
		if err != nil {
			return serviceKeyMemoEntry{}, err
		}
		if binding.ParticipantType != strings.TrimSpace(participantType) || binding.OperatorAddress != operatorAddress {
			return serviceKeyMemoEntry{}, fmt.Errorf("Keeper current service key response does not match query identity")
		}
		if err := binding.Validate(); err != nil {
			return serviceKeyMemoEntry{}, err
		}
		return serviceKeyMemoEntry{binding: binding, served: served}, nil
	})
	if err != nil {
		return ServiceKeySnapshot{}, 0, err
	}
	return entry.binding, entry.served, nil
}

func serviceKeySnapshotFromWire(binding *hubv1.CurrentServiceKeyViewV1) (ServiceKeySnapshot, error) {
	if binding == nil {
		return ServiceKeySnapshot{}, fmt.Errorf("Keeper current service key binding is missing")
	}
	participant, err := decodeParticipantType(binding.ParticipantType)
	if err != nil {
		return ServiceKeySnapshot{}, err
	}
	var status string
	switch binding.ParticipantType {
	case sharedv1.ParticipantType_PARTICIPANT_TYPE_CORTEX:
		if _, ok := binding.ParticipantStatus.(*hubv1.CurrentServiceKeyViewV1_CortexServiceKeyStatus); !ok {
			return ServiceKeySnapshot{}, fmt.Errorf("Keeper current Cortex service key requires its service key status")
		}
		switch binding.GetCortexServiceKeyStatus() {
		case hubv1.ServiceKeyStatus_SERVICE_KEY_STATUS_ACTIVE:
			status = "ACTIVE"
		case hubv1.ServiceKeyStatus_SERVICE_KEY_STATUS_REVOKED:
			status = "REVOKED"
		default:
			return ServiceKeySnapshot{}, fmt.Errorf("Keeper current Cortex service key status %d is unsupported", binding.GetCortexServiceKeyStatus())
		}
	case sharedv1.ParticipantType_PARTICIPANT_TYPE_BUILDER:
		if _, ok := binding.ParticipantStatus.(*hubv1.CurrentServiceKeyViewV1_BuilderServiceKeyStatus); !ok {
			return ServiceKeySnapshot{}, fmt.Errorf("Keeper current Builder service key requires its service key status")
		}
		switch binding.GetBuilderServiceKeyStatus() {
		case hubv1.ServiceKeyStatus_SERVICE_KEY_STATUS_ACTIVE:
			status = "ACTIVE"
		case hubv1.ServiceKeyStatus_SERVICE_KEY_STATUS_REVOKED:
			status = "REVOKED"
		default:
			return ServiceKeySnapshot{}, fmt.Errorf("Keeper current Builder service key status %d is unsupported", binding.GetBuilderServiceKeyStatus())
		}
	}
	snapshot := ServiceKeySnapshot{
		ParticipantType:          participant,
		OperatorAddress:          binding.OperatorAddress,
		ServiceAddress:           binding.ServiceAddress,
		ServicePubkey:            hex.EncodeToString(binding.ServicePubkey),
		AuthorizationNonce:       Uint64String(binding.ServiceAuthorizationNonce),
		CurrentDescriptorVersion: Uint64String(binding.CurrentDescriptorVersion),
		Status:                   status,
	}
	if p := binding.GetPendingRotation(); p != nil {
		snapshot.HasPendingRotation = true
		snapshot.PendingRotation = PendingServiceKeyRotationSnapshot{
			RegisteredHeight:       p.GetRegisteredHeight(),
			EffectiveHeight:        p.GetEffectiveHeight(),
			NextAuthorizationNonce: p.GetNextServiceAuthorizationNonce(),
		}
	}
	if binding.RevokedHeight != nil {
		if binding.GetRevokedHeight() == 0 {
			return ServiceKeySnapshot{}, fmt.Errorf("Keeper current service key revoke height must be positive when present")
		}
		snapshot.RevokedHeight = Uint64String(binding.GetRevokedHeight())
	}
	// The previous generation's three fields are present together or not at all.
	hasPubkey, hasNonce, hasRetired := binding.PreviousServicePubkey != nil, binding.PreviousServiceAuthorizationNonce != nil, binding.PreviousRetiredHeight != nil
	if hasPubkey != hasNonce || hasNonce != hasRetired {
		return ServiceKeySnapshot{}, fmt.Errorf("Keeper previous service key fields must be present together")
	}
	if hasPubkey {
		snapshot.HasPrevious = true
		snapshot.Previous = PreviousServiceKeySnapshot{
			ServicePubkey:      hex.EncodeToString(binding.PreviousServicePubkey),
			AuthorizationNonce: binding.GetPreviousServiceAuthorizationNonce(),
			RetiredHeight:      binding.GetPreviousRetiredHeight(),
		}
	}
	return snapshot, nil
}

func (c *KeeperABCIClient) Task(ctx context.Context, sessionID, taskID string) (TaskSnapshot, error) {
	taskHash, err := decodeTaskIDHash32(taskID)
	if err != nil {
		return TaskSnapshot{}, err
	}
	height, err := c.CommittedHeight(ctx)
	if err != nil {
		return TaskSnapshot{}, err
	}
	var response taskv1.QueryTaskResponse
	if err := c.query(ctx, taskQuery+"Task", height, &taskv1.QueryTaskRequest{TaskId: taskHash}, &response); err != nil {
		return TaskSnapshot{}, err
	}
	snapshot, err := snapshotFromWireTask(strings.TrimSpace(sessionID), taskHash, &response)
	if err != nil {
		return TaskSnapshot{}, err
	}
	if response.GetTask().GetActive().GetCore().GetReceiptStatus() == taskv1.ReceiptStatus_RECEIPT_STATUS_RECEIPT_ACCEPTED {
		var receipt taskv1.QueryInferReceiptResponse
		if err := c.query(ctx, taskQuery+"InferReceipt", height, &taskv1.QueryInferReceiptRequest{TaskId: taskHash}, &receipt); err != nil {
			return TaskSnapshot{}, err
		}
		if receipt.Receipt == nil || !bytes.Equal(receipt.Receipt.TaskId, taskHash) ||
			len(receipt.Receipt.InferReceiptHash) != 32 || len(receipt.Receipt.OutputHash) != 32 ||
			receipt.Receipt.ReceiptHeight == 0 || receipt.Receipt.ReceiptHeight > height ||
			receipt.Receipt.OutputLeafCount == 0 || receipt.Receipt.OutputSizeBytes == 0 && receipt.Receipt.OutputLeafCount != 1 {
			return TaskSnapshot{}, fmt.Errorf("Keeper InferReceipt response is invalid")
		}
		snapshot.InferReceipt = InferReceiptSnapshot{
			SessionID: snapshot.Assignment.SessionID, TaskID: taskID, WinnerWorker: receipt.Receipt.WinnerWorker,
			InferReceiptHash: HexHash(receipt.Receipt.InferReceiptHash), OutputHash: HexHash(receipt.Receipt.OutputHash),
			// output_size_bytes lands in its own field. It used to be written into
			// TokenCount and WorkUnit as well; the frozen InferReceiptState deleted
			// both, so filling them asserted a fact this response never carried.
			OutputSizeBytes:     NewUint64String(receipt.Receipt.OutputSizeBytes),
			GeneratedTokenCount: NewUint64String(receipt.Receipt.GeneratedTokenCount),
			OutputLeafCount:     NewUint64String(receipt.Receipt.OutputLeafCount),
			ReceiptMode:         "CURRENT_V2", ReceiptHeight: NewUint64String(receipt.Receipt.ReceiptHeight),
		}
	}
	return snapshot, snapshot.Validate()
}

func (c *KeeperABCIClient) CurrentModel(ctx context.Context, modelID string) (CurrentModelSnapshot, error) {
	return c.currentModelAt(ctx, modelID, 0)
}

func (c *KeeperABCIClient) currentModelAt(ctx context.Context, modelID string, height uint64) (CurrentModelSnapshot, error) {
	var response hubv1.QueryModelResponse
	var snapshot struct {
		Model CurrentModelSnapshot `json:"model"`
	}
	key, err := identity.ModelIDBytes(strings.TrimSpace(modelID))
	if err != nil {
		return CurrentModelSnapshot{}, err
	}
	request := &hubv1.QueryModelRequest{ModelId: key}
	if err := c.querySnapshot(ctx, hubQuery+"Model", height, request, &response, &snapshot); err != nil {
		return CurrentModelSnapshot{}, err
	}
	normalizeCurrentModelStatus(&snapshot.Model)
	return snapshot.Model, snapshot.Model.Validate()
}

// ModelsBySource walks every ModelState at the committed height and returns
// the models registered for provider and repoID. An empty provider matches any
// provider. Several models may share a source: a model id also binds the chain
// and the proposer.
func (c *KeeperABCIClient) ModelsBySource(ctx context.Context, provider, repoID string) ([]CurrentModelSnapshot, error) {
	if strings.TrimSpace(repoID) == "" {
		return nil, fmt.Errorf("repo_id is required")
	}
	return c.scanModels(ctx, func(model CurrentModelSnapshot) bool {
		return model.RepoID == repoID && (provider == "" || model.Provider == provider)
	})
}

// Models walks every ModelState at the committed height and returns all of
// them, in the chain's canonical key order.
func (c *KeeperABCIClient) Models(ctx context.Context) ([]CurrentModelSnapshot, error) {
	return c.scanModels(ctx, func(CurrentModelSnapshot) bool { return true })
}

// scanModels pages through hub Models at one committed height and keeps the
// models keep accepts. Only kept models are validated, so a malformed entry
// the caller did not ask for cannot fail the scan.
func (c *KeeperABCIClient) scanModels(ctx context.Context, keep func(CurrentModelSnapshot) bool) ([]CurrentModelSnapshot, error) {
	height, err := c.CommittedHeight(ctx)
	if err != nil {
		return nil, err
	}
	var matches []CurrentModelSnapshot
	var token []byte
	seen := map[string]bool{}
	for page := 0; ; page++ {
		if page >= maxModelsPages {
			return nil, fmt.Errorf("hub Models paging did not end within %d pages", maxModelsPages)
		}
		var response hubv1.QueryModelsResponse
		var snapshot struct {
			Models []CurrentModelSnapshot `json:"models"`
		}
		request := &hubv1.QueryModelsRequest{Page: &sharedv1.QueryPageRequestV1{PageToken: token}}
		if err := c.querySnapshot(ctx, hubQuery+"Models", height, request, &response, &snapshot); err != nil {
			return nil, err
		}
		for _, model := range snapshot.Models {
			normalizeCurrentModelStatus(&model)
			if keep(model) {
				if err := model.Validate(); err != nil {
					return nil, err
				}
				matches = append(matches, model)
			}
		}
		if response.Page == nil || len(response.Page.NextPageToken) == 0 {
			return matches, nil
		}
		// A token the chain already handed out would page forever.
		if seen[string(response.Page.NextPageToken)] {
			return nil, fmt.Errorf("hub Models paging repeated a page token")
		}
		seen[string(response.Page.NextPageToken)] = true
		token = append(token[:0], response.Page.NextPageToken...)
	}
}

// maxModelsPages bounds a hub Models scan: far more pages than any registry
// holds, and a hard stop for a node that never ends the paging.
const maxModelsPages = 10000

func (c *KeeperABCIClient) CurrentModelProfile(ctx context.Context, modelID, profileVersion string) (CurrentModelProfileSnapshot, error) {
	version, err := canonicalProfileVersionUint32(profileVersion)
	if err != nil {
		return CurrentModelProfileSnapshot{}, err
	}
	committedHeight, err := c.CommittedHeight(ctx)
	if err != nil {
		return CurrentModelProfileSnapshot{}, err
	}
	return c.currentModelProfileAt(ctx, strings.TrimSpace(modelID), version, committedHeight)
}

func (c *KeeperABCIClient) currentModelProfileAt(ctx context.Context, modelID string, version uint32, height uint64) (CurrentModelProfileSnapshot, error) {
	// The Profile query needs only the model key and the height, not the Model
	// row, so the two reads can run together; the Model error still comes first.
	// A model ID that does not encode takes the original path, which reports the
	// Model read's error before the encoding error.
	if key, keyErr := identity.ModelIDBytes(modelID); keyErr == nil {
		var model CurrentModelSnapshot
		var response hubv1.QueryProfileResponse
		request := &hubv1.QueryProfileRequest{ModelId: key, ProfileVersion: version}
		errs := c.runReads(
			func() (err error) { model, err = c.currentModelAt(ctx, modelID, height); return err },
			func() error { return c.query(ctx, hubQuery+"Profile", height, request, &response) },
		)
		if err := firstError(errs); err != nil {
			return CurrentModelProfileSnapshot{}, err
		}
		snapshot := CurrentModelProfileSnapshot{Model: model, Profile: currentProfileSnapshotFromWire(response.Profile)}
		return snapshot, snapshot.Validate()
	}
	model, err := c.currentModelAt(ctx, modelID, height)
	if err != nil {
		return CurrentModelProfileSnapshot{}, err
	}
	key, err := identity.ModelIDBytes(modelID)
	if err != nil {
		return CurrentModelProfileSnapshot{}, err
	}
	var response hubv1.QueryProfileResponse
	request := &hubv1.QueryProfileRequest{ModelId: key, ProfileVersion: version}
	if err := c.query(ctx, hubQuery+"Profile", height, request, &response); err != nil {
		return CurrentModelProfileSnapshot{}, err
	}
	snapshot := CurrentModelProfileSnapshot{Model: model, Profile: currentProfileSnapshotFromWire(response.Profile)}
	return snapshot, snapshot.Validate()
}

// normalizeCurrentModelStatus preserves the REST-era bare status contract at
// the typed projection boundary. It intentionally touches only enum-backed
// status fields: model IDs and other response strings may legitimately begin
// with the same text as a protobuf enum name.
func normalizeCurrentModelStatus(snapshot *CurrentModelSnapshot) {
	snapshot.Status = strings.TrimPrefix(snapshot.Status, "MODEL_PROFILE_STATUS_")
	snapshot.StatusSource = strings.TrimPrefix(snapshot.StatusSource, "MODEL_STATUS_SOURCE_")
}

// ModelCapability reads the operator's capability row for one model. Since
// wire v0.3.0 it is per model, not per profile version.
func (c *KeeperABCIClient) ModelCapability(ctx context.Context, operatorAddress, modelID string) (ModelCapabilitySnapshot, error) {
	return c.modelCapabilityAt(ctx, strings.TrimSpace(operatorAddress), strings.TrimSpace(modelID), 0)
}

func (c *KeeperABCIClient) modelCapabilityAt(ctx context.Context, operatorAddress, modelID string, height uint64) (ModelCapabilitySnapshot, error) {
	key, err := identity.ModelIDBytes(modelID)
	if err != nil {
		return ModelCapabilitySnapshot{}, err
	}
	var response hubv1.QueryModelCapabilityResponse
	request := &hubv1.QueryModelCapabilityRequest{OperatorAddress: operatorAddress, ModelId: key}
	if err := c.query(ctx, hubQuery+"ModelCapability", height, request, &response); err != nil {
		return ModelCapabilitySnapshot{}, err
	}
	state := response.Capability
	if state == nil {
		return ModelCapabilitySnapshot{}, fmt.Errorf("Keeper model capability response is missing its capability")
	}
	if state.OperatorAddress != operatorAddress || !bytes.Equal(state.ModelId, key) {
		return ModelCapabilitySnapshot{}, fmt.Errorf("Keeper model capability response does not match query identity")
	}
	capability := ModelCapabilitySnapshot{
		OperatorAddress: state.OperatorAddress, ModelID: modelID,
		InferenceCapability: state.InferenceCapability, VerificationCapability: state.VerificationCapability,
		CapabilityVersion: NewUint64String(state.CapabilityVersion),
		AuditCapability:   modelAuditCapability(state),
	}
	return capability, capability.Validate()
}

// ModelSupport reads the operator's support row for one model.
func (c *KeeperABCIClient) ModelSupport(ctx context.Context, operatorAddress, modelID string) (ModelSupportSnapshot, error) {
	return c.modelSupportAt(ctx, strings.TrimSpace(operatorAddress), strings.TrimSpace(modelID), 0)
}

func (c *KeeperABCIClient) modelSupportAt(ctx context.Context, operatorAddress, modelID string, height uint64) (ModelSupportSnapshot, error) {
	key, err := identity.ModelIDBytes(modelID)
	if err != nil {
		return ModelSupportSnapshot{}, err
	}
	var response hubv1.QueryModelSupportResponse
	request := &hubv1.QueryModelSupportRequest{OperatorAddress: operatorAddress, ModelId: key}
	if err := c.query(ctx, hubQuery+"ModelSupport", height, request, &response); err != nil {
		return ModelSupportSnapshot{}, err
	}
	state := response.Support
	if state == nil {
		return ModelSupportSnapshot{}, fmt.Errorf("Keeper model support response is missing its support")
	}
	if state.OperatorAddress != operatorAddress || !bytes.Equal(state.ModelId, key) {
		return ModelSupportSnapshot{}, fmt.Errorf("Keeper model support response does not match query identity")
	}
	support := ModelSupportSnapshot{
		OperatorAddress: state.OperatorAddress, ModelID: modelID,
		DeclaredSupport: state.DeclaredSupport, SupportActive: state.SupportActive, ActivationKind: int32(state.ActivationKind),
		FirstActivationDuty: int32(state.FirstActivationDuty), FirstSupportTaskID: ProtoBytes32(state.FirstSupportTaskId),
		FirstSupportOrderValue: NewUint64String(state.FirstSupportOrderValue),
		SupportFreshUntilEpoch: NewUint64String(state.SupportFreshUntilEpoch), LastRefreshTaskID: ProtoBytes32(state.LastRefreshTaskId),
		LastRefreshHeight: NewUint64String(state.LastRefreshHeight), ActiveSupportStakeSnapshot: NewUint64String(state.ActiveSupportStakeSnapshot),
		SupportVersion: NewUint64String(state.SupportVersion), FirstSupportProfileVersion: NewProfileVersion(state.FirstSupportProfileVersion),
		SuspendReason: int32(state.SuspendReason),
	}
	switch source := state.P30Source.(type) {
	case *hubv1.ModelSupportState_P30CutoffEpoch:
		epoch := NewUint64String(source.P30CutoffEpoch)
		support.P30CutoffEpoch = &epoch
	case *hubv1.ModelSupportState_P30Bootstrap:
		bootstrap := source.P30Bootstrap
		support.P30Bootstrap = &bootstrap
	}
	return support, support.Validate()
}

type CommittedModelSupportScope struct {
	Height              uint64
	EpochLengthBlocks   uint64
	SupportWindowEpochs uint32
	Profile             CurrentModelProfileSnapshot
	Capability          ModelCapabilitySnapshot
	Support             ModelSupportSnapshot
}

func (c *KeeperABCIClient) CommittedModelSupportScope(ctx context.Context, operatorAddress, modelID, profileVersion string) (CommittedModelSupportScope, error) {
	version, err := canonicalProfileVersionUint32(profileVersion)
	if err != nil {
		return CommittedModelSupportScope{}, err
	}
	height, err := c.CommittedHeight(ctx)
	if err != nil {
		return CommittedModelSupportScope{}, err
	}
	return c.modelSupportScopeMemo(ctx, operatorAddress, modelID, version, height)
}

// ModelSupportScopeAt is CommittedModelSupportScope pinned to height, which
// must have come from CommittedHeight.
func (c *KeeperABCIClient) ModelSupportScopeAt(ctx context.Context, operatorAddress, modelID, profileVersion string, height uint64) (CommittedModelSupportScope, error) {
	version, err := canonicalProfileVersionUint32(profileVersion)
	if err != nil {
		return CommittedModelSupportScope{}, err
	}
	if height == 0 {
		return CommittedModelSupportScope{}, fmt.Errorf("model support scope query height is required")
	}
	return c.modelSupportScopeMemo(ctx, operatorAddress, modelID, version, height)
}

func (c *KeeperABCIClient) modelSupportScopeMemo(ctx context.Context, operatorAddress, modelID string, version uint32, height uint64) (CommittedModelSupportScope, error) {
	operatorAddress, modelID = strings.TrimSpace(operatorAddress), strings.TrimSpace(modelID)
	// Every query below is pinned to height, so the whole scope is a pure
	// function of its arguments and the height: an order admitted in the same
	// block as another reuses its answer.
	key := pinnedReadKey{kind: "model_support_scope", args: operatorAddress + "\x00" + modelID + "\x00" + strconv.FormatUint(uint64(version), 10), height: height}
	return memoPinned(ctx, c, key, func(ctx context.Context) (CommittedModelSupportScope, error) {
		return c.modelSupportScopeAt(ctx, operatorAddress, modelID, version, height)
	})
}

func (c *KeeperABCIClient) modelSupportScopeAt(ctx context.Context, operatorAddress, modelID string, version uint32, height uint64) (CommittedModelSupportScope, error) {
	var profile CurrentModelProfileSnapshot
	var capability ModelCapabilitySnapshot
	var support ModelSupportSnapshot
	var paramsResponse *hubv1.QueryHubParamsResponse
	if err := firstError(c.runReads(
		func() (err error) {
			profile, err = c.currentModelProfileAt(ctx, modelID, version, height)
			return err
		},
		func() (err error) {
			capability, err = c.modelCapabilityAt(ctx, operatorAddress, modelID, height)
			return err
		},
		func() (err error) {
			support, err = c.modelSupportAt(ctx, operatorAddress, modelID, height)
			return err
		},
		func() (err error) {
			paramsResponse, err = c.hubParamsAt(ctx, height)
			return err
		},
	)); err != nil {
		return CommittedModelSupportScope{}, err
	}
	epochLength := paramsResponse.Params.Epoch.EpochLengthBlocks
	window := paramsResponse.Params.Support.SupportWindowEpochs
	if epochLength == 0 || window == 0 {
		return CommittedModelSupportScope{}, fmt.Errorf("Keeper support epoch parameters are required")
	}
	return CommittedModelSupportScope{
		Height: height, EpochLengthBlocks: epochLength, SupportWindowEpochs: window,
		Profile: profile, Capability: capability, Support: support,
	}, nil
}

func (c *KeeperABCIClient) SupportSigningScopeAt(ctx context.Context, height uint64) (epoch, expiryHeight uint64, err error) {
	if height == 0 {
		return 0, 0, fmt.Errorf("support signing query height is required")
	}
	response, err := c.hubParamsAt(ctx, height)
	if err != nil {
		return 0, 0, err
	}
	return supportSigningScope(response, height)
}

// SupportSigningExpiry is the expiry height SupportSigningScopeAt answers at the first height of
// epoch, which the node read may not have reached yet: the parameters are those of its own
// committed state.
func (c *KeeperABCIClient) SupportSigningExpiry(ctx context.Context, epoch uint64) (uint64, error) {
	committed, err := c.CommittedHeight(ctx)
	if err != nil {
		return 0, err
	}
	response, err := c.hubParamsAt(ctx, committed)
	if err != nil {
		return 0, err
	}
	length := response.Params.Epoch.EpochLengthBlocks
	if epoch == 0 || length == 0 || epoch > ^uint64(0)/length {
		return 0, fmt.Errorf("support epoch %d has no first height", epoch)
	}
	_, expiryHeight, err := supportSigningScope(response, epoch*length)
	return expiryHeight, err
}

func supportSigningScope(response *hubv1.QueryHubParamsResponse, height uint64) (epoch, expiryHeight uint64, err error) {
	epochLength := response.Params.Epoch.EpochLengthBlocks
	maxExpiry := response.Params.Service.MaxServiceMaterialExpiryBlocks
	if epochLength == 0 || maxExpiry == 0 {
		return 0, 0, fmt.Errorf("Keeper support signing parameters are required")
	}
	epoch = height / epochLength
	if epoch == ^uint64(0) || epoch+1 > ^uint64(0)/epochLength {
		return 0, 0, fmt.Errorf("support epoch end height overflows")
	}
	epochEnd := (epoch+1)*epochLength - 1
	expiryHeight = epochEnd
	if height <= ^uint64(0)-maxExpiry && height+maxExpiry < expiryHeight {
		expiryHeight = height + maxExpiry
	}
	if expiryHeight < height {
		return 0, 0, fmt.Errorf("support signing window is closed")
	}
	return epoch, expiryHeight, nil
}

func (c *KeeperABCIClient) Settlement(ctx context.Context, sessionID, taskID string) (TaskSettlementSnapshot, error) {
	_, key, err := canonicalTaskKey(taskID)
	if err != nil {
		return TaskSettlementSnapshot{}, err
	}
	var response taskv1.QuerySettlementResponse
	if err := c.query(ctx, taskQuery+"Settlement", 0, &taskv1.QuerySettlementRequest{TaskId: key}, &response); err != nil {
		return TaskSettlementSnapshot{}, err
	}
	row := response.GetSettlement()
	if row == nil || !bytes.Equal(row.TaskId, key) {
		return TaskSettlementSnapshot{}, fmt.Errorf("Keeper settlement task identity mismatch")
	}
	snapshot := TaskSettlementSnapshot{SessionID: sessionID, TaskID: taskID, SettlementID: hex.EncodeToString(row.SettlementId), Verdict: NormalizeTaskVerdict(row.Verdict.String()), SettlementHeight: NewUint64String(row.SettlementHeight), TaskFinalityHeight: NewUint64String(row.TaskFinalityHeight)}
	return snapshot, snapshot.Validate()
}

func (c *KeeperABCIClient) VerificationRound(ctx context.Context, taskID string, verifyRound uint32) (*taskv1.VerificationRoundState, error) {
	_, key, err := canonicalTaskKey(taskID)
	if err != nil {
		return nil, err
	}
	if verifyRound < 1 || verifyRound > 2 {
		return nil, fmt.Errorf("verification round must be 1 or 2")
	}
	var response taskv1.QueryVerificationRoundResponse
	if err := c.query(ctx, taskQuery+"VerificationRound", 0, &taskv1.QueryVerificationRoundRequest{TaskId: key, VerifyRound: verifyRound}, &response); err != nil {
		return nil, err
	}
	row := response.GetRound()
	if row == nil || !bytes.Equal(row.TaskId, key) || row.VerifyRound != verifyRound {
		return nil, fmt.Errorf("Keeper verification round identity mismatch")
	}
	return row, nil
}

func canonicalProfileVersionUint32(value string) (uint32, error) {
	trimmed := strings.TrimSpace(value)
	parsed, err := parseProfileVersion(trimmed, false)
	if err != nil || value != trimmed {
		return 0, fmt.Errorf("Keeper profile_version must be a canonical non-zero uint32")
	}
	return parsed, nil
}

type retryableError struct{ err error }

func Retryable(err error) error {
	if err == nil {
		return nil
	}
	return retryableError{err: err}
}
func (e retryableError) Error() string { return e.err.Error() }
func (e retryableError) Unwrap() error { return e.err }
func (retryableError) Retryable() bool { return true }
func IsRetryable(err error) bool {
	var marker interface{ Retryable() bool }
	return errors.As(err, &marker) && marker.Retryable()
}
