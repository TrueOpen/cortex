package builderclient

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/TrueOpen/cortex/internal/codec"
)

// Service requests outside the task-data RPCs: a LoRA download from a Task Builder's store (nexus
// lorastore) and a panel member's read of a Worker's /input/ or /lora/ data endpoint. Each is the
// task-data CORTEX_SERVICE request authentication (TaskDataRequestSigningHash) with its own
// rpc_method and body digest, carried as base64url (no padding) JSON in ServiceRequestAuthHeader.
// builder_operator_address names the party asked: the Builder, or the Worker for its data endpoint.
const (
	ServiceRequestAuthHeader  = "X-Trueopen-Request-Auth"
	ServiceRequestGetLoraFile = "/nexus.v1.LoraStore/GetLoraFile"
	ServiceRequestGetLoraMeta = "/nexus.v1.LoraStore/GetLoraMeta"
	ServiceRequestWorkerInput = "/cortex.v1.WorkerData/GetInput"
	ServiceRequestWorkerLora  = "/cortex.v1.WorkerData/GetLora"
	// LoraModelIDHeader and LoraProfileVersionHeader name the profile a LoRA download is for.
	LoraModelIDHeader        = "X-Lora-Model-Id"
	LoraProfileVersionHeader = "X-Lora-Profile-Version"
	// WorkerDataTaskHeader and WorkerDataSessionHeader bind LoRA and worker data reads to one task/session.
	WorkerDataTaskHeader    = "X-Trueopen-Task-Id"
	WorkerDataSessionHeader = "X-Trueopen-Session-Id"
)

// serviceRequestJSON is the header's JSON form (the nexus lorastore.RequestAuthJSON).
type serviceRequestJSON struct {
	SchemaVersion             uint32 `json:"schema_version"`
	ChainID                   string `json:"chain_id"`
	BuilderOperatorAddress    string `json:"builder_operator_address"`
	RPCMethod                 string `json:"rpc_method"`
	BodyDigest                string `json:"body_digest"`
	RequesterAddress          string `json:"requester_address"`
	ServiceAuthorizationNonce uint64 `json:"service_authorization_nonce"`
	RequestNonce              string `json:"request_nonce"`
	ExpiryHeight              uint64 `json:"expiry_height"`
	Signature                 string `json:"signature"`
}

// EncodeServiceRequestAuth writes a signed request as the header value.
func EncodeServiceRequestAuth(auth TaskDataRequestAuth) (string, error) {
	raw, err := json.Marshal(serviceRequestJSON{
		SchemaVersion: auth.SchemaVersion, ChainID: auth.ChainID, BuilderOperatorAddress: auth.BuilderAddress,
		RPCMethod: auth.Method, BodyDigest: hex.EncodeToString(auth.BodyDigest[:]), RequesterAddress: auth.Requester,
		ServiceAuthorizationNonce: auth.ServiceAuthorizationNonce, RequestNonce: hex.EncodeToString(auth.RequestNonce),
		ExpiryHeight: auth.ExpiresAtHeight, Signature: hex.EncodeToString(auth.Signature),
	})
	if err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(raw), nil
}

// DecodeServiceRequestAuth reads the header value.
func DecodeServiceRequestAuth(value string) (TaskDataRequestAuth, error) {
	raw, err := base64.RawURLEncoding.DecodeString(strings.TrimSpace(value))
	if err != nil {
		return TaskDataRequestAuth{}, fmt.Errorf("%s is not base64url", ServiceRequestAuthHeader)
	}
	var j serviceRequestJSON
	if err := json.Unmarshal(raw, &j); err != nil {
		return TaskDataRequestAuth{}, fmt.Errorf("%s: %w", ServiceRequestAuthHeader, err)
	}
	digest, err := hex.DecodeString(j.BodyDigest)
	if err != nil || len(digest) != 32 {
		return TaskDataRequestAuth{}, errors.New("body_digest is not 32 bytes of hex")
	}
	nonce, err := hex.DecodeString(j.RequestNonce)
	if err != nil {
		return TaskDataRequestAuth{}, errors.New("request_nonce is not hex")
	}
	signature, err := hex.DecodeString(j.Signature)
	if err != nil {
		return TaskDataRequestAuth{}, errors.New("signature is not hex")
	}
	auth := TaskDataRequestAuth{
		SchemaVersion: j.SchemaVersion, ChainID: j.ChainID, BuilderAddress: j.BuilderOperatorAddress, Method: j.RPCMethod,
		RequesterKind: TaskDataRequesterCortexService, Requester: j.RequesterAddress, ServiceAuthorizationNonce: j.ServiceAuthorizationNonce,
		RequestNonce: nonce, ExpiresAtHeight: j.ExpiryHeight, Signature: signature,
	}
	copy(auth.BodyDigest[:], digest)
	return auth, nil
}

// LoraDownloadBodyDigest is the body digest a LoRA download signs (nexus lorastore.DownloadBodyDigest):
// SHA-256 of "TRUEOPEN_LORA_FETCH_V1\n" rpc_method "\n" sha256 "\n" model id "\n" profile version.
func LoraDownloadBodyDigest(rpcMethod, sha256Hex, modelIDHex string, profileVersion uint32) codec.Hash {
	modelIDHex = strings.ToLower(strings.TrimPrefix(modelIDHex, "0x"))
	return codec.Hash(sha256.Sum256([]byte("TRUEOPEN_LORA_FETCH_V1\n" + rpcMethod + "\n" + sha256Hex + "\n" + modelIDHex + "\n" +
		strconv.FormatUint(uint64(profileVersion), 10))))
}

// WorkerDataBodyDigest is the body digest a read of a Worker's data endpoint signs: SHA-256 of
// "TRUEOPEN_WORKER_DATA_V1\n" rpc_method "\n" task id "\n" name, the name being the task id again
// for /input/ and the file's SHA-256 for /lora/.
func WorkerDataBodyDigest(rpcMethod, taskIDHex, name string) codec.Hash {
	return codec.Hash(sha256.Sum256([]byte("TRUEOPEN_WORKER_DATA_V1\n" + rpcMethod + "\n" + strings.ToLower(taskIDHex) + "\n" + name)))
}
