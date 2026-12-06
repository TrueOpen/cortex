package signer

import (
	"fmt"
	"strconv"
	"sync"

	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/reflect/protoregistry"

	// The chain's Msg types must be in the global registry so a request's type
	// URL resolves to the message its ProtoJSON payload is decoded into.
	_ "github.com/TrueOpen/cortex/proto/hub/v1"
	_ "github.com/TrueOpen/cortex/proto/task/v1"
)

// The in-process signer assembles the same SIGN_MODE_DIRECT transaction the
// remote signing service returns from /v1/sign/cosmos-tx, and the Node ante
// handler accepts (app/account_ante.go; wire shared/account_signing_v1.json
// "direct_sign_mode_transaction"):
//
//   - the account key is an eth_secp256k1 key, packed in AuthInfo as an Any of
//     ethSecp256k1PubKeyTypeURL over the 33-byte compressed point;
//   - the signature is exactly 64 bytes R||S with low S, over
//     keccak256(SignDoc), not SHA-256; the 65-byte R||S||V form is rejected;
//   - the transaction carries no extension option (a Web3 option would select
//     the EIP-712 path instead).
//
// Cosmos SDK transaction types are not vendored, so the four envelope messages
// (TxBody, AuthInfo, SignDoc, TxRaw) are written field by field with protowire.
// Fields are emitted in field-number order and proto3 zero values are omitted,
// which is the canonical encoding the chain re-derives the SignDoc from.
const (
	ethSecp256k1PubKeyTypeURL = "/cosmos.evm.crypto.v1.ethsecp256k1.PubKey"
	// signModeDirect is cosmos.tx.signing.v1beta1.SignMode SIGN_MODE_DIRECT.
	signModeDirect = 1
)

// buildCosmosTx returns the TxRaw bytes for req, signed by sign over
// keccak256(SignDoc). The caller has already validated req and resolved the
// key: compressedPubkey and signerAddress are that key's identity.
func buildCosmosTx(req CosmosTxRequest, compressedPubkey []byte, signerAddress string, sign func(digest []byte) ([]byte, error)) ([]byte, error) {
	if len(compressedPubkey) != 33 {
		return nil, fmt.Errorf("compressed public key must be 33 bytes")
	}
	body, err := cosmosTxBody(req)
	if err != nil {
		return nil, err
	}
	authInfo := cosmosAuthInfo(req, compressedPubkey, signerAddress)

	var signDoc []byte
	signDoc = appendBytesField(signDoc, 1, body)
	signDoc = appendBytesField(signDoc, 2, authInfo)
	signDoc = appendStringField(signDoc, 3, req.ChainID)
	signDoc = appendVarintField(signDoc, 4, req.AccountNumber)

	signature, err := sign(keccak256(signDoc))
	if err != nil {
		return nil, err
	}
	if len(signature) != 64 {
		return nil, fmt.Errorf("Cosmos transaction signature must be 64 bytes")
	}

	var txRaw []byte
	txRaw = appendBytesField(txRaw, 1, body)
	txRaw = appendBytesField(txRaw, 2, authInfo)
	// signatures is repeated bytes: one signer, one entry, always emitted.
	txRaw = protowire.AppendTag(txRaw, 3, protowire.BytesType)
	txRaw = protowire.AppendBytes(txRaw, signature)
	return txRaw, nil
}

// cosmosTxBody encodes TxBody {messages, memo, timeout_height}. Each message
// payload is ProtoJSON (txclient emits the generated types' ProtoJSON); it is
// decoded into the chain Msg its type URL names and re-encoded deterministically,
// so what is signed is the binary the chain decodes, not a JSON rendering.
func cosmosTxBody(req CosmosTxRequest) ([]byte, error) {
	var body []byte
	for _, message := range req.Messages {
		value, err := encodeChainMsg(message)
		if err != nil {
			return nil, err
		}
		body = appendBytesField(body, 1, anyBytes(message.TypeURL, value))
	}
	body = appendStringField(body, 2, req.Memo)
	body = appendVarintField(body, 3, req.TimeoutHeight)
	return body, nil
}

// cosmosAuthInfo encodes AuthInfo {signer_infos[0], fee}. The fee payer is
// omitted when it is the signer itself: the chain defaults the payer to the
// first signer, and the wire vector leaves it out.
func cosmosAuthInfo(req CosmosTxRequest, compressedPubkey []byte, signerAddress string) []byte {
	var pubkey []byte
	pubkey = appendBytesField(pubkey, 1, compressedPubkey)

	var single []byte
	single = appendVarintField(single, 1, signModeDirect)
	var modeInfo []byte
	modeInfo = appendBytesField(modeInfo, 1, single)

	var signerInfo []byte
	signerInfo = appendBytesField(signerInfo, 1, anyBytes(ethSecp256k1PubKeyTypeURL, pubkey))
	signerInfo = appendBytesField(signerInfo, 2, modeInfo)
	signerInfo = appendVarintField(signerInfo, 3, req.Sequence)

	var coin []byte
	coin = appendStringField(coin, 1, req.FeeDenom)
	coin = appendStringField(coin, 2, strconv.FormatUint(req.FeeAmount, 10))

	var fee []byte
	if req.FeeAmount != 0 {
		fee = appendBytesField(fee, 1, coin)
	}
	fee = appendVarintField(fee, 2, req.GasLimit)
	if req.FeePayer != signerAddress {
		fee = appendStringField(fee, 3, req.FeePayer)
	}
	fee = appendStringField(fee, 4, req.FeeGranter)

	var authInfo []byte
	authInfo = appendBytesField(authInfo, 1, signerInfo)
	authInfo = appendBytesField(authInfo, 2, fee)
	return authInfo
}

// encodeChainMsg decodes one ProtoJSON payload into the chain Msg named by its
// type URL and returns its deterministic binary encoding. Only request types
// of a registered Msg service are accepted: a signer must not put arbitrary
// registry types on chain under the node's service key. Unknown JSON fields
// are refused rather than dropped, so nothing the caller meant to sign is
// silently lost.
func encodeChainMsg(message CosmosMessage) ([]byte, error) {
	fullName := protoreflect.FullName(message.TypeURL[1:])
	if _, ok := chainMsgTypes()[fullName]; !ok || "/"+string(fullName) != message.TypeURL {
		return nil, fmt.Errorf("%w: %q is not a chain Msg type", ErrRejected, message.TypeURL)
	}
	messageType, err := protoregistry.GlobalTypes.FindMessageByName(fullName)
	if err != nil {
		return nil, fmt.Errorf("%w: %q is not a registered message type", ErrRejected, message.TypeURL)
	}
	msg := messageType.New().Interface()
	if err := protojson.Unmarshal(message.Value, msg); err != nil {
		return nil, fmt.Errorf("%w: decode %s ProtoJSON payload: %v", ErrRejected, message.TypeURL, err)
	}
	value, err := proto.MarshalOptions{Deterministic: true}.Marshal(msg)
	if err != nil {
		return nil, fmt.Errorf("encode %s: %w", message.TypeURL, err)
	}
	return value, nil
}

var (
	chainMsgTypesOnce sync.Once
	chainMsgTypesSet  map[protoreflect.FullName]struct{}
)

// chainMsgTypes is the request type of every rpc of every `Msg` service in the
// linked chain descriptors (hub.v1.Msg, task.v1.Msg).
func chainMsgTypes() map[protoreflect.FullName]struct{} {
	chainMsgTypesOnce.Do(func() {
		chainMsgTypesSet = make(map[protoreflect.FullName]struct{})
		protoregistry.GlobalFiles.RangeFiles(func(file protoreflect.FileDescriptor) bool {
			services := file.Services()
			for i := 0; i < services.Len(); i++ {
				service := services.Get(i)
				if service.Name() != "Msg" {
					continue
				}
				methods := service.Methods()
				for j := 0; j < methods.Len(); j++ {
					chainMsgTypesSet[methods.Get(j).Input().FullName()] = struct{}{}
				}
			}
			return true
		})
	})
	return chainMsgTypesSet
}

// anyBytes encodes google.protobuf.Any {type_url, value}.
func anyBytes(typeURL string, value []byte) []byte {
	var out []byte
	out = appendStringField(out, 1, typeURL)
	out = appendBytesField(out, 2, value)
	return out
}

func appendBytesField(b []byte, number protowire.Number, value []byte) []byte {
	if len(value) == 0 {
		return b
	}
	b = protowire.AppendTag(b, number, protowire.BytesType)
	return protowire.AppendBytes(b, value)
}

func appendStringField(b []byte, number protowire.Number, value string) []byte {
	if value == "" {
		return b
	}
	b = protowire.AppendTag(b, number, protowire.BytesType)
	return protowire.AppendString(b, value)
}

func appendVarintField(b []byte, number protowire.Number, value uint64) []byte {
	if value == 0 {
		return b
	}
	b = protowire.AppendTag(b, number, protowire.VarintType)
	return protowire.AppendVarint(b, value)
}
