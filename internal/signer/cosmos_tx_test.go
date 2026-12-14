package signer

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/reflect/protoregistry"

	"github.com/TrueOpen/cortex/internal/codec"
	"github.com/TrueOpen/cortex/internal/wirevectors"
	hubv1 "github.com/TrueOpen/cortex/proto/hub/v1"
	taskv1 "github.com/TrueOpen/cortex/proto/task/v1"
)

// accountSigningVector is wire's shared/account_signing_v1.json: the account key
// and the SIGN_MODE_DIRECT transaction the Node ante handler accepts.
type accountSigningVector struct {
	Account struct {
		AccountBech32 string `json:"account_bech32"`
		PrivateKey    string `json:"private_key"`
		PubCompressed string `json:"pub_compressed"`
	} `json:"account"`
	Direct struct {
		AccountNumber    string `json:"account_number"`
		AuthInfoBytesHex string `json:"auth_info_bytes_hex"`
		BodyBytesHex     string `json:"body_bytes_hex"`
		ChainID          string `json:"chain_id"`
		FeeAmount        string `json:"fee_amount"`
		FeeDenom         string `json:"fee_denom"`
		Gas              string `json:"gas"`
		Keccak256SignDoc string `json:"keccak256_sign_doc"`
		MsgTypeURL       string `json:"msg_type_url"`
		PubkeyTypeURL    string `json:"pubkey_type_url"`
		Sequence         string `json:"sequence"`
		SignDocBytesHex  string `json:"sign_doc_bytes_hex"`
		Signature64      string `json:"signature_64"`
		SignerAddress    string `json:"signer_address"`
		TxRawHex         string `json:"tx_raw_hex"`
	} `json:"direct_sign_mode_transaction"`
}

func loadAccountSigningVector(t *testing.T) accountSigningVector {
	t.Helper()
	raw, err := wirevectors.File("shared/account_signing_v1.json")
	if err != nil {
		t.Fatal(err)
	}
	var vector accountSigningVector
	if err := json.Unmarshal(raw, &vector); err != nil {
		t.Fatal(err)
	}
	return vector
}

// vectorSigner holds the wire account key under ref "service.json".
func vectorSigner(t *testing.T, privateKeyHex string) *LocalSigner {
	t.Helper()
	private, err := parsePrivateKeyHex(privateKeyHex)
	if err != nil {
		t.Fatal(err)
	}
	return &LocalSigner{hrp: "trueopen", keys: map[string]*Key{"service.json": {Ref: "service.json", private: private}}}
}

func mustUint(t *testing.T, s string) uint64 {
	t.Helper()
	v, err := strconv.ParseUint(s, 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func protoJSON(t *testing.T, msg proto.Message) json.RawMessage {
	t.Helper()
	raw, err := protojson.MarshalOptions{UseProtoNames: true}.Marshal(msg)
	if err != nil {
		t.Fatal(err)
	}
	var compact bytes.Buffer
	if err := json.Compact(&compact, raw); err != nil {
		t.Fatal(err)
	}
	return compact.Bytes()
}

// TestLocalSignerCosmosTxMatchesWireDirectSignVector pins the key, address,
// pubkey Any, SignDoc, keccak256 digest, signature and TxRaw conventions to the
// wire vector the Node signature path is derived from. RFC 6979 makes the
// signature deterministic, so the TxRaw must match byte for byte.
func TestLocalSignerCosmosTxMatchesWireDirectSignVector(t *testing.T) {
	vector := loadAccountSigningVector(t)
	d := vector.Direct
	if d.PubkeyTypeURL != ethSecp256k1PubKeyTypeURL {
		t.Fatalf("vector pubkey type URL = %q, want %q", d.PubkeyTypeURL, ethSecp256k1PubKeyTypeURL)
	}
	local := vectorSigner(t, vector.Account.PrivateKey)
	if address, _ := local.AddressFor("service.json"); address != vector.Account.AccountBech32 || address != d.SignerAddress {
		t.Fatalf("address = %q, want %q", address, vector.Account.AccountBech32)
	}
	if keys := local.Keys(); keys[0].CompressedPubkey != vector.Account.PubCompressed {
		t.Fatalf("pubkey = %s, want %s", keys[0].CompressedPubkey, vector.Account.PubCompressed)
	}

	req := CosmosTxRequest{
		KeyRef: "service.json", ExpectedSignerAddress: d.SignerAddress,
		ChainID: d.ChainID, AccountNumber: mustUint(t, d.AccountNumber), Sequence: mustUint(t, d.Sequence),
		GasLimit: mustUint(t, d.Gas), FeeAmount: mustUint(t, d.FeeAmount), FeeDenom: d.FeeDenom, FeePayer: d.SignerAddress,
		Messages: []CosmosMessage{{TypeURL: d.MsgTypeURL, Value: protoJSON(t, &taskv1.MsgCreateSession{SignerAddress: d.SignerAddress})}},
	}
	txRaw, err := local.SignCosmosTx(context.Background(), req)
	if err != nil {
		t.Fatalf("SignCosmosTx: %v", err)
	}
	if got := hex.EncodeToString(txRaw); got != d.TxRawHex {
		t.Fatalf("tx_raw =\n%s\nwant\n%s", got, d.TxRawHex)
	}

	parsed := parseTxRaw(t, txRaw)
	if hex.EncodeToString(parsed.body) != d.BodyBytesHex || hex.EncodeToString(parsed.authInfo) != d.AuthInfoBytesHex {
		t.Fatalf("body/auth_info differ from the vector")
	}
	signDoc := directSignDoc(parsed.body, parsed.authInfo, req.ChainID, req.AccountNumber)
	if hex.EncodeToString(signDoc) != d.SignDocBytesHex {
		t.Fatalf("sign doc differs from the vector")
	}
	if hex.EncodeToString(keccak256(signDoc)) != d.Keccak256SignDoc {
		t.Fatalf("keccak256(sign doc) differs from the vector")
	}
	if hex.EncodeToString(parsed.signature) != d.Signature64 {
		t.Fatalf("signature differs from the vector")
	}
	if err := VerifyDigestSignature(vector.Account.PubCompressed, codec.Hash(keccak256(signDoc)), parsed.signature); err != nil {
		t.Fatalf("signature does not verify over keccak256(SignDoc): %v", err)
	}
	// The vector's first negative case: the chain does not accept a signature
	// over sha256(SignDoc), and this one must not be one.
	if err := VerifyDigestSignature(vector.Account.PubCompressed, codec.Hash(sha256.Sum256(signDoc)), parsed.signature); err == nil {
		t.Fatalf("signature also verifies over sha256(SignDoc)")
	}
}

// devsignerTxRaw is the transaction assembly of the devnet remote signer
// (imgvid-check tests/devnet-diffusion/devsigner_main.go, /v1/sign/cosmos-tx),
// whose every transaction the devnet chain accepted. It is kept here verbatim
// in structure, as an independent reference the in-process signer must agree
// with byte for byte.
func devsignerTxRaw(t *testing.T, ls *LocalSigner, req CosmosTxRequest) []byte {
	t.Helper()
	var pubHex, addr string
	for _, k := range ls.Keys() {
		if k.Ref == req.KeyRef {
			pubHex, addr = k.CompressedPubkey, k.Address
		}
	}
	pub := mustHex(t, pubHex)
	devAny := func(typeURL string, value []byte) []byte {
		var b []byte
		b = protowire.AppendTag(b, 1, protowire.BytesType)
		b = protowire.AppendString(b, typeURL)
		b = protowire.AppendTag(b, 2, protowire.BytesType)
		b = protowire.AppendBytes(b, value)
		return b
	}
	var body []byte
	for _, m := range req.Messages {
		mt, err := protoregistry.GlobalTypes.FindMessageByURL(m.TypeURL)
		if err != nil {
			t.Fatal(err)
		}
		msg := mt.New().Interface()
		if err := protojson.Unmarshal(m.Value, msg); err != nil {
			t.Fatal(err)
		}
		value, err := proto.MarshalOptions{Deterministic: true}.Marshal(msg)
		if err != nil {
			t.Fatal(err)
		}
		body = protowire.AppendTag(body, 1, protowire.BytesType)
		body = protowire.AppendBytes(body, devAny(m.TypeURL, value))
	}
	if req.Memo != "" {
		body = protowire.AppendTag(body, 2, protowire.BytesType)
		body = protowire.AppendString(body, req.Memo)
	}
	if req.TimeoutHeight != 0 {
		body = protowire.AppendTag(body, 3, protowire.VarintType)
		body = protowire.AppendVarint(body, req.TimeoutHeight)
	}
	var pk []byte
	pk = protowire.AppendTag(pk, 1, protowire.BytesType)
	pk = protowire.AppendBytes(pk, pub)
	var single []byte
	single = protowire.AppendTag(single, 1, protowire.VarintType)
	single = protowire.AppendVarint(single, 1)
	var mode []byte
	mode = protowire.AppendTag(mode, 1, protowire.BytesType)
	mode = protowire.AppendBytes(mode, single)
	var si []byte
	si = protowire.AppendTag(si, 1, protowire.BytesType)
	si = protowire.AppendBytes(si, devAny("/cosmos.evm.crypto.v1.ethsecp256k1.PubKey", pk))
	si = protowire.AppendTag(si, 2, protowire.BytesType)
	si = protowire.AppendBytes(si, mode)
	if req.Sequence != 0 {
		si = protowire.AppendTag(si, 3, protowire.VarintType)
		si = protowire.AppendVarint(si, req.Sequence)
	}
	var fee []byte
	if req.FeeAmount != 0 {
		var coin []byte
		coin = protowire.AppendTag(coin, 1, protowire.BytesType)
		coin = protowire.AppendString(coin, req.FeeDenom)
		coin = protowire.AppendTag(coin, 2, protowire.BytesType)
		coin = protowire.AppendString(coin, strconv.FormatUint(req.FeeAmount, 10))
		fee = protowire.AppendTag(fee, 1, protowire.BytesType)
		fee = protowire.AppendBytes(fee, coin)
	}
	fee = protowire.AppendTag(fee, 2, protowire.VarintType)
	fee = protowire.AppendVarint(fee, req.GasLimit)
	if req.FeePayer != "" && req.FeePayer != addr {
		fee = protowire.AppendTag(fee, 3, protowire.BytesType)
		fee = protowire.AppendString(fee, req.FeePayer)
	}
	if req.FeeGranter != "" {
		fee = protowire.AppendTag(fee, 4, protowire.BytesType)
		fee = protowire.AppendString(fee, req.FeeGranter)
	}
	var auth []byte
	auth = protowire.AppendTag(auth, 1, protowire.BytesType)
	auth = protowire.AppendBytes(auth, si)
	auth = protowire.AppendTag(auth, 2, protowire.BytesType)
	auth = protowire.AppendBytes(auth, fee)
	var doc []byte
	doc = protowire.AppendTag(doc, 1, protowire.BytesType)
	doc = protowire.AppendBytes(doc, body)
	doc = protowire.AppendTag(doc, 2, protowire.BytesType)
	doc = protowire.AppendBytes(doc, auth)
	doc = protowire.AppendTag(doc, 3, protowire.BytesType)
	doc = protowire.AppendString(doc, req.ChainID)
	if req.AccountNumber != 0 {
		doc = protowire.AppendTag(doc, 4, protowire.VarintType)
		doc = protowire.AppendVarint(doc, req.AccountNumber)
	}
	sig, err := ls.SignDigest(context.Background(), DigestRequest{KeyRef: req.KeyRef, ExpectedSignerAddress: req.ExpectedSignerAddress, Digest: codec.Hash(keccak256(doc))})
	if err != nil {
		t.Fatal(err)
	}
	var raw []byte
	raw = protowire.AppendTag(raw, 1, protowire.BytesType)
	raw = protowire.AppendBytes(raw, body)
	raw = protowire.AppendTag(raw, 2, protowire.BytesType)
	raw = protowire.AppendBytes(raw, auth)
	raw = protowire.AppendTag(raw, 3, protowire.BytesType)
	raw = protowire.AppendBytes(raw, sig)
	return raw
}

func cosmosTxTestCases(t *testing.T, address string) map[string]CosmosTxRequest {
	t.Helper()
	opening := CosmosMessage{TypeURL: "/task.v1.MsgSubmitAnchorOpening", Value: protoJSON(t, &taskv1.MsgSubmitAnchorOpening{
		TaskId: bytes.Repeat([]byte{0xab}, 32), Positions: []uint64{3, 17, 250}, OpeningHash: bytes.Repeat([]byte{0x11}, 32),
		OpeningSizeBytes: 123456, OpeningUri: "https://da.example/opening/1", SubmitterAddress: address,
		AnchorCommitUri: "https://da.example/commit/1",
	})}
	support := CosmosMessage{TypeURL: "/hub.v1.MsgBatchConfirmModelSupport", Value: protoJSON(t, &hubv1.MsgBatchConfirmModelSupport{
		EpochIndex: 42, SubmitterAddress: address,
	})}
	base := CosmosTxRequest{
		KeyRef: "service.json", ExpectedSignerAddress: address, ChainID: "trueopen-devnet-1",
		AccountNumber: 12, Sequence: 345, GasLimit: 250000, FeeAmount: 1000000, FeeDenom: "uusdc", FeePayer: address,
		Messages: []CosmosMessage{opening},
	}
	withMemo := base
	withMemo.Memo, withMemo.TimeoutHeight = "anchor opening", 987654
	granted := base
	granted.FeeGranter = "trueopen1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqgranter"
	otherPayer := base
	otherPayer.FeePayer = "trueopen1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqpayer"
	fresh := base
	fresh.AccountNumber, fresh.Sequence = 0, 0
	multi := base
	multi.Messages = []CosmosMessage{opening, support}
	// The compact form txclient emits and an equivalent payload with JSON
	// names and whitespace sign the same binary message.
	jsonNames := base
	jsonNames.Messages = []CosmosMessage{{TypeURL: "/hub.v1.MsgBatchConfirmModelSupport", Value: json.RawMessage(`{ "epochIndex": "42", "submitterAddress": "` + address + `" }`)}}
	// I3 item 2: a chain whose minimum gas price is 0 is paid a fee of 0: no fee coin.
	zeroFee := base
	zeroFee.FeeAmount = 0
	return map[string]CosmosTxRequest{
		"anchor opening": base, "memo and timeout height": withMemo, "fee granter": granted,
		"third-party fee payer": otherPayer, "new account": fresh, "two messages": multi, "json names": jsonNames,
		"zero fee": zeroFee,
	}
}

// TestLocalSignerCosmosTxMatchesDevsigner checks the in-process signer against
// the devnet remote signer's assembly for every envelope field it can set.
func TestLocalSignerCosmosTxMatchesDevsigner(t *testing.T) {
	vector := loadAccountSigningVector(t)
	local := vectorSigner(t, vector.Account.PrivateKey)
	address := vector.Account.AccountBech32
	for name, req := range cosmosTxTestCases(t, address) {
		t.Run(name, func(t *testing.T) {
			got, err := local.SignCosmosTx(context.Background(), req)
			if err != nil {
				t.Fatalf("SignCosmosTx: %v", err)
			}
			if want := devsignerTxRaw(t, local, req); !bytes.Equal(got, want) {
				t.Fatalf("tx_raw =\n%x\nwant (devsigner)\n%x", got, want)
			}
			parsed := parseTxRaw(t, got)
			digest := codec.Hash(keccak256(directSignDoc(parsed.body, parsed.authInfo, req.ChainID, req.AccountNumber)))
			if err := VerifyDigestSignature(vector.Account.PubCompressed, digest, parsed.signature); err != nil {
				t.Fatalf("signature does not verify over keccak256(SignDoc): %v", err)
			}
		})
	}
}

// TestLocalSignerCosmosTxEqualsRemoteClientResult pins the response contract:
// Client.SignCosmosTx returns the base64-decoded tx_raw of the service, and the
// in-process signer must return those same bytes, not a signature or a
// re-encoding.
func TestLocalSignerCosmosTxEqualsRemoteClientResult(t *testing.T) {
	dir := keystoreDir(t, "service.json")
	local, err := NewLocalSigner(dir, []byte(web3Password), "trueopen", []KeyRef{{Ref: "service.json"}})
	if err != nil {
		t.Fatalf("NewLocalSigner: %v", err)
	}
	address, _ := local.AddressFor("service.json")
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/sign/cosmos-tx" {
			http.NotFound(w, r)
			return
		}
		var req CosmosTxRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		raw := devsignerTxRaw(t, local, req)
		parsed := parseTxRaw(t, raw)
		_ = json.NewEncoder(w).Encode(signResponse{
			Signature: hex.EncodeToString(parsed.signature), TxRaw: base64.StdEncoding.EncodeToString(raw), SignerAddress: address,
		})
	}))
	defer server.Close()
	remote := NewClient(ClientConfig{Endpoint: server.URL})
	for name, req := range cosmosTxTestCases(t, address) {
		t.Run(name, func(t *testing.T) {
			want, err := remote.SignCosmosTx(context.Background(), req)
			if err != nil {
				t.Fatalf("Client.SignCosmosTx: %v", err)
			}
			got, err := local.SignCosmosTx(context.Background(), req)
			if err != nil {
				t.Fatalf("LocalSigner.SignCosmosTx: %v", err)
			}
			if !bytes.Equal(got, want) {
				t.Fatalf("local tx_raw differs from the remote client's")
			}
		})
	}
}

func TestLocalSignerCosmosTxRefusals(t *testing.T) {
	vector := loadAccountSigningVector(t)
	local := vectorSigner(t, vector.Account.PrivateKey)
	address := vector.Account.AccountBech32
	valid := cosmosTxTestCases(t, address)["anchor opening"]
	for name, test := range map[string]struct {
		mutate   func(*CosmosTxRequest)
		rejected bool
		want     string
	}{
		"wrong expected signer": {func(r *CosmosTxRequest) { r.ExpectedSignerAddress = "trueopen1other" }, true, "signer address mismatch"},
		"unknown key":           {func(r *CosmosTxRequest) { r.KeyRef = "absent.json" }, true, "no key"},
		"non-Msg registry type": {func(r *CosmosTxRequest) {
			r.Messages = []CosmosMessage{{TypeURL: "/task.v1.InferReceiptV3", Value: json.RawMessage(`{}`)}}
		}, true, "not a chain Msg type"},
		"unregistered type": {func(r *CosmosTxRequest) {
			r.Messages = []CosmosMessage{{TypeURL: "/task.v1.MsgDoesNotExist", Value: json.RawMessage(`{}`)}}
		}, true, "not a chain Msg type"},
		"type URL with a host": {func(r *CosmosTxRequest) {
			r.Messages = []CosmosMessage{{TypeURL: "/type.googleapis.com/task.v1.MsgSubmitAnchorOpening", Value: valid.Messages[0].Value}}
		}, true, "not a chain Msg type"},
		"unknown JSON field": {func(r *CosmosTxRequest) {
			r.Messages = []CosmosMessage{{TypeURL: "/task.v1.MsgSubmitAnchorOpening", Value: json.RawMessage(`{"submitter_address":"x","not_a_field":1}`)}}
		}, true, "decode"},
		"no messages":   {func(r *CosmosTxRequest) { r.Messages = nil }, false, "at least one Cosmos message"},
		"no chain id":   {func(r *CosmosTxRequest) { r.ChainID = "" }, false, "Cosmos chain"},
		"no gas limit":  {func(r *CosmosTxRequest) { r.GasLimit = 0 }, false, "Cosmos chain"},
		"bad fee denom": {func(r *CosmosTxRequest) { r.FeeDenom = "" }, false, "Cosmos chain"},
	} {
		t.Run(name, func(t *testing.T) {
			req := valid
			req.Messages = append([]CosmosMessage(nil), valid.Messages...)
			test.mutate(&req)
			_, err := local.SignCosmosTx(context.Background(), req)
			if err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("SignCosmosTx error = %v, want %q", err, test.want)
			}
			if test.rejected && !errors.Is(err, ErrRejected) {
				t.Fatalf("SignCosmosTx error = %v, want ErrRejected", err)
			}
		})
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := local.SignCosmosTx(ctx, valid); !errors.Is(err, context.Canceled) {
		t.Fatalf("SignCosmosTx error = %v, want the cancelled context", err)
	}
}

// Every request type of the linked Msg services resolves, including the one
// the diffusion Worker could not submit with a file:// keystore.
func TestChainMsgTypesCoverTheMsgServices(t *testing.T) {
	types := chainMsgTypes()
	for _, name := range []string{
		"task.v1.MsgSubmitAnchorOpening", "task.v1.MsgSubmitVerifyCommit", "task.v1.MsgSubmitVerifyResult",
		"task.v1.MsgClaimDispatchCompensation", "task.v1.MsgReportDataUnavailable", "hub.v1.MsgBatchConfirmModelSupport",
	} {
		if _, ok := types[protoreflect.FullName(name)]; !ok {
			t.Errorf("%s is not an accepted chain Msg type", name)
		}
	}
	if _, ok := types[protoreflect.FullName("task.v1.InferReceiptV3")]; ok {
		t.Errorf("a non-Msg type is accepted")
	}
}

type parsedTxRaw struct {
	body, authInfo, signature []byte
}

// parseTxRaw splits TxRaw {body_bytes, auth_info_bytes, signatures} and
// insists on exactly one signature.
func parseTxRaw(t *testing.T, raw []byte) parsedTxRaw {
	t.Helper()
	var out parsedTxRaw
	signatures := 0
	for len(raw) > 0 {
		number, kind, n := protowire.ConsumeTag(raw)
		if n < 0 || kind != protowire.BytesType {
			t.Fatalf("malformed TxRaw")
		}
		raw = raw[n:]
		value, m := protowire.ConsumeBytes(raw)
		if m < 0 {
			t.Fatalf("malformed TxRaw")
		}
		raw = raw[m:]
		switch number {
		case 1:
			out.body = value
		case 2:
			out.authInfo = value
		case 3:
			out.signature = value
			signatures++
		default:
			t.Fatalf("unexpected TxRaw field %d", number)
		}
	}
	if signatures != 1 || len(out.signature) != 64 {
		t.Fatalf("TxRaw carries %d signatures (%d bytes), want one 64-byte signature", signatures, len(out.signature))
	}
	return out
}

// directSignDoc rebuilds SignDoc {body_bytes, auth_info_bytes, chain_id,
// account_number} the way the chain does, from the TxRaw parts.
func directSignDoc(body, authInfo []byte, chainID string, accountNumber uint64) []byte {
	var doc []byte
	doc = protowire.AppendTag(doc, 1, protowire.BytesType)
	doc = protowire.AppendBytes(doc, body)
	doc = protowire.AppendTag(doc, 2, protowire.BytesType)
	doc = protowire.AppendBytes(doc, authInfo)
	doc = protowire.AppendTag(doc, 3, protowire.BytesType)
	doc = protowire.AppendString(doc, chainID)
	if accountNumber != 0 {
		doc = protowire.AppendTag(doc, 4, protowire.VarintType)
		doc = protowire.AppendVarint(doc, accountNumber)
	}
	return doc
}
