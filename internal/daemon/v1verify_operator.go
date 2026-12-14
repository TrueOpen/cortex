package daemon

import (
	"context"
	"encoding/hex"
	"fmt"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/TrueOpen/cortex/internal/chainclient"
	"github.com/TrueOpen/cortex/internal/codec"
	"github.com/TrueOpen/cortex/internal/config"
	"github.com/TrueOpen/cortex/internal/signer"
	"github.com/TrueOpen/cortex/internal/txclient"
)

// OperatorTx signs and broadcasts the operator's own Msgs (V1 package C
// operations: role lock, environment class, Verifier capacity, pause,
// reactivation) with the operator key, outside the running daemon: cortexd
// holds only its service key. It reuses the node endpoints, TLS trust and
// fee settings of the cortexd configuration.
type OperatorTx struct {
	Client  txclient.Client
	Address string
	FeeCap  txclient.Coin
}

// NewOperatorTx opens keyRef from the configured signer and builds a
// broadcaster that signs and pays as that key's address.
func NewOperatorTx(cfg config.Config, keyRef string, opts signer.OpenOptions) (OperatorTx, error) {
	if keyRef == "" {
		return OperatorTx{}, fmt.Errorf("the operator key ref is required")
	}
	if opts.HRP == "" {
		opts.HRP = bech32HRP(cfg.LocalIdentity.OperatorAddress)
	}
	if opts.PasswordEnv == "" && opts.PasswordFile == "" && !opts.PasswordStdin {
		opts.PasswordEnv, opts.PasswordFile, opts.PasswordStdin = cfg.Signer.PasswordEnv, cfg.Signer.PasswordFile, cfg.Signer.PasswordStdin
	}
	opts.KeyRefs = []signer.KeyRef{{Ref: keyRef}}
	s, err := signer.Open(cfg.Signer.URI, opts)
	if err != nil {
		return OperatorTx{}, fmt.Errorf("open the operator key: %w", err)
	}
	address := cfg.LocalIdentity.OperatorAddress
	if local, ok := s.(*signer.LocalSigner); ok {
		addr, loaded := local.AddressFor(keyRef)
		if !loaded {
			return OperatorTx{}, fmt.Errorf("the signer has no key %s", keyRef)
		}
		address = addr
	}
	transport, err := nodeHTTPTransport(cfg)
	if err != nil {
		return OperatorTx{}, err
	}
	keeper := chainclient.NewKeeperABCIClientWithTransport(cfg.Node.RPCEndpoint, transport)
	b := txclient.NewBroadcaster(txclient.BroadcasterConfig{
		Heights: keeper, ChainID: cfg.ChainID, GasPayer: address, MaxFeeAmount: cfg.Tx.MaxFeeAmount, FeeDenom: cfg.Tx.FeeDenom,
		MaxAttempts: cfg.Tx.MaxAttempts, PollAttempts: cfg.Tx.PollAttempts, PollInterval: time.Second, GasLimit: cfg.Tx.GasLimit,
		Signer:    txclient.NewCosmosSigner(txclient.CosmosSignerConfig{Client: s, KeyRef: keyRef, SignerAddress: address}),
		RPC:       txclient.NewCosmosHTTPClient(txclient.CosmosHTTPConfig{Endpoint: cfg.Node.RESTEndpoint, Transport: transport}),
		Confirmer: txclient.NewKeeperConfirmer(keeper),
	})
	return OperatorTx{Client: b, Address: address, FeeCap: txclient.Coin{Amount: cfg.Tx.MaxFeeAmount, Denom: cfg.Tx.FeeDenom}}, nil
}

// Submit sends one generated Msg of a V1 operator kind and waits for its
// inclusion.
func (o OperatorTx) Submit(ctx context.Context, kind txclient.Kind, msg proto.Message) (txclient.Observation, error) {
	payload, err := txclient.MarshalDispatchMessage(kind, msg)
	if err != nil {
		return txclient.Observation{}, err
	}
	digest := codec.HashWithDomain("TRUEOPEN_V1_OPERATOR_MSG_V1", payload)
	return o.Client.Submit(ctx, txclient.Request{TaskID: "operator-" + hex.EncodeToString(digest[:8]), Kind: kind, Payload: payload, FeeCap: o.FeeCap, MaterialDigest: digest})
}
