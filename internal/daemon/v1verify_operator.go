package daemon

import (
	"context"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"google.golang.org/protobuf/proto"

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
	keeper, err := newNodeKeeperClient(cfg, transport)
	if err != nil {
		return OperatorTx{}, err
	}
	b := txclient.NewBroadcaster(txclient.BroadcasterConfig{
		Heights: keeper, ChainID: cfg.ChainID, GasPayer: address, MaxFeeAmount: cfg.Tx.MaxFeeAmount, FeeDenom: cfg.Tx.FeeDenom,
		MaxAttempts: cfg.Tx.MaxAttempts, PollAttempts: cfg.Tx.PollAttempts, PollInterval: time.Second, GasLimit: cfg.Tx.GasLimit, RebroadcastBlocks: cfg.Tx.RebroadcastBlocks,
		GasPrice:  cfg.Tx.GasPriceRat(),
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

// LoadReferenceOperatorKey opens the reference Verifier's operator key
// (v1_verify.reference_operator_key_file / _password_file, LEAD_DECISIONS 第 7
// 条): both must be regular files (not links) that only their owner can read
// or write (0600 or stricter), the key must be the configured operator's, and
// nothing about it but the address is ever logged.
func LoadReferenceOperatorKey(keyFile, passwordFile, operator string) (signer.Signer, string, error) {
	for _, f := range []string{keyFile, passwordFile} {
		if err := checkOwnerOnlyFile(f); err != nil {
			return nil, "", err
		}
	}
	ref := filepath.Base(keyFile)
	s, err := signer.Open("file://"+filepath.Dir(keyFile), signer.OpenOptions{PasswordFile: passwordFile, HRP: bech32HRP(operator),
		KeyRefs: []signer.KeyRef{{Ref: ref}}})
	if err != nil {
		// The signer's own error names neither the password nor the key.
		return nil, "", fmt.Errorf("open the reference operator key: %w", err)
	}
	local, ok := s.(*signer.LocalSigner)
	if !ok {
		return nil, "", fmt.Errorf("the reference operator key must be a local keystore file")
	}
	if addr, loaded := local.AddressFor(ref); !loaded || addr != operator {
		return nil, "", fmt.Errorf("the reference operator key is not the key of operator %s", operator)
	}
	return s, ref, nil
}

func checkOwnerOnlyFile(path string) error {
	info, err := os.Lstat(path)
	if err != nil {
		return fmt.Errorf("reference operator key material: %w", err)
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("reference operator key material %s must be a regular file, not a link or directory", path)
	}
	if perm := info.Mode().Perm(); perm&0o077 != 0 {
		return fmt.Errorf("reference operator key material %s has mode %04o: it must be readable by its owner only (0600)", path, perm)
	}
	return nil
}
