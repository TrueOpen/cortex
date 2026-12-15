package main

import (
	"context"
	"encoding/hex"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/cobra"
	"google.golang.org/protobuf/proto"

	"github.com/TrueOpen/cortex/internal/config"
	"github.com/TrueOpen/cortex/internal/daemon"
	"github.com/TrueOpen/cortex/internal/signer"
	"github.com/TrueOpen/cortex/internal/txclient"
	hubv1 "github.com/TrueOpen/cortex/proto/hub/v1"
	taskv1 "github.com/TrueOpen/cortex/proto/task/v1"
)

// newOperatorCommand is the operator's V1 Verifier operations (package C):
// MsgSwitchServiceRoleLock, MsgDeclareOperatorEnvClass, MsgSetVerifierCapacity,
// MsgSetVerifierServicePause and MsgReactivateVerifier. They are signed by
// the operator key, which cortexd never loads, so these commands sign and
// broadcast themselves with the node endpoints of the cortexd configuration.
func newOperatorCommand(stdout io.Writer) *cobra.Command {
	var configPath, keyRef, passwordFile string
	cmd := helpOnEmpty("operator", "Operator-signed V1 Verifier transactions (role lock, environment class, capacity, pause, reactivation)")
	cmd.PersistentFlags().StringVar(&configPath, "config", "", "cortexd configuration (node endpoints, chain id, fees, signer URI)")
	cmd.PersistentFlags().StringVar(&keyRef, "key-ref", "operator.json", "the operator key in the configured signer")
	cmd.PersistentFlags().StringVar(&passwordFile, "password-file", "", "password file of the operator key (default: the configured signer's)")
	send := func(cmd *cobra.Command, kind txclient.Kind, build func(operator string) (proto.Message, error)) error {
		if strings.TrimSpace(configPath) == "" {
			return fmt.Errorf("--config is required")
		}
		cfg, err := config.LoadFileWithOverrides(configPath, nil)
		if err != nil {
			return err
		}
		op, err := daemon.NewOperatorTx(cfg, keyRef, signer.OpenOptions{PasswordFile: passwordFile})
		if err != nil {
			return err
		}
		if op.Address != cfg.LocalIdentity.OperatorAddress {
			return fmt.Errorf("key %s is %s, the configured operator is %s", keyRef, op.Address, cfg.LocalIdentity.OperatorAddress)
		}
		msg, err := build(op.Address)
		if err != nil {
			return err
		}
		ctx, cancel := context.WithTimeout(cmd.Context(), 2*time.Minute)
		defer cancel()
		obs, err := op.Submit(ctx, kind, msg)
		if err != nil {
			return err
		}
		if obs.Rejected || !obs.Accepted {
			return fmt.Errorf("%s refused: %s", kind, obs.RejectReason)
		}
		_, err = fmt.Fprintf(stdout, "%s accepted tx=%s height=%d\n", kind, obs.TxHash, obs.IncludedHeight)
		return err
	}
	cmd.AddCommand(&cobra.Command{
		Use: "switch-role-lock verifier|worker", Short: "Lock the operator's one-way V1 role", Args: cobra.ExactArgs(1),
		RunE: func(c *cobra.Command, args []string) error {
			return send(c, txclient.MsgSwitchServiceRoleLock, func(op string) (proto.Message, error) {
				role := hubv1.ServiceRoleLockV1_SERVICE_ROLE_LOCK_V1_UNSPECIFIED
				switch strings.ToLower(args[0]) {
				case "verifier":
					role = hubv1.ServiceRoleLockV1_SERVICE_ROLE_LOCK_V1_VERIFIER
				case "worker":
					role = hubv1.ServiceRoleLockV1_SERVICE_ROLE_LOCK_V1_WORKER
				default:
					return nil, fmt.Errorf("role must be verifier or worker")
				}
				return &hubv1.MsgSwitchServiceRoleLock{OperatorAddress: op, NewRole: role}, nil
			})
		},
	})
	cmd.AddCommand(&cobra.Command{
		Use: "declare-env-class ENV_CLASS_ID MODEL_ID_HEX", Short: "Declare the operator's environment class (joins the class's panel pool when Verifier-locked)", Args: cobra.ExactArgs(2),
		RunE: func(c *cobra.Command, args []string) error {
			return send(c, txclient.MsgDeclareOperatorEnvClass, func(op string) (proto.Message, error) {
				model, err := hex.DecodeString(strings.TrimPrefix(args[1], "0x"))
				if err != nil || len(model) != 32 {
					return nil, fmt.Errorf("model id must be 32 bytes of hex")
				}
				return &taskv1.MsgDeclareOperatorEnvClass{OperatorAddress: op, EnvClassId: args[0], ModelId: model}, nil
			})
		},
	})
	cmd.AddCommand(&cobra.Command{
		Use: "set-verifier-capacity N", Short: "Set the Verifier's in-flight capacity", Args: cobra.ExactArgs(1),
		RunE: func(c *cobra.Command, args []string) error {
			return send(c, txclient.MsgSetVerifierCapacity, func(op string) (proto.Message, error) {
				n, err := strconv.ParseUint(args[0], 10, 32)
				if err != nil || n == 0 {
					return nil, fmt.Errorf("capacity must be a positive integer")
				}
				return &hubv1.MsgSetVerifierCapacity{OperatorAddress: op, MaxConcurrentVerifications: uint32(n)}, nil
			})
		},
	})
	cmd.AddCommand(&cobra.Command{
		Use: "set-verifier-pause true|false", Short: "Pause or resume the Verifier's draws", Args: cobra.ExactArgs(1),
		RunE: func(c *cobra.Command, args []string) error {
			return send(c, txclient.MsgSetVerifierServicePause, func(op string) (proto.Message, error) {
				paused, err := strconv.ParseBool(args[0])
				if err != nil {
					return nil, fmt.Errorf("pause must be true or false")
				}
				return &hubv1.MsgSetVerifierServicePause{OperatorAddress: op, Paused: paused}, nil
			})
		},
	})
	cmd.AddCommand(&cobra.Command{
		Use: "reactivate-verifier", Short: "Return the Verifier to the pool after its suspension ended", Args: cobra.NoArgs,
		RunE: func(c *cobra.Command, _ []string) error {
			return send(c, txclient.MsgReactivateVerifier, func(op string) (proto.Message, error) {
				return &hubv1.MsgReactivateVerifier{OperatorAddress: op}, nil
			})
		},
	})
	return cmd
}
