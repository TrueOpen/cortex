package config

import (
	"path/filepath"
	"testing"
)

const txPollAttemptsBase = `
chain_id: trueopen-devnet-1
admin:
  uds_path: /tmp/cortexd.sock
model_management:
  endpoint: 127.0.0.1:9090
node:
  rpc_endpoint: http://127.0.0.1:26657
  rest_endpoint: http://127.0.0.1:1317
artifacts:
  root: /tmp/cortex/evidence
store:
  path: /tmp/cortex/cortex.kv
signer:
  uri: file:///tmp/cortex/signer.key
`

// tx.poll_attempts left out is the default window (five minutes at one look a
// second), not the half minute the examples used to carry; a value in the file
// is kept.
func TestTxPollAttemptsDefaultCoversALaggingNode(t *testing.T) {
	cfg, err := LoadFileWithOverrides(writeConfig(t, txPollAttemptsBase), nil)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Tx.PollAttempts != DefaultTxPollAttempts || DefaultTxPollAttempts != 300 {
		t.Fatalf("tx.poll_attempts = %d (default %d), want 300", cfg.Tx.PollAttempts, DefaultTxPollAttempts)
	}
	window := uint64(cfg.Tx.PollAttempts) * cfg.Keeper.PollIntervalMS / 1000
	if window < 180 {
		t.Fatalf("default inclusion window is %d s, want at least 180 s (a node 150 s behind was seen)", window)
	}
	cfg, err = LoadFileWithOverrides(writeConfig(t, txPollAttemptsBase+"tx:\n  poll_attempts: 900\n"), nil)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Tx.PollAttempts != 900 {
		t.Fatalf("tx.poll_attempts = %d, want the configured 900", cfg.Tx.PollAttempts)
	}
}

// No shipped example goes back under the default.
func TestExampleConfigsKeepTheTxPollWindow(t *testing.T) {
	for _, name := range []string{"real.example.yaml", "integration.example.yaml", "integration.worker.example.yaml", "integration.verifier.example.yaml"} {
		cfg, err := LoadFileWithOverrides(filepath.Join("..", "..", "configs", name), nil)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if cfg.Tx.PollAttempts < DefaultTxPollAttempts {
			t.Fatalf("%s: tx.poll_attempts = %d, below the default %d", name, cfg.Tx.PollAttempts, DefaultTxPollAttempts)
		}
	}
}

func TestTxRebroadcastBlocks(t *testing.T) {
	for _, tc := range []struct {
		yaml string
		want uint64
	}{{"", 0}, {"tx:\n  rebroadcast_blocks: 12\n", 12}} {
		cfg, err := LoadFileWithOverrides(writeConfig(t, txPollAttemptsBase+tc.yaml), nil)
		if err != nil {
			t.Fatal(err)
		}
		if cfg.Tx.RebroadcastBlocks != tc.want {
			t.Fatalf("tx.rebroadcast_blocks = %d, want %d (0 is the broadcaster's default)", cfg.Tx.RebroadcastBlocks, tc.want)
		}
	}
}

func TestTxSharedSequences(t *testing.T) {
	for yaml, want := range map[string]bool{"": false, "tx:\n  shared_sequences: true\n": true} {
		cfg, err := LoadFileWithOverrides(writeConfig(t, txPollAttemptsBase+yaml), nil)
		if err != nil {
			t.Fatal(err)
		}
		if cfg.Tx.SharedSequences != want {
			t.Fatalf("tx.shared_sequences = %v with %q, want %v", cfg.Tx.SharedSequences, yaml, want)
		}
	}
}
