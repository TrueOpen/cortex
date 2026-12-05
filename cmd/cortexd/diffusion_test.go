package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/TrueOpen/cortex/internal/chainclient"
	"github.com/TrueOpen/cortex/internal/config"
	"github.com/TrueOpen/cortex/internal/daemon"
	taskv1 "github.com/TrueOpen/cortex/proto/task/v1"
)

type diffusionKeeper struct{}

func (diffusionKeeper) ChainHeight(context.Context) (uint64, error)     { return 1, nil }
func (diffusionKeeper) CommittedHeight(context.Context) (uint64, error) { return 1, nil }
func (diffusionKeeper) AnchorAudit(context.Context, string) (*taskv1.AnchorAuditState, error) {
	return nil, chainclient.ErrNotFound
}

type plainKeeper struct{}

func (plainKeeper) ChainHeight(context.Context) (uint64, error) { return 1, nil }

// The diffusion block builds the node's image and video side with its two
// runners, refuses a registry of other bytes and a Keeper that cannot read
// anchor audits, and is nothing at all when off.
func TestNewDiffusionWorker(t *testing.T) {
	// The registry file is whatever bytes the pinned hash covers.
	registry := `{"format":"ivc-registry-1","env_class_id":"e","env_class":{},"models":{"m":{"calls_per_step":1,"specs":[]}},"model_ids":{}}`
	sum := sha256.Sum256([]byte(registry))
	dir := t.TempDir()
	path := filepath.Join(dir, "registry.json")
	if err := os.WriteFile(path, []byte(registry), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := config.Config{Diffusion: config.DiffusionConfig{
		ServiceURL: "http://127.0.0.1:1", RegistryPath: path, RegistrySHA256: hex.EncodeToString(sum[:]),
		StateDir: filepath.Join(dir, "state"), DataListen: "127.0.0.1:0", DataPublicBaseURL: "https://worker.example/ivc",
	}}
	rt := &daemon.Runtime{Dependencies: daemon.Dependencies{Keeper: diffusionKeeper{}}}
	worker, err := newDiffusionWorker(cfg, rt)
	if err != nil || worker == nil {
		t.Fatalf("newDiffusionWorker() = %v, %v", worker, err)
	}
	if runners := diffusionRunners(cfg, worker); len(runners) != 2 {
		t.Fatalf("runners = %d", len(runners))
	}

	wrong := cfg
	wrong.Diffusion.RegistrySHA256 = strings.Repeat("00", 32)
	if _, err := newDiffusionWorker(wrong, rt); err == nil {
		t.Error("a registry of other bytes was accepted")
	}
	if _, err := newDiffusionWorker(cfg, &daemon.Runtime{Dependencies: daemon.Dependencies{Keeper: plainKeeper{}}}); err == nil {
		t.Error("a Keeper that cannot read anchor audits was accepted")
	}
	if worker, err := newDiffusionWorker(config.Config{}, rt); worker != nil || err != nil || len(diffusionRunners(config.Config{}, nil)) != 0 {
		t.Errorf("off: %v, %v", worker, err)
	}
}
