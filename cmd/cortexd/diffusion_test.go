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

type judgeKeeper struct{ diffusionKeeper }

func (judgeKeeper) DiffusionOrderFacts(context.Context, string) (chainclient.DiffusionOrderFacts, error) {
	return chainclient.DiffusionOrderFacts{}, chainclient.ErrNotFound
}
func (judgeKeeper) CurrentModelProfile(context.Context, string, string) (chainclient.CurrentModelProfileSnapshot, error) {
	return chainclient.CurrentModelProfileSnapshot{}, chainclient.ErrNotFound
}

// verifier.audit.checker with a pinned registry makes the node judge diffusion
// rounds itself; without the registry it leaves them to the spool program.
func TestNewDiffusionJudge(t *testing.T) {
	registry := `{"format":"ivc-registry-1","env_class_id":"e","env_class":{},"models":{"m":{"calls_per_step":1,"specs":[]}},"model_ids":{}}`
	sum := sha256.Sum256([]byte(registry))
	dir := t.TempDir()
	path := filepath.Join(dir, "registry.json")
	if err := os.WriteFile(path, []byte(registry), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := config.Config{}
	cfg.Verifier.Audit.Checker = config.CheckerConfig{Program: "ivc", RegistryDir: dir, WorkDir: dir, RegistryFile: path, RegistrySHA256: hex.EncodeToString(sum[:])}
	rt := &daemon.Runtime{Dependencies: daemon.Dependencies{Keeper: judgeKeeper{}}}
	judge, err := newDiffusionJudge(cfg, rt)
	if err != nil || judge == nil || judge.Checker == nil || judge.Order == nil || judge.Material == nil {
		t.Fatalf("judge = %+v, %v", judge, err)
	}
	unpinned := cfg
	unpinned.Verifier.Audit.Checker.RegistryFile, unpinned.Verifier.Audit.Checker.RegistrySHA256 = "", ""
	if judge, err := newDiffusionJudge(unpinned, rt); judge != nil || err != nil {
		t.Errorf("without a registry: %v, %v", judge, err)
	}
	if _, err := newDiffusionJudge(cfg, &daemon.Runtime{Dependencies: daemon.Dependencies{Keeper: diffusionKeeper{}}}); err == nil {
		t.Error("a Keeper without the order read was accepted")
	}
	wrong := cfg
	wrong.Verifier.Audit.Checker.RegistrySHA256 = strings.Repeat("00", 32)
	if _, err := newDiffusionJudge(wrong, rt); err == nil {
		t.Error("a registry of other bytes was accepted")
	}
}

// /readyz follows the workload gate: diffusion_service blocks a diffusion-only
// node and is only reported on a mixed one; a text node has no such row.
func TestDiffusionHealthRowFollowsTheRole(t *testing.T) {
	block := config.DiffusionConfig{ServiceURL: "http://127.0.0.1:8090"}
	for name, c := range map[string]struct {
		cfg       config.Config
		row, gate bool
	}{
		"text":           {cfg: config.Config{Mode: config.ModeReal, ModelManagement: config.ModelManagementConfig{Transport: "grpc"}}},
		"mixed":          {cfg: config.Config{Mode: config.ModeReal, ModelManagement: config.ModelManagementConfig{Transport: "grpc"}, Diffusion: block}, row: true},
		"diffusion-only": {cfg: config.Config{Mode: config.ModeReal, Diffusion: block}, row: true, gate: true},
	} {
		health := newRuntimeHealth(c.cfg)
		registerDiffusionHealth(health, c.cfg)
		_, deps := health.Readiness()
		if _, ok := deps[daemon.DependencyDiffusionService]; ok != c.row {
			t.Fatalf("%s: diffusion_service row present = %v, want %v", name, ok, c.row)
		}
		for dep := range deps {
			_ = health.SetDependency(dep, true)
		}
		_ = health.SetDependency(daemon.DependencyDiffusionService, false)
		if ready, _ := health.Readiness(); ready == c.gate {
			t.Fatalf("%s: /readyz ready = %v with the ivc worker service down", name, ready)
		}
	}
}
