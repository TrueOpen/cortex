package main

import (
	"context"
	"strings"
	"testing"

	"github.com/TrueOpen/cortex/internal/auditduty"
	"github.com/TrueOpen/cortex/internal/chainclient"
	"github.com/TrueOpen/cortex/internal/config"
	"github.com/TrueOpen/cortex/internal/daemon"
	taskv1 "github.com/TrueOpen/cortex/proto/task/v1"
)

// auditKeeper is a chain without panel rounds that can answer everything the
// audit duty reads.
type auditKeeper struct{ daemon.KeeperClient }

func (auditKeeper) PanelAssignments(context.Context, string) ([]chainclient.PanelAssignment, error) {
	return nil, chainclient.ErrQueryUnsupported
}
func (auditKeeper) CommittedHeight(context.Context) (uint64, error)           { return 1, nil }
func (auditKeeper) PanelRevealWindow(context.Context, string) (uint64, error) { return 0, nil }
func (auditKeeper) TaskReceiptFacts(context.Context, string) (chainclient.TaskReceiptFactsAnswer, error) {
	return chainclient.TaskReceiptFactsAnswer{}, chainclient.ErrNotFound
}
func (auditKeeper) AnchorAudit(context.Context, string) (*taskv1.AnchorAuditState, error) {
	return nil, chainclient.ErrNotFound
}
func (auditKeeper) VerifyCommit(context.Context, string, uint32, string) (chainclient.VerifyCommitSnapshot, error) {
	return chainclient.VerifyCommitSnapshot{}, chainclient.ErrNotFound
}
func (auditKeeper) CommittedCurrentServiceKey(context.Context, string, string) (chainclient.ServiceKeySnapshot, uint64, error) {
	return chainclient.ServiceKeySnapshot{Status: "ACTIVE"}, 1, nil
}

// assignmentsOnlyKeeper is the Keeper client of an older build: it lists
// assignments and reads nothing else.
type assignmentsOnlyKeeper struct{ daemon.KeeperClient }

func (assignmentsOnlyKeeper) PanelAssignments(context.Context, string) ([]chainclient.PanelAssignment, error) {
	return nil, nil
}

func cleanHost() auditduty.Host {
	return auditduty.Host{Env: func(string) string { return "" }, Exists: func(string) bool { return false }}
}

func auditConfig(t *testing.T) config.Config {
	cfg := config.Config{ChainID: "chain-1"}
	cfg.LocalIdentity.OperatorAddress = "op"
	cfg.Verifier.Audit = config.AuditDutyConfig{Enabled: true, SpoolDir: t.TempDir()}
	return cfg
}

func TestAuditDutyIsOffByDefault(t *testing.T) {
	r, err := newAuditDuty(config.Config{}, &daemon.Runtime{}, cleanHost())
	if r != nil || err != nil {
		t.Fatalf("an unconfigured node must not build the audit duty: %v %v", r, err)
	}
}

func TestAuditDutyRefusesABlockProducersMachine(t *testing.T) {
	cfg := auditConfig(t)
	cfg.Verifier.Audit.NodeHomes = []string{"/srv/node"}
	host := auditduty.Host{Env: func(string) string { return "" },
		Exists: func(p string) bool { return p == "/srv/node/config/priv_validator_key.json" }}
	rt := &daemon.Runtime{}
	rt.Dependencies.Keeper = auditKeeper{}
	_, err := newAuditDuty(cfg, rt, host)
	if err == nil || !strings.Contains(err.Error(), "block producer") {
		t.Fatalf("want a refusal, got %v", err)
	}
}

func TestAuditDutyStartsOnACleanMachine(t *testing.T) {
	rt := &daemon.Runtime{}
	rt.Dependencies.Keeper = auditKeeper{}
	r, err := newAuditDuty(auditConfig(t), rt, cleanHost())
	if err != nil || r == nil {
		t.Fatalf("got %v %v", r, err)
	}
	if err := r.Step(context.Background()); err != nil {
		t.Fatalf("a chain without panels leaves the duty idle: %v", err)
	}
}

func TestAuditDutyNeedsAKeeperThatReadsTheRound(t *testing.T) {
	rt := &daemon.Runtime{}
	rt.Dependencies.Keeper = assignmentsOnlyKeeper{}
	if _, err := newAuditDuty(auditConfig(t), rt, cleanHost()); err == nil {
		t.Fatal("a Keeper client that cannot read audit rows and task parameters cannot commit or reveal")
	}
}

// Before the node's service identity is confirmed nothing can be signed, and
// a node with neither a relay nor a transaction path says so instead of
// keeping a signed commit to itself.
func TestAuditVerifierNeedsAnIdentityAndAnExit(t *testing.T) {
	cfg := auditConfig(t)
	source := auditVerifier(cfg, &daemon.Runtime{}, auditKeeper{})
	if _, _, err := source(context.Background()); err == nil || !strings.Contains(err.Error(), "service identity") {
		t.Fatalf("unconfirmed identity: %v", err)
	}
	rt := &daemon.Runtime{ServiceAddress: "svc"}
	if _, _, err := auditVerifier(cfg, rt, auditKeeper{})(context.Background()); err == nil || !strings.Contains(err.Error(), "no way to put a panel commit on chain") {
		t.Fatalf("no exit: %v", err)
	}
}

// The plain panel vote is gone: the chain refuses it, and a configuration that
// still asks for it is refused at start instead of silently doing nothing.
func TestThePlainVoteSwitchIsRetired(t *testing.T) {
	var c config.Config
	c.Verifier.Audit = config.AuditDutyConfig{Enabled: true, SpoolDir: "/x", SubmitVotes: true}
	c.Tx.Enabled = true
	if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "submit_votes is retired") {
		t.Fatalf("got %v", err)
	}
	c.Verifier.Audit = config.AuditDutyConfig{Only: true}
	if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "needs verifier.audit.enabled") {
		t.Fatalf("got %v", err)
	}
}
