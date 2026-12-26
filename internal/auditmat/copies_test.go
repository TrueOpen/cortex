package auditmat

import (
	"bytes"
	"context"
	"crypto/sha256"
	"testing"
	"time"

	"github.com/TrueOpen/wire/auditmaterial"

	taskv1 "github.com/TrueOpen/cortex/proto/task/v1"
)

// lockUploaded plays the chain locking the first upload with the first Builder
// as its holder.
func (f *fixture) lockUploaded() []byte {
	f.t.Helper()
	if err := f.step(); err != nil {
		f.t.Fatal(err)
	}
	f.builder.mu.Lock()
	body := bytes.Clone(f.builder.bodies[0])
	key, err := auditmaterial.KeyFromBytes(f.builder.confirmed[0].GetAuditKey())
	f.builder.mu.Unlock()
	if err != nil {
		f.t.Fatal(err)
	}
	sum, fp := sha256.Sum256(body), auditmaterial.Fingerprint(testChain, f.task.TaskID, key)
	f.chain.material(f.task.TaskID, func(m *taskv1.MaterialLockState) {
		m.Phase, m.DueHeight, m.LockedHeight = taskv1.V1MaterialPhaseV1_V1_MATERIAL_PHASE_V1_LOCKED, 0, 120
		m.BundleHash, m.SizeBytes, m.KeyFingerprint, m.HolderBuilder = sum[:], uint64(len(body)), fp[:], f.builder.operator
	})
	return body
}

func (f *fixture) advanceStatus() Status {
	f.t.Helper()
	status, err := f.svc.Advance(context.Background(), f.task)
	if err != nil {
		f.t.Fatal(err)
	}
	f.svc.offers.Wait()
	return status
}

// Some time after the lock the same envelope and key go to the task's other
// Task Builders; one that is down is no error and is offered it again later.
func TestLockedEnvelopeIsOfferedToTheOtherTaskBuilders(t *testing.T) {
	f := newFixture(t)
	second, third := f.addBuilder(0x24), f.addBuilder(0x25)
	third.with(func(b *fakeBuilder) { b.unavailable = true })
	body := f.lockUploaded()
	f.chain.builders[f.task.TaskID] = []string{second.operator, third.operator}
	if s := f.advanceStatus(); s != StatusIdle || !f.svc.NextWork(f.task.TaskID).Equal(f.now.Add(DefaultOfferCopiesAfter)) {
		t.Fatalf("status %v, next work %v before the offer is due", s, f.svc.NextWork(f.task.TaskID))
	}
	if puts, _ := second.counts(); puts != 0 {
		t.Fatal("offered before the Task Builders had time to copy")
	}
	receipts := f.heldReceipts()
	f.advance(DefaultOfferCopiesAfter)
	if s := f.advanceStatus(); s != StatusIdle {
		t.Fatalf("status %v after the offer", s)
	}
	second.mu.Lock()
	if second.puts != 1 || !bytes.Equal(second.bodies[0], body) {
		t.Fatalf("copy: puts=%d", second.puts)
	}
	second.mu.Unlock()
	if f.heldReceipts() != receipts || f.rescuer.count() != 0 {
		t.Fatal("an offer must not change the Worker's receipts")
	}
	f.advance(time.Minute)
	f.advanceStatus()
	if puts, _ := second.counts(); puts != 1 {
		t.Fatal("offered again too early")
	}
	third.with(func(b *fakeBuilder) { b.unavailable = false })
	f.chain.builders[f.task.TaskID] = []string{third.operator}
	f.advance(DefaultOfferCopiesEvery)
	f.advanceStatus()
	if puts, _ := third.counts(); puts != 1 {
		t.Fatal("the Task Builder that was down was not offered the copy again")
	}
}

// A Worker that no longer has the locked envelope (a restart cleared its RAM
// directory) uploads nothing else in its place.
func TestLostEnvelopeIsNotReplacedByAnother(t *testing.T) {
	f := newFixture(t)
	second := f.addBuilder(0x24)
	f.lockUploaded()
	f.chain.builders[f.task.TaskID] = []string{second.operator}
	if err := f.keys.Destroy(f.task.TaskID); err != nil {
		t.Fatal(err)
	}
	f.advanceStatus()
	f.advance(DefaultOfferCopiesAfter)
	f.advanceStatus()
	if puts, confirms := second.counts(); puts != 0 || confirms != 0 || f.rescuer.count() != 0 {
		t.Fatalf("puts=%d confirms=%d", puts, confirms)
	}
}
