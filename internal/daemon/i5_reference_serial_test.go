package daemon

import (
	"bytes"
	"sync"
	"testing"

	"github.com/TrueOpen/cortex/internal/nodewire"
)

// I5 item 2: a reference operator that signs as the current service address
// shares the workload's lock (one account, one sequence); another keeps its own.
func TestI5ReferenceSerialSharesTheWorkloadLockOnOneAccount(t *testing.T) {
	op, err := nodewire.CanonicalOperatorAddressString("trueopen", bytes.Repeat([]byte{8}, 20))
	if err != nil {
		t.Fatal(err)
	}
	other, err := nodewire.CanonicalOperatorAddressString("trueopen", bytes.Repeat([]byte{9}, 20))
	if err != nil {
		t.Fatal(err)
	}
	work, ref := &sync.Mutex{}, &sync.Mutex{}
	rt := &Runtime{WorkloadTx: &captureTx{}, ServiceAddress: op}
	tx := V1VerifyTx{Runtime: rt, Reference: &captureTx{}, ReferenceAddress: op, WorkloadSerial: work, ReferenceSerial: ref}
	if tx.referenceSerial() != work {
		t.Fatal("same account: the reference verdict must take the workload lock")
	}
	rt.ServiceAddress = other
	if tx.referenceSerial() != ref {
		t.Fatal("another service address: the reference lock")
	}
	if (V1VerifyTx{ReferenceAddress: op, ReferenceSerial: ref}).referenceSerial() != ref {
		t.Fatal("no runtime: the reference lock")
	}
}
