package handraise

import (
	"errors"
	"testing"
)

// A brake added after construction (the V1 audit material key directory)
// stops handraises and acceptance while it is active, like a built-in one.
func TestAddedAdmissionBrakeStopsHandraises(t *testing.T) {
	gate := NewNodeCapabilityGate(LocalNodeCapabilities{})
	spec := ProfileSpec{ModelID: "m", ProfileVersion: 1}
	if err := gate.CanHandraiseOrAccept(10, spec); err != nil {
		t.Fatalf("no brake: %v", err)
	}
	brake := &stubBrake{}
	gate.AddAdmissionBrake(brake)
	gate.AddAdmissionBrake(nil)
	if err := gate.CanHandraiseOrAccept(10, spec); err != nil {
		t.Fatalf("released brake: %v", err)
	}
	brake.active.Store(true)
	if err := gate.CanHandraiseOrAccept(10, spec); !errors.Is(err, ErrAdmissionBrakeEngaged) {
		t.Fatalf("engaged brake: %v", err)
	}
	brake.active.Store(false)
	if err := gate.CanHandraiseOrAccept(10, spec); err != nil {
		t.Fatalf("released again: %v", err)
	}
	var none *NodeCapabilityGate
	none.AddAdmissionBrake(brake)
}
