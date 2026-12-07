package chainclient

import (
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"
)

// workerBondOrderValueMultipleField is the field number of hub.v1
// ServiceParamsV1 worker_bond_order_value_multiple (wire, Worker bond rules):
// a Worker takes an order only while its bond in force is at least that many
// times the order's value. 0 is no such rule.
const workerBondOrderValueMultipleField protowire.Number = 29

// WorkerBondOrderValueMultiple returns field 29 of a ServiceParamsV1: through
// its descriptor when the generated code knows the field, else from the
// unknown fields the decoder kept (code generated from a wire release before
// the field). 0 when absent.
func WorkerBondOrderValueMultiple(service proto.Message) uint32 {
	if service == nil {
		return 0
	}
	m := service.ProtoReflect()
	if !m.IsValid() {
		return 0
	}
	if fd := m.Descriptor().Fields().ByNumber(workerBondOrderValueMultipleField); fd != nil {
		return uint32(m.Get(fd).Uint())
	}
	var value uint32
	for b := []byte(m.GetUnknown()); len(b) > 0; {
		number, typ, n := protowire.ConsumeTag(b)
		if n < 0 {
			return 0
		}
		b = b[n:]
		if number == workerBondOrderValueMultipleField && typ == protowire.VarintType {
			v, n := protowire.ConsumeVarint(b)
			if n < 0 || v > 0xffffffff {
				return 0
			}
			value, b = uint32(v), b[n:]
			continue
		}
		if n = protowire.ConsumeFieldValue(number, typ, b); n < 0 {
			return 0
		}
		b = b[n:]
	}
	return value
}
