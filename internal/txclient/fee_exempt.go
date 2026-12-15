package txclient

// V1 protocol fee exemption (product decision 2026-12-15). On a chain that charges fees, the
// chain lets the V1 protocol transactions of the system's own Workers and Verifiers carry no fee
// (node app/v1_fee_exemption.go): one message of one of these kinds, signed by the current service
// address of an operator with a live service bond whose role lock fits the message (Verifier for
// the panel and reference messages, not Verifier for the Worker's receipts), gas_wanted at most
// 1,000,000, and within the signer's per-block allowance. The broadcaster signs such a transaction
// with no fee first; a node that refuses it for its fee gets it again paying gas × price (and a
// warning is logged). Every other kind pays as before.
var protocolFeeExemptKinds = map[Kind]bool{
	MsgSubmitSignedMaterialReceipt: true,
	MsgSubmitInferReceipt:          true,
	MsgSubmitVerifyCommit:          true,
	MsgSubmitVerifyResult:          true,
	MsgSubmitReferenceVerdict:      true,
	MsgReportDataUnavailable:       true,
}

// ProtocolFeeExemptMaxGas is the chain's gas_wanted bound of an exempt Worker or Verifier
// transaction; one signed with more pays.
const ProtocolFeeExemptMaxGas = 1_000_000

// ProtocolFeeExempt reports whether a transaction of kind is a V1 protocol transaction the chain
// may let carry no fee.
func ProtocolFeeExempt(kind Kind) bool {
	return protocolFeeExemptKinds[kind]
}
