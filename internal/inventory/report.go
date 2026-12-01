package inventory

import (
	"crypto/sha256"
	"fmt"

	"github.com/TrueOpen/wire/dispatch"
	"google.golang.org/protobuf/proto"

	"github.com/TrueOpen/cortex/internal/codec"
	nexusv1 "github.com/TrueOpen/cortex/proto/nexus/v1"
)

// signedMessage is the message name wire's canonical signing projection knows
// the report by.
const signedMessage = "nexus.v1.NodeInventoryReportV1"

// Facts are the report fields that are not read from the GPUs.
type Facts struct {
	ChainID                   string
	OperatorAddress           string
	ServiceAuthorizationNonce uint64
	ReportSequence            uint64
	IssuedHeight              uint64
	ExpiryHeight              uint64
	Region                    string
	CortexVersion             string
}

// Unsigned assembles the report of a host. Devices whose UUID wire's hash
// refuses are left out and named in skipped; a report needs at least one GPU.
func Unsigned(facts Facts, host Host) (report *nexusv1.NodeInventoryReportV1, skipped []string, err error) {
	report = &nexusv1.NodeInventoryReportV1{
		ChainId: facts.ChainID, OperatorAddress: facts.OperatorAddress,
		ServiceAuthorizationNonce: facts.ServiceAuthorizationNonce, ReportSequence: facts.ReportSequence,
		IssuedHeight: facts.IssuedHeight, ExpiryHeight: facts.ExpiryHeight,
		Region: facts.Region, CortexVersion: boundedASCII(facts.CortexVersion, maxCortexVersionSize),
		DriverVersion: host.DriverVersion, CudaVersion: host.CUDAVersion,
	}
	if report.CortexVersion == "" {
		report.CortexVersion = "unknown"
	}
	for _, gpu := range host.GPUs {
		uuidHash, hashErr := dispatch.GPUUUIDHash(gpu.UUID)
		if hashErr != nil {
			skipped = append(skipped, fmt.Sprintf("gpu %d: %v", gpu.Index, hashErr))
			continue
		}
		report.Gpus = append(report.Gpus, &nexusv1.GpuDeviceV1{
			Index: gpu.Index, ProductName: gpu.ProductName, MemoryTotalMib: gpu.MemoryTotalMiB, UuidHash: uuidHash[:],
		})
	}
	if len(report.Gpus) == 0 {
		return nil, skipped, fmt.Errorf("no GPU of this host can be reported")
	}
	return report, skipped, nil
}

// SigningDigest is TRUEOPEN_NODE_INVENTORY_REPORT_V1 of the report, computed by
// wire's canonical projection (the one Builders verify with); the signature
// field never enters it.
func SigningDigest(report *nexusv1.NodeInventoryReportV1) (codec.Hash, error) {
	raw, err := proto.MarshalOptions{Deterministic: true}.Marshal(withoutSignature(report))
	if err != nil {
		return codec.Hash{}, err
	}
	digest, err := dispatch.SigningDigest(signedMessage, raw)
	if err != nil {
		return codec.Hash{}, fmt.Errorf("node inventory signing digest: %w", err)
	}
	return codec.Hash(digest), nil
}

// Validate applies wire's stateless bounds to a signed report, the checks a
// Builder applies before it reads the chain.
func Validate(report *nexusv1.NodeInventoryReportV1, maxValidityBlocks uint64) error {
	raw, err := proto.MarshalOptions{Deterministic: true}.Marshal(report)
	if err != nil {
		return err
	}
	return dispatch.ValidateNodeInventoryReport(raw, maxValidityBlocks)
}

// Fingerprint identifies what a report says about the host, without the
// fields every re-signing changes (sequence, heights, nonce, signature). A
// changed fingerprint is a changed inventory.
func Fingerprint(report *nexusv1.NodeInventoryReportV1) codec.Hash {
	content := withoutSignature(report)
	content.ServiceAuthorizationNonce, content.ReportSequence, content.IssuedHeight, content.ExpiryHeight = 0, 0, 0, 0
	raw, _ := proto.MarshalOptions{Deterministic: true}.Marshal(content)
	return codec.Hash(sha256.Sum256(raw))
}

func withoutSignature(report *nexusv1.NodeInventoryReportV1) *nexusv1.NodeInventoryReportV1 {
	clone := proto.Clone(report).(*nexusv1.NodeInventoryReportV1)
	clone.ServiceSignature = nil
	return clone
}
