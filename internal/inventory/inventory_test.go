package inventory

import (
	"encoding/hex"
	"encoding/json"
	"os"
	"strings"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/TrueOpen/cortex/internal/wirevectors"
	nexusv1 "github.com/TrueOpen/cortex/proto/nexus/v1"
)

// The fixture has the shape of a real `nvidia-smi -q -x` report (with a made-up
// UUID), including the BAR1 and confidential-compute <total> elements that
// are not the card's memory.
func TestParseNvidiaSMIReadsTheFramebufferTotal(t *testing.T) {
	raw, err := os.ReadFile("testdata/nvidia-smi-one-gpu.xml")
	if err != nil {
		t.Fatal(err)
	}
	host, err := ParseNvidiaSMI(raw)
	if err != nil {
		t.Fatal(err)
	}
	if host.DriverVersion != "615.71.10" || host.CUDAVersion != "13.4" || len(host.GPUs) != 1 || len(host.Skipped) != 0 {
		t.Fatalf("host %+v", host)
	}
	gpu := host.GPUs[0]
	if gpu.Index != 0 || gpu.ProductName != "NVIDIA RTX PRO 6000 Blackwell Server Edition" || gpu.MemoryTotalMiB != 97887 ||
		gpu.UUID != "GPU-11111111-2222-3333-4444-555555555555" {
		t.Fatalf("gpu %+v", gpu)
	}
}

func TestParseNvidiaSMILeavesOutDevicesOutsideTheBounds(t *testing.T) {
	device := func(name, memory, uuid string) string {
		return "<gpu><product_name>" + name + "</product_name><uuid>" + uuid + "</uuid><fb_memory_usage><total>" + memory + "</total></fb_memory_usage></gpu>"
	}
	var b strings.Builder
	b.WriteString("<nvidia_smi_log><driver_version>1</driver_version>")
	b.WriteString(device("A", "100 MiB", "GPU-a"))
	b.WriteString(device("", "100 MiB", "GPU-b"))
	b.WriteString(device("C", "0 MiB", "GPU-c"))
	b.WriteString(device("D", "100 GiB", "GPU-d"))
	b.WriteString(device("E", "100 MiB", ""))
	for i := 0; i < MaxGPUs; i++ {
		b.WriteString(device("F", "100 MiB", "GPU-f"))
	}
	b.WriteString("</nvidia_smi_log>")
	host, err := ParseNvidiaSMI([]byte(b.String()))
	if err != nil {
		t.Fatal(err)
	}
	// Devices 0 and 5..15 are kept (12); 1-4 are refused and 16..20 exceed the cap.
	if len(host.GPUs) != 12 || host.GPUs[0].Index != 0 || host.GPUs[1].Index != 5 || len(host.Skipped) != 9 {
		t.Fatalf("kept %d, skipped %v", len(host.GPUs), host.Skipped)
	}
}

func TestParseNvidiaSMIRefusesSomethingElse(t *testing.T) {
	if _, err := ParseNvidiaSMI([]byte("NVIDIA-SMI has failed")); err == nil {
		t.Fatal("non-XML output parsed")
	}
}

// The digest this node signs is the one wire publishes for the same report:
// the Builder verifies with that projection.
func TestSigningDigestMatchesWiresSignedVector(t *testing.T) {
	vector, err := wirevectors.DispatchVectorByName("nexus_v1_nodeinventoryreportv1")
	if err != nil {
		t.Fatal(err)
	}
	raw, err := hex.DecodeString(vector.ProtobufHex)
	if err != nil {
		t.Fatal(err)
	}
	var report nexusv1.NodeInventoryReportV1
	if err := proto.Unmarshal(raw, &report); err != nil {
		t.Fatal(err)
	}
	digest, err := SigningDigest(&report)
	if err != nil {
		t.Fatal(err)
	}
	if hex.EncodeToString(digest[:]) != vector.DigestHex {
		t.Fatalf("digest %x, wire %s", digest, vector.DigestHex)
	}
	if err := Validate(&report, 28800); err != nil {
		t.Fatalf("wire's own report is refused: %v", err)
	}
}

// Unsigned hashes each UUID with wire's TRUEOPEN_GPU_UUID_V1 rule.
func TestUnsignedHashesTheUUIDAsWireDoes(t *testing.T) {
	raw, err := wirevectors.File("task/node_inventory_v1.json")
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		GPUUUID struct {
			Vectors []struct {
				Input  string `json:"input"`
				Digest string `json:"digest_hex"`
			} `json:"vectors"`
		} `json:"gpu_uuid"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	for _, v := range doc.GPUUUID.Vectors {
		report, _, err := Unsigned(Facts{ChainID: "c", OperatorAddress: "o"}, Host{GPUs: []GPU{{ProductName: "X", MemoryTotalMiB: 1, UUID: v.Input}}})
		if err != nil {
			t.Fatal(err)
		}
		if got := hex.EncodeToString(report.GetGpus()[0].GetUuidHash()); got != v.Digest {
			t.Fatalf("uuid %s: %s, wire %s", v.Input, got, v.Digest)
		}
	}
}

func TestUnsignedNeedsAReportableGPU(t *testing.T) {
	_, skipped, err := Unsigned(Facts{}, Host{GPUs: []GPU{{ProductName: "X", MemoryTotalMiB: 1, UUID: "not-a-uuid"}}})
	if err == nil || len(skipped) != 1 {
		t.Fatalf("err %v, skipped %v", err, skipped)
	}
}

// The fingerprint changes with the GPUs and not with the fields every
// re-signing changes.
func TestFingerprintIgnoresTheResigningFields(t *testing.T) {
	host := Host{GPUs: []GPU{{ProductName: "X", MemoryTotalMiB: 1, UUID: "GPU-11111111-2222-3333-4444-555555555555"}}}
	a, _, _ := Unsigned(Facts{ChainID: "c", OperatorAddress: "o", ServiceAuthorizationNonce: 1, ReportSequence: 1, IssuedHeight: 1, ExpiryHeight: 2}, host)
	b, _, _ := Unsigned(Facts{ChainID: "c", OperatorAddress: "o", ServiceAuthorizationNonce: 2, ReportSequence: 9, IssuedHeight: 5, ExpiryHeight: 9}, host)
	b.ServiceSignature = []byte{1}
	if Fingerprint(a) != Fingerprint(b) {
		t.Fatal("re-signing fields changed the fingerprint")
	}
	host.GPUs[0].MemoryTotalMiB = 2
	c, _, _ := Unsigned(Facts{ChainID: "c", OperatorAddress: "o"}, host)
	if Fingerprint(a) == Fingerprint(c) {
		t.Fatal("a changed GPU left the fingerprint unchanged")
	}
}
