// Package inventory reports this node's GPUs to the Builders it is connected
// to: a display-only, operator-reported inventory signed with the current
// service key (wire docs/NODE_INVENTORY_REPORT.md). Nothing here enters
// dispatch, settlement or a chain message, and nothing here affects readiness.
package inventory

import (
	"bytes"
	"context"
	"encoding/xml"
	"fmt"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Bounds of the report (wire docs/NODE_INVENTORY_REPORT.md). A device outside
// them is left out of the report rather than sent and refused.
const (
	MaxGPUs              = 16
	maxGPUMemoryMiB      = 1 << 20
	maxProductNameBytes  = 64
	maxDriverVersion     = 32
	maxCUDAVersion       = 16
	maxCortexVersionSize = 64
)

// GPU is one physical device as the driver reports it.
type GPU struct {
	Index          uint32
	ProductName    string
	MemoryTotalMiB uint64
	// UUID is the driver's text form; only its hash leaves this node.
	UUID string
}

// Host is what one collection found.
type Host struct {
	DriverVersion string
	CUDAVersion   string
	GPUs          []GPU
	// Skipped names devices left out of the report and why.
	Skipped []string
}

// Collector reads the GPUs of this host.
type Collector interface {
	Collect(context.Context) (Host, error)
}

// NvidiaSMI collects through `nvidia-smi -q -x`. It needs no cgo and no NVML
// binding; the XML report carries every field the inventory sends.
type NvidiaSMI struct {
	Path    string
	Timeout time.Duration
}

// DefaultCollectTimeout bounds one nvidia-smi run.
const DefaultCollectTimeout = 10 * time.Second

func (c NvidiaSMI) Collect(ctx context.Context) (Host, error) {
	path := strings.TrimSpace(c.Path)
	if path == "" {
		path = "nvidia-smi"
	}
	timeout := c.Timeout
	if timeout <= 0 {
		timeout = DefaultCollectTimeout
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	var stdout, stderr bytes.Buffer
	cmd := exec.CommandContext(ctx, path, "-q", "-x")
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil {
		return Host{}, fmt.Errorf("run %s -q -x: %w: %s", path, err, strings.TrimSpace(stderr.String()))
	}
	return ParseNvidiaSMI(stdout.Bytes())
}

type smiLog struct {
	DriverVersion string   `xml:"driver_version"`
	CUDAVersion   string   `xml:"cuda_version"`
	GPUs          []smiGPU `xml:"gpu"`
}

type smiGPU struct {
	ProductName string `xml:"product_name"`
	UUID        string `xml:"uuid"`
	// Device memory is fb_memory_usage/total. The report has other <total>
	// elements (BAR1, confidential compute) that are not the card's memory.
	MemoryTotal string `xml:"fb_memory_usage>total"`
}

var memoryPattern = regexp.MustCompile(`^([0-9]+) MiB$`)

// ParseNvidiaSMI reads the XML of `nvidia-smi -q -x`. A <gpu> element's
// position is its index, which is the order nvidia-smi numbers devices in.
func ParseNvidiaSMI(raw []byte) (Host, error) {
	var log smiLog
	if err := xml.Unmarshal(raw, &log); err != nil {
		return Host{}, fmt.Errorf("parse nvidia-smi XML: %w", err)
	}
	host := Host{
		DriverVersion: boundedASCII(log.DriverVersion, maxDriverVersion),
		CUDAVersion:   boundedASCII(log.CUDAVersion, maxCUDAVersion),
	}
	for i, device := range log.GPUs {
		if i >= MaxGPUs {
			host.Skipped = append(host.Skipped, fmt.Sprintf("gpu %d: more than %d devices", i, MaxGPUs))
			continue
		}
		gpu, why := parseGPU(uint32(i), device)
		if why != "" {
			host.Skipped = append(host.Skipped, fmt.Sprintf("gpu %d: %s", i, why))
			continue
		}
		host.GPUs = append(host.GPUs, gpu)
	}
	return host, nil
}

func parseGPU(index uint32, device smiGPU) (GPU, string) {
	name := strings.TrimSpace(device.ProductName)
	if name == "" || len(name) > maxProductNameBytes || !printableASCII(name) {
		return GPU{}, fmt.Sprintf("product name %q is not 1..%d printable ASCII bytes", name, maxProductNameBytes)
	}
	match := memoryPattern.FindStringSubmatch(strings.TrimSpace(device.MemoryTotal))
	if match == nil {
		return GPU{}, fmt.Sprintf("memory total %q is not \"<n> MiB\"", device.MemoryTotal)
	}
	memory, err := strconv.ParseUint(match[1], 10, 64)
	if err != nil || memory == 0 || memory > maxGPUMemoryMiB {
		return GPU{}, fmt.Sprintf("memory total %q is out of range", device.MemoryTotal)
	}
	uuid := strings.TrimSpace(device.UUID)
	if uuid == "" {
		return GPU{}, "no UUID"
	}
	return GPU{Index: index, ProductName: name, MemoryTotalMiB: memory, UUID: uuid}, ""
}

// boundedASCII keeps a version string the report can carry, or drops it: the
// fields are optional, and a bad one must not cost the whole report.
func boundedASCII(value string, max int) string {
	value = strings.TrimSpace(value)
	if len(value) > max || !printableASCII(value) {
		return ""
	}
	return value
}

func printableASCII(value string) bool {
	for i := 0; i < len(value); i++ {
		if value[i] < 0x20 || value[i] > 0x7e {
			return false
		}
	}
	return true
}
