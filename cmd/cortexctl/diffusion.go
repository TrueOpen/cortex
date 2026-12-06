package main

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/TrueOpen/cortex/internal/config"
	"github.com/TrueOpen/cortex/internal/imgvid"
)

// preflightTimeout bounds each network check. A probe that has not answered in
// this long has answered the operator's question.
const preflightTimeout = 10 * time.Second

const (
	preflightOK   = "ok"
	preflightWarn = "warn"
	preflightFail = "fail"
)

type preflightCheck struct {
	Name   string `json:"name"`
	Status string `json:"status"`
	Detail string `json:"detail"`
}

type preflightSpec struct {
	TaskType  string  `json:"task_type"`
	Width     uint64  `json:"width"`
	Height    uint64  `json:"height"`
	Frames    *uint64 `json:"frames,omitempty"`
	Steps     uint64  `json:"steps"`
	WorkUnits *uint64 `json:"work_units,omitempty"`
}

type preflightEntry struct {
	Entry   string          `json:"entry"`
	ModelID string          `json:"model_id"`
	Specs   []preflightSpec `json:"specs"`
}

type preflightReport struct {
	OK         bool             `json:"ok"`
	Checks     []preflightCheck `json:"checks"`
	EnvClassID string           `json:"env_class_id,omitempty"`
	Entries    []preflightEntry `json:"entries,omitempty"`
}

func newDiffusionCommand(stdout io.Writer) *cobra.Command {
	root := helpOnEmpty("diffusion", "Inspect the image and video (diffusion) side of a node")
	root.AddCommand(newDiffusionPreflightCommand(stdout))
	return root
}

func newDiffusionPreflightCommand(stdout io.Writer) *cobra.Command {
	var configPath string
	cmd := &cobra.Command{
		Use:   "preflight",
		Short: "Check a node's diffusion configuration before it takes image or video orders",
		Long: "Reads the diffusion block of a cortexd configuration and checks what can be checked " +
			"without the node running: that the registry file is the one the profile pins and that " +
			"this build reads the same identities out of it, that the state directory is writable, " +
			"that the checker service answers on its port, and that data_public_base_url routes back " +
			"to this host.\n\n" +
			"The last check binds data_listen to prove the route end to end, so it is strongest with " +
			"cortexd stopped; with cortexd running the address is taken and the check falls back to a " +
			"plain reachability probe, which cannot tell this host from anything else that answers. " +
			"Run it from outside too if the address is behind NAT: a host that cannot reach its own " +
			"public address is common and says nothing about what a panel member sees.",
		Args: cobra.NoArgs,
	}
	cmd.Flags().StringVar(&configPath, "config", "", "cortexd configuration file (required)")
	format := newFormatFlag(cmd, "table")
	cmd.RunE = func(cmd *cobra.Command, _ []string) error {
		if strings.TrimSpace(configPath) == "" {
			return errors.New("--config is required")
		}
		cfg, err := config.LoadFileWithOverrides(configPath, nil)
		if err != nil {
			return fmt.Errorf("read %s: %w", configPath, err)
		}
		report := runDiffusionPreflight(cfg.Diffusion)
		if err := writeDiffusionPreflight(stdout, report, *format); err != nil {
			return err
		}
		if !report.OK {
			return errors.New("diffusion preflight found problems")
		}
		return nil
	}
	return cmd
}

func runDiffusionPreflight(cfg config.DiffusionConfig) preflightReport {
	report := preflightReport{OK: true}
	add := func(name, status, detail string) {
		report.Checks = append(report.Checks, preflightCheck{Name: name, Status: status, Detail: detail})
		if status == preflightFail {
			report.OK = false
		}
	}

	if !cfg.Enabled() {
		add("config", preflightFail, "diffusion.service_url is empty, so this node neither offers nor accepts image or video profiles")
		return report
	}
	if err := cfg.Validate(); err != nil {
		// Every later check reads one of the fields Validate refuses to leave
		// empty, so there is nothing to go on past this point.
		add("config", preflightFail, err.Error())
		return report
	}
	add("config", preflightOK, "diffusion is enabled and every required field is set")

	registry, ok := checkRegistryFile(cfg, add)
	if ok {
		describeRegistry(registry, &report, add)
	}
	checkStateDir(cfg, add)
	checkCheckerService(cfg, add)
	checkPublicDataURL(cfg, add)
	return report
}

type addCheck func(name, status, detail string)

// checkRegistryFile is the one check with a hard answer: the profile's
// ivc_registry block pins this file's SHA-256, and a node holding any other
// file is working from a different set of registered specs than the panel.
func checkRegistryFile(cfg config.DiffusionConfig, add addCheck) (imgvid.Registry, bool) {
	raw, err := os.ReadFile(cfg.RegistryPath)
	if err != nil {
		add("registry_file", preflightFail, err.Error())
		return imgvid.Registry{}, false
	}
	sum := sha256.Sum256(raw)
	got := hex.EncodeToString(sum[:])
	want := strings.ToLower(strings.TrimPrefix(strings.TrimSpace(cfg.RegistrySHA256), "0x"))
	if got != want {
		add("registry_file", preflightFail, fmt.Sprintf(
			"%s hashes to %s but diffusion.registry_sha256 is %s; the node will refuse this file",
			cfg.RegistryPath, got, want))
		return imgvid.Registry{}, false
	}
	add("registry_file", preflightOK, fmt.Sprintf("%s matches diffusion.registry_sha256 (%d bytes)", cfg.RegistryPath, len(raw)))

	registry, err := imgvid.ParseRegistry(raw)
	if err != nil {
		add("registry_contents", preflightFail, err.Error())
		return imgvid.Registry{}, false
	}
	return registry, true
}

// describeRegistry recomputes the identities rather than reading the file's own
// table, which is what the node does when it matches a profile's
// registration_hash to an entry. An operator comparing this output against the
// registered profile is comparing what this build will actually derive.
func describeRegistry(registry imgvid.Registry, report *preflightReport, add addCheck) {
	recomputed, err := imgvid.EnvClassID(registry.EnvClass)
	if err != nil {
		add("registry_contents", preflightFail, fmt.Sprintf("env_class is unreadable: %v", err))
		return
	}
	if recomputed != registry.EnvClassID {
		add("registry_contents", preflightFail, fmt.Sprintf(
			"env_class hashes to %s but the file says env_class_id is %s", recomputed, registry.EnvClassID))
		return
	}
	report.EnvClassID = recomputed

	names := make([]string, 0, len(registry.Models))
	for name := range registry.Models {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		modelID, err := imgvid.ModelID(registry.EnvClassID, registry.Models[name])
		if err != nil {
			add("registry_contents", preflightFail, fmt.Sprintf("entry %q: %v", name, err))
			return
		}
		// The reverse lookup is how a chain profile reaches an entry, so a
		// file whose entries do not round-trip would leave every order of that
		// profile unservable.
		if back, err := registry.EntryForRegistration(modelID); err != nil || back != name {
			add("registry_contents", preflightFail, fmt.Sprintf(
				"entry %q does not round-trip: model id %s resolves to %q (%v)", name, modelID, back, err))
			return
		}
		var entry imgvid.Entry
		if err := json.Unmarshal(registry.Models[name], &entry); err != nil {
			add("registry_contents", preflightFail, fmt.Sprintf("entry %q: %v", name, err))
			return
		}
		out := preflightEntry{Entry: name, ModelID: modelID}
		for _, spec := range entry.Specs {
			// A spec with no work_units is not open: no order can name it, so
			// it is left out rather than listed as something this node serves.
			if spec.WorkUnits == nil {
				continue
			}
			out.Specs = append(out.Specs, preflightSpec{
				TaskType: spec.TaskType().String(), Width: spec.Width, Height: spec.Height,
				Frames: spec.Frames, Steps: spec.Steps, WorkUnits: spec.WorkUnits,
			})
		}
		report.Entries = append(report.Entries, out)
	}
	add("registry_contents", preflightOK, fmt.Sprintf(
		"env_class_id and %d entry model ids recomputed and round-tripped", len(report.Entries)))
}

// checkStateDir writes rather than stats: the directory holding a delivered
// task's opening until its audit is final has to be writable by this user, and
// a mode that looks right is not the same answer.
func checkStateDir(cfg config.DiffusionConfig, add addCheck) {
	if err := os.MkdirAll(cfg.StateDir, 0o755); err != nil {
		add("state_dir", preflightFail, err.Error())
		return
	}
	probe := filepath.Join(cfg.StateDir, ".cortexctl-preflight")
	if err := os.WriteFile(probe, []byte("preflight"), 0o600); err != nil {
		add("state_dir", preflightFail, fmt.Sprintf("%s is not writable: %v", cfg.StateDir, err))
		return
	}
	_ = os.Remove(probe)
	add("state_dir", preflightOK, fmt.Sprintf("%s exists and is writable", cfg.StateDir))
}

// checkCheckerService dials and nothing more. The service's HTTP surface is
// still being settled between this repository and the checker's, so a probe
// that assumed a path would report a disagreement about the API as if the
// service were down.
func checkCheckerService(cfg config.DiffusionConfig, add addCheck) {
	parsed, err := url.Parse(cfg.ServiceURL)
	if err != nil {
		add("ivc_service", preflightFail, err.Error())
		return
	}
	host := parsed.Host
	if parsed.Port() == "" {
		if parsed.Scheme == "https" {
			host = net.JoinHostPort(parsed.Hostname(), "443")
		} else {
			host = net.JoinHostPort(parsed.Hostname(), "80")
		}
	}
	conn, err := net.DialTimeout("tcp", host, preflightTimeout)
	if err != nil {
		add("ivc_service", preflightFail, fmt.Sprintf("%s does not accept connections: %v", cfg.ServiceURL, err))
		return
	}
	_ = conn.Close()
	add("ivc_service", preflightOK, fmt.Sprintf("%s accepts connections", host))
}

// checkPublicDataURL answers the question that costs a Worker a task: can a
// panel member reach the opening this node will serve? Being sampled and
// unable to produce the opening is an UNAVAILABLE vote from the panel, which
// times the Worker out, and it is only discovered at that moment.
//
// The strong form binds data_listen and serves a nonce at a path the real file
// server does not use, so a matching answer proves the public address routes
// to this process. With cortexd running the address is already taken, and all
// that is left is whether something answers at all.
func checkPublicDataURL(cfg config.DiffusionConfig, add addCheck) {
	base := strings.TrimSuffix(cfg.DataPublicBaseURL, "/")
	nonce := make([]byte, 16)
	if _, err := rand.Read(nonce); err != nil {
		add("public_data_url", preflightFail, err.Error())
		return
	}
	probePath := "/preflight/" + hex.EncodeToString(nonce)
	client := &http.Client{Timeout: preflightTimeout}

	listener, err := net.Listen("tcp", cfg.DataListen)
	if err != nil {
		body, status, getErr := preflightGet(client, base+probePath)
		switch {
		case getErr != nil:
			add("public_data_url", preflightFail, fmt.Sprintf(
				"%s could not be bound (%v) and %s is unreachable: %v", cfg.DataListen, err, base, getErr))
		default:
			// A 404 is the right answer from the running file server, which
			// serves only /opening/<id> and /input/<id>. It is also the right
			// answer from a proxy that routes somewhere else entirely, so this
			// does not confirm the address reaches this node.
			add("public_data_url", preflightWarn, fmt.Sprintf(
				"%s answered %d, so the address resolves and something is listening; "+
					"%s is already in use, most likely by cortexd, so this check could not confirm the answer came from this host. "+
					"Re-run with cortexd stopped for the end-to-end proof. (%s)",
				base, status, cfg.DataListen, strings.TrimSpace(body)))
		}
		return
	}
	server := &http.Server{
		ReadHeaderTimeout: preflightTimeout,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != probePath {
				http.NotFound(w, r)
				return
			}
			_, _ = w.Write(nonce)
		}),
	}
	go func() { _ = server.Serve(listener) }()
	defer func() { _ = server.Close() }()

	body, status, getErr := preflightGet(client, base+probePath)
	switch {
	case getErr != nil:
		add("public_data_url", preflightFail, fmt.Sprintf("%s does not reach %s: %v", base, cfg.DataListen, getErr))
	case status != http.StatusOK || body != string(nonce):
		add("public_data_url", preflightFail, fmt.Sprintf(
			"%s answered %d but not from this node: something else is serving that address", base, status))
	default:
		add("public_data_url", preflightOK, fmt.Sprintf("%s reaches this host's %s", base, cfg.DataListen))
	}
}

func preflightGet(client *http.Client, target string) (string, int, error) {
	resp, err := client.Get(target)
	if err != nil {
		return "", 0, err
	}
	defer resp.Body.Close()
	// Bounded: an unexpected answer is a proxy's error page as often as not,
	// and only enough of it to recognise is wanted.
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 256))
	return string(body), resp.StatusCode, nil
}

func writeDiffusionPreflight(stdout io.Writer, report preflightReport, format string) error {
	if format == "json" {
		encoder := json.NewEncoder(stdout)
		encoder.SetIndent("", "  ")
		return encoder.Encode(report)
	}
	for _, check := range report.Checks {
		if _, err := fmt.Fprintf(stdout, "%-5s %-18s %s\n", strings.ToUpper(check.Status), check.Name, check.Detail); err != nil {
			return err
		}
	}
	if report.EnvClassID != "" {
		if _, err := fmt.Fprintf(stdout, "\nenv_class_id %s\n", report.EnvClassID); err != nil {
			return err
		}
	}
	for _, entry := range report.Entries {
		if _, err := fmt.Fprintf(stdout, "\n%s %s\n", entry.Entry, entry.ModelID); err != nil {
			return err
		}
		for _, spec := range entry.Specs {
			frames := ""
			if spec.Frames != nil {
				frames = fmt.Sprintf(" %d frames", *spec.Frames)
			}
			work := uint64(0)
			if spec.WorkUnits != nil {
				work = *spec.WorkUnits
			}
			if _, err := fmt.Fprintf(stdout, "  %-16s %dx%d%s %d steps  W=%d\n",
				spec.TaskType, spec.Width, spec.Height, frames, spec.Steps, work); err != nil {
				return err
			}
		}
	}
	return nil
}
