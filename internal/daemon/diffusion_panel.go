package daemon

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/TrueOpen/cortex/internal/auditduty"
	"github.com/TrueOpen/cortex/internal/builderclient"
	"github.com/TrueOpen/cortex/internal/chainclient"
	"github.com/TrueOpen/cortex/internal/codec"
	"github.com/TrueOpen/cortex/internal/imgvid"
	"github.com/TrueOpen/cortex/internal/taskdataauth"
)

// The panel member's side of a diffusion audit (wire
// ANCHOR_DIFFUSION_STEP_SAMPLING_V1 section 7): the production
// auditduty.DiffusionOrderReader and DiffusionMaterialSource.

// DiffusionOrderChain reads a task's order and receipt facts.
type DiffusionOrderChain interface {
	DiffusionOrderFacts(ctx context.Context, taskID string) (chainclient.DiffusionOrderFacts, error)
}

// DiffusionPanelOrders reads every member of auditduty.DiffusionOrder from the
// chain: the task core's task type and input_hash, the accepted receipt's W,
// output_hash and anchor root, and the commitment schema version of the task's
// locked profile.
type DiffusionPanelOrders struct {
	Chain    DiffusionOrderChain
	Profiles KeeperProfileReader
}

var _ auditduty.DiffusionOrderReader = DiffusionPanelOrders{}

// DiffusionOrder reads one task. A task whose profile is not a diffusion
// profile answers with its own commitment schema version, so the judge leaves
// the round alone.
func (o DiffusionPanelOrders) DiffusionOrder(ctx context.Context, taskID string) (auditduty.DiffusionOrder, error) {
	if o.Chain == nil || o.Profiles == nil {
		return auditduty.DiffusionOrder{}, errors.New("the diffusion order reader needs the Keeper task and profile reads")
	}
	facts, err := o.Chain.DiffusionOrderFacts(ctx, taskID)
	if err != nil {
		return auditduty.DiffusionOrder{}, err
	}
	profile, err := o.Profiles.CurrentModelProfile(ctx, facts.ModelID, fmt.Sprint(facts.ProfileVersion))
	if err != nil {
		return auditduty.DiffusionOrder{}, fmt.Errorf("read the task's locked profile: %w", err)
	}
	requirements := profile.Profile.VerificationProfile.EvidenceSchema.RequiredInferEvidence
	if !profile.Profile.IsDiffusion() || len(requirements) != 1 {
		return auditduty.DiffusionOrder{}, nil
	}
	order := auditduty.DiffusionOrder{
		CommitmentSchemaVersion: requirements[0].CommitmentSchemaVersion, WorkUnits: facts.WorkUnits,
		InputHash: facts.InputHash, OutputHash: facts.OutputHash, AnchorRoot: facts.AnchorRoot,
	}
	switch facts.TaskType {
	case 5:
		order.TaskType = imgvid.ImageGeneration
	case 7:
		order.TaskType = imgvid.VideoGeneration
	case 8:
		order.TaskType = imgvid.SpeechGeneration
	}
	return order, nil
}

// DiffusionPanelMaterial fetches an audited task's files for a panel member:
// the opening from the Worker's opening_uri, the input from the Task Builders
// or the Worker's anchor_commit_uri, and the delivered file from the Task
// Builders, each Builder asked in the chain's frozen order and authenticated as
// this node's CORTEX service. Every byte is checked by the caller against the
// chain's hash; a Builder that serves nothing or other bytes is skipped.
//
// The LoRA files a request names (wire ANCHOR_DIFFUSION_LORA_V1 section 5.4)
// come from the Task Builders' LoRA stores, in the same frozen order over the
// same pinned TLS, and then from the Worker's <base>/lora/<sha256>.
type DiffusionPanelMaterial struct {
	Chain     DiffusionOrderChain
	Builders  chainclient.SelectedTaskBuildersReader
	Endpoints BuilderEndpointResolver
	TaskData  builderclient.TaskDataClient
	Auth      *taskdataauth.Authenticator
	// HTTP fetches the Worker's URIs; nil uses a client with a 10 minute
	// timeout.
	HTTP *http.Client
	// MaxFileBytes bounds the input and the delivered file; zero means 256 MiB.
	MaxFileBytes uint64
	// LoraHTTP downloads LoRA files from the Builders' stores; nil uses
	// builderclient.NewLoraStoreHTTPClient. Transport is the task-data
	// transport decision, applied to the stores' addresses too.
	LoraHTTP  *http.Client
	Transport builderclient.TaskDataTransport
}

var _ auditduty.DiffusionMaterialSource = DiffusionPanelMaterial{}

// Material builds the fetcher for one task.
func (m DiffusionPanelMaterial) Material(taskID, worker, openingURI, anchorCommitURI string) imgvid.Material {
	client := m.HTTP
	if client == nil {
		client = &http.Client{Timeout: 10 * time.Minute}
	}
	material := imgvid.HTTPMaterial{Client: client, OpeningURI: openingURI, AnchorCommitURI: anchorCommitURI, TaskID: taskID}
	if m.Auth != nil && worker != "" {
		// The Worker serves the order input and its LoRA files only to the task's panel members.
		material.SignWorkerRead = func(ctx context.Context, method, name string) (http.Header, error) {
			header, err := signedHeader(ctx, m.Auth, worker, method, builderclient.WorkerDataBodyDigest(method, taskID, name))
			if err != nil || header == nil {
				return header, err
			}
			header.Set(builderclient.WorkerDataTaskHeader, taskID)
			return header, nil
		}
	}
	if m.Chain != nil && m.Builders != nil && m.Endpoints != nil && m.TaskData != nil && m.Auth != nil {
		material.BuilderInput = func(ctx context.Context) ([]byte, error) {
			return m.fromBuilders(ctx, taskID, builderclient.DataKindInput)
		}
		material.BuilderDelivered = func(ctx context.Context) ([]byte, error) {
			return m.fromBuilders(ctx, taskID, builderclient.DataKindOutput)
		}
	}
	if m.Builders != nil && m.Endpoints != nil {
		stores := BuilderLoraStores{Endpoints: m.Endpoints, Selected: m.Builders, HTTP: m.LoraHTTP, Transport: m.Transport}
		if m.Auth != nil {
			stores.Auth = m.Auth
		}
		material.BuilderLoras = func(ctx context.Context) ([]imgvid.LoraSource, error) {
			if m.Chain == nil {
				return nil, errors.New("no task fact reader for the LoRA download's profile")
			}
			facts, err := m.Chain.DiffusionOrderFacts(ctx, taskID)
			if err != nil {
				return nil, fmt.Errorf("read the task's profile for its LoRA downloads: %w", err)
			}
			return stores.Sources(ctx, taskID, facts.ModelID, facts.ProfileVersion)
		}
	}
	return material
}

func (m DiffusionPanelMaterial) fromBuilders(ctx context.Context, taskID string, kind builderclient.DataKind) ([]byte, error) {
	facts, err := m.Chain.DiffusionOrderFacts(ctx, taskID)
	if err != nil {
		return nil, err
	}
	want := facts.InputHash
	if kind == builderclient.DataKindOutput {
		want = facts.OutputHash
	}
	key := builderclient.TaskDataKey{TaskHash: codec.Hash(facts.AcceptedTaskHash).String(), SessionID: facts.SessionID,
		TaskID: facts.TaskID, Kind: kind, ContentHash: codec.Hash(want).String()}
	builders, err := m.Builders.SelectedTaskBuilders(ctx, taskID)
	if err != nil {
		return nil, err
	}
	limit := m.MaxFileBytes
	if limit == 0 {
		limit = imgvid.DefaultMaxFileBytes
	}
	var failures []string
	for _, operator := range builders {
		var body []byte
		err := dialBuilder(ctx, m.Endpoints, operator, func(ctx context.Context, endpoint BuilderEndpoint) error {
			got, err := m.fetch(ctx, endpoint.Endpoint, operator, key, limit)
			body = got
			return err
		})
		if err == nil && sha256.Sum256(body) == want {
			return body, nil
		}
		if err == nil {
			err = errors.New("served bytes that are not the chain's hash")
		}
		failures = append(failures, operator+": "+err.Error())
	}
	return nil, fmt.Errorf("no Task Builder served the %s (%s)", kind, strings.Join(failures, "; "))
}

func (m DiffusionPanelMaterial) fetch(ctx context.Context, endpoint, operator string, key builderclient.TaskDataKey, limit uint64) ([]byte, error) {
	digest, err := builderclient.TaskDataMetadataBodyDigest(key)
	if err != nil {
		return nil, err
	}
	auth, err := m.Auth.SignRequest(ctx, "GetTaskDataMetadata", key, operator, digest)
	if err != nil {
		return nil, err
	}
	metadata, err := m.TaskData.GetTaskDataMetadata(ctx, endpoint, builderclient.GetTaskDataMetadataRequest{Key: key, Auth: auth})
	if err != nil {
		return nil, err
	}
	if metadata.Key != key || metadata.SizeBytes == 0 || metadata.SizeBytes > limit {
		return nil, fmt.Errorf("the Builder's metadata does not describe a servable object (%d bytes)", metadata.SizeBytes)
	}
	return fetchTaskDataRanges(ctx, m.TaskData, m.Auth, endpoint, operator, key, metadata.SizeBytes, defaultTaskDataRangeBytes,
		make([]byte, 0, int(metadata.SizeBytes)))
}

// DiffusionPanelStore writes the member's own copies for the checker. The
// LoRA files of every task go to one content-addressed cache,
// <Dir>/lora-cache, the checker's lora_dir: a file already there with the
// right hash is not fetched again, and the cache is pruned to LoraCacheBytes,
// least recently used first, whenever no round is using it (wire
// ANCHOR_DIFFUSION_LORA_V1 section 5.5: a member may delete after it voted).
type DiffusionPanelStore struct {
	Dir string
	// LoraCacheBytes bounds the LoRA cache; zero means DefaultPanelLoraCacheBytes.
	LoraCacheBytes int64
}

// DefaultPanelLoraCacheBytes is the LoRA cache bound of a panel member.
const DefaultPanelLoraCacheBytes = 8 << 30

var (
	_ imgvid.Store     = DiffusionPanelStore{}
	_ imgvid.LoraStore = DiffusionPanelStore{}
)

// panelLoraCaches counts the rounds using each cache directory.
var panelLoraCaches sync.Map // dir -> *panelLoraCache

type panelLoraCache struct {
	mu     sync.Mutex
	active int
}

func (s DiffusionPanelStore) cacheDir() string { return filepath.Join(s.Dir, "lora-cache") }

func (s DiffusionPanelStore) cache() *panelLoraCache {
	c, _ := panelLoraCaches.LoadOrStore(s.cacheDir(), &panelLoraCache{})
	return c.(*panelLoraCache)
}

// LoraDir is the shared LoRA cache; the round holds it until ReleaseLoraDir.
func (s DiffusionPanelStore) LoraDir(taskID string) (string, error) {
	if err := validPanelTaskID(taskID); err != nil {
		return "", err
	}
	dir := s.cacheDir()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", err
	}
	c := s.cache()
	c.mu.Lock()
	c.active++
	c.mu.Unlock()
	return dir, nil
}

// ReleaseLoraDir ends the round's use of the cache, and prunes it when no
// round uses it.
func (s DiffusionPanelStore) ReleaseLoraDir(taskID string) {
	c := s.cache()
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.active > 0 {
		c.active--
	}
	if c.active == 0 {
		s.pruneLoraCache()
	}
}

// pruneLoraCache deletes the least recently used files until the cache is
// within its bound, and any temporary file left by a download.
func (s DiffusionPanelStore) pruneLoraCache() {
	limit := s.LoraCacheBytes
	if limit <= 0 {
		limit = DefaultPanelLoraCacheBytes
	}
	entries, err := os.ReadDir(s.cacheDir())
	if err != nil {
		return
	}
	type file struct {
		path string
		size int64
		used time.Time
	}
	var files []file
	var total int64
	for _, e := range entries {
		path := filepath.Join(s.cacheDir(), e.Name())
		if strings.HasSuffix(e.Name(), ".tmp") {
			_ = os.Remove(path)
			continue
		}
		info, err := e.Info()
		if err != nil || !info.Mode().IsRegular() || !strings.HasSuffix(e.Name(), ".safetensors") {
			continue
		}
		files = append(files, file{path, info.Size(), info.ModTime()})
		total += info.Size()
	}
	sort.Slice(files, func(i, j int) bool { return files[i].used.Before(files[j].used) })
	for _, f := range files {
		if total <= limit {
			return
		}
		if os.Remove(f.path) == nil {
			total -= f.size
		}
	}
}

func validPanelTaskID(taskID string) error {
	taskID = strings.ToLower(strings.TrimPrefix(taskID, "0x"))
	if len(taskID) != imgvid.RequestIDSize || strings.Trim(taskID, "0123456789abcdef") != "" {
		return fmt.Errorf("task ID %q is not 64 lowercase hex characters", taskID)
	}
	return nil
}

// Put writes one file under Dir; the name is the task id and a suffix.
func (s DiffusionPanelStore) Put(name string, content []byte) (string, error) {
	if name == "" || strings.ContainsAny(name, "/\\") || strings.Contains(name, "..") {
		return "", fmt.Errorf("refusing to store %q", name)
	}
	if err := os.MkdirAll(s.Dir, 0o700); err != nil {
		return "", err
	}
	path := filepath.Join(s.Dir, name)
	return path, writeFileAtomic(path, content)
}
