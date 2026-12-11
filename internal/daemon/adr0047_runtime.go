package daemon

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/TrueOpen/cortex/internal/auditduty"
	"github.com/TrueOpen/cortex/internal/casclient"
	"github.com/TrueOpen/cortex/internal/chainclient"
	"github.com/TrueOpen/cortex/internal/config"
	"github.com/TrueOpen/cortex/internal/handraise"
	"github.com/TrueOpen/cortex/internal/kvmirror"
	"github.com/TrueOpen/cortex/internal/lorahotswap"
	"github.com/TrueOpen/cortex/internal/openingda"
	"github.com/TrueOpen/cortex/internal/segmentring"
	"github.com/TrueOpen/cortex/internal/worker"
	"github.com/TrueOpen/wire/dispatch"
	"github.com/decred/dcrd/dcrec/secp256k1/v4"
)

const (
	// DefaultRuntimeSegmentRingRAMBytes is the safe boot default RAM budget (64 MiB) when
	// adr0047.segment_ring.max_ram_bytes is unset; production configs may set 40 GiB.
	DefaultRuntimeSegmentRingRAMBytes uint64 = 64 << 20
	// DefaultRuntimeSegmentRingNVMeBytes is the safe boot default NVMe spool budget (256 MiB)
	// when adr0047.segment_ring.max_nvme_spool_bytes is unset; production configs may set 160 GiB.
	DefaultRuntimeSegmentRingNVMeBytes uint64 = 256 << 20
	// DefaultRuntimeInFlightKVPayloadBytes is the safe boot default InFlightKVRing payload budget
	// (64 MiB = 1,024 tokens at 64 KiB/token) when adr0047.kv_mirror.inflight_max_payload_bytes is unset.
	DefaultRuntimeInFlightKVPayloadBytes uint64 = 64 << 20
	// DefaultRuntimeSharedPrefixKVBytes is the safe boot default SharedPrefixKVCache budget (32 MiB).
	DefaultRuntimeSharedPrefixKVBytes uint64 = 32 << 20
	// DefaultStreamSegmentWindowFlush is the 2s decode microbatch flush interval.
	DefaultStreamSegmentWindowFlush = 2 * time.Second
	// DefaultCandidatePanelVerifyWorkUnits is the fallback verification work-unit cost for a
	// standard panel round when order-specific work units are not supplied.
	DefaultCandidatePanelVerifyWorkUnits uint64 = 100

	KeeperEventSegmentVRFResolved = "segment_vrf_resolved"
)

// EffectiveMaxEpochVerifyCapacityUnits returns configuredUnits when > 0, or
// auditduty.DefaultMaxEpochVerifyCapacityUnits (100,000) so the 60% in-flight
// verification work-unit gate is always active in production.
func EffectiveMaxEpochVerifyCapacityUnits(configuredUnits uint64) uint64 {
	if configuredUnits > 0 {
		return configuredUnits
	}
	return auditduty.DefaultMaxEpochVerifyCapacityUnits
}

// ValidateADR0047ModelStartup enforces ADR-0047 §1.2 startup precision iron laws:
//  1. ValidateHonestModelMapping: forbids mapping lossless *-FP8 / W8A8 / W8A16 / BF16 or larger
//     parameter models (e.g. 27B) to lossy 4-bit (NVFP4/INT4) or smaller backends (e.g. 9B);
//  2. EnforceLosslessBF16KVCache: forbids implicit/auto or fp8 KV cache on lossless tiers;
//  3. TP>1 lossless tiers require FP32AllGatherReduction.
func ValidateADR0047ModelStartup(cfg config.Config) (handraise.LocalNodeCapabilities, []handraise.ProfileSpec, map[string]handraise.ProfileSpec, error) {
	mm := cfg.ModelManagement
	if mm.ModelName != "" && mm.BackendModelID != "" {
		if err := handraise.ValidateHonestModelMapping(mm.ModelName, mm.BackendModelID); err != nil {
			return handraise.LocalNodeCapabilities{}, nil, nil, fmt.Errorf("adr0047 startup gate: %w", err)
		}
	}
	for adv, served := range mm.ServedModelWeights {
		if err := handraise.ValidateHonestModelMapping(adv, served); err != nil {
			return handraise.LocalNodeCapabilities{}, nil, nil, fmt.Errorf("adr0047 startup gate: %w", err)
		}
	}
	if mm.ModelName != "" || mm.QuantSphere != "" {
		effectiveModel := mm.ModelName
		if effectiveModel == "" {
			effectiveModel = mm.QuantSphere
		}
		if handraise.IsLosslessTier(effectiveModel, mm.QuantSphere) {
			if err := handraise.EnforceLosslessBF16KVCache(effectiveModel, mm.QuantSphere, mm.EngineLaunchArgs, mm.KVCacheDtype); err != nil {
				return handraise.LocalNodeCapabilities{}, nil, nil, fmt.Errorf("adr0047 startup gate: %w", err)
			}
			if mm.TPSize > 1 && !mm.FP32AllGatherReduction {
				return handraise.LocalNodeCapabilities{}, nil, nil, fmt.Errorf("adr0047 startup gate: %w: TP=%d", handraise.ErrTP2RequiresFP32AllGather, mm.TPSize)
			}
		}
	}

	servedMap := make(map[string]string, len(mm.ServedModelWeights)+1)
	for k, v := range mm.ServedModelWeights {
		servedMap[k] = v
	}
	if mm.ModelName != "" && mm.BackendModelID != "" {
		servedMap[mm.ModelName] = mm.BackendModelID
	}

	quantSpheres := make(map[string]bool)
	for _, qs := range mm.QuantSpheres {
		if trimmed := strings.TrimSpace(qs); trimmed != "" {
			quantSpheres[trimmed] = true
		}
	}
	if trimmed := strings.TrimSpace(mm.QuantSphere); trimmed != "" {
		quantSpheres[trimmed] = true
	}

	tracks := make(map[string]bool)
	for _, tr := range mm.Tracks {
		if trimmed := strings.TrimSpace(tr); trimmed != "" {
			tracks[trimmed] = true
		}
	}

	specs := make([]handraise.ProfileSpec, 0, len(cfg.ADR0047.Profiles))
	specByKey := make(map[string]handraise.ProfileSpec, len(cfg.ADR0047.Profiles))
	for _, p := range cfg.ADR0047.Profiles {
		ver := p.ProfileVersion
		if ver == 0 {
			ver = 1
		}
		spec := handraise.ProfileSpec{
			ModelID:            strings.TrimSpace(p.ModelID),
			ModelName:          strings.TrimSpace(p.ModelName),
			ProfileVersion:     ver,
			FromHeight:         p.FromHeight,
			DeprecatedAtHeight: p.DeprecatedAtHeight,
			QuantSphere:        strings.TrimSpace(p.QuantSphere),
			Track:              strings.TrimSpace(p.Track),
			RequiredEnvClassID: strings.TrimSpace(p.RequiredEnvClassID),
			RequireBF16KVCache: p.RequireBF16KVCache,
		}
		if len(mm.QuantSpheres) == 0 && mm.QuantSphere == "" && spec.QuantSphere != "" {
			quantSpheres[spec.QuantSphere] = true
		}
		if len(mm.Tracks) == 0 && spec.Track != "" {
			tracks[spec.Track] = true
		}
		specs = append(specs, spec)
		if spec.ModelID != "" {
			specByKey[config.MinPriceBidKey(spec.ModelID, spec.ProfileVersion)] = spec
		}
	}

	// If local_identity.supported_model_profiles is configured alongside a model_management
	// lossless ModelName/QuantSphere, synthesize static startup profile checks automatically.
	if (mm.ModelName != "" || mm.QuantSphere != "") && len(specs) == 0 {
		if refs, err := cfg.LocalIdentity.ModelProfiles(); err == nil && len(refs) > 0 {
			for _, ref := range refs {
				spec := handraise.ProfileSpec{
					ModelID:        ref.ModelID,
					ModelName:      mm.ModelName,
					ProfileVersion: ref.ProfileVersion,
					QuantSphere:    mm.QuantSphere,
				}
				specs = append(specs, spec)
				specByKey[config.MinPriceBidKey(spec.ModelID, spec.ProfileVersion)] = spec
			}
		} else {
			specs = append(specs, handraise.ProfileSpec{
				ModelID:        "default",
				ModelName:      mm.ModelName,
				ProfileVersion: 1,
				QuantSphere:    mm.QuantSphere,
			})
		}
	}

	caps := handraise.LocalNodeCapabilities{
		Operator:               cfg.LocalIdentity.OperatorAddress,
		EnvClassID:             strings.TrimSpace(mm.EnvClassID),
		KVCacheDtype:           strings.TrimSpace(mm.KVCacheDtype),
		EngineLaunchArgs:       append([]string(nil), mm.EngineLaunchArgs...),
		ServedModelWeights:     servedMap,
		QuantSpheres:           quantSpheres,
		Tracks:                 tracks,
		TPSize:                 mm.TPSize,
		FP32AllGatherReduction: mm.FP32AllGatherReduction,
	}
	return caps, specs, specByKey, nil
}

type segmentVRFObserverSlot struct {
	fn atomic.Pointer[func(context.Context, chainclient.KeeperEvent) error]
}

func (s *segmentVRFObserverSlot) observe(ctx context.Context, event chainclient.KeeperEvent) error {
	if s == nil {
		return nil
	}
	if fn := s.fn.Load(); fn != nil {
		return (*fn)(ctx, event)
	}
	return nil
}

// initADR0047Subsystems initializes and wires all 7 ADR-0047 modules onto Runtime:
//  1. handraise.NodeCapabilityGate (startup EnforceLosslessBF16KVCache & ValidateHonestModelMapping + pre-handraise gate)
//  2. auditduty.PanelCapacity 60% in-flight work-unit gate (SetMaxEpochVerifyCapacityUnits)
//  3. kvmirror.DualHostKVMirror (InFlightKVRing + SharedPrefixKVCache, zeroized on Close)
//  4. segmentring.SegmentRingBuffer (ChaCha20-Poly1305 RAM + EncryptedNVMeSpool, scrubbed on startup & Close)
//  5. worker.PreDispatchStreamAcceptor (<5ms X-TrueOpen-Stream-Accepted: 1 + brake & KV slot reservation)
//  6. openingda (RelayCustodyServer + H+2 VRF ResolveNotSampled / DistributeSampledOpening)
//  7. casclient.Client (TVP1 + TRUEOPEN_CAS_AUTH_V1) & lorahotswap.CleanBaseWeightShadow
func initADR0047Subsystems(cfg config.Config, rt *Runtime) error {
	caps, specs, specByKey, err := ValidateADR0047ModelStartup(cfg)
	if err != nil {
		return err
	}

	inFlightPayload := cfg.ADR0047.KVMirror.InFlightMaxPayloadBytes
	if inFlightPayload == 0 && cfg.ADR0047.KVMirror.InFlightMaxTokens == 0 {
		inFlightPayload = DefaultRuntimeInFlightKVPayloadBytes
	}
	sharedPrefixBytes := cfg.ADR0047.KVMirror.SharedPrefixMaxBytes
	if sharedPrefixBytes == 0 {
		sharedPrefixBytes = DefaultRuntimeSharedPrefixKVBytes
	}
	kvMirror, err := kvmirror.NewDualHostKVMirror(
		kvmirror.InFlightKVRingConfig{
			MaxKVPayloadBytes: inFlightPayload,
			KVBytesPerToken:   cfg.ADR0047.KVMirror.KVBytesPerToken,
			MaxTokens:         cfg.ADR0047.KVMirror.InFlightMaxTokens,
		},
		kvmirror.SharedPrefixKVCacheConfig{
			MaxBytes:        sharedPrefixBytes,
			KVBytesPerToken: cfg.ADR0047.KVMirror.KVBytesPerToken,
			MaxGDNSnapshots: cfg.ADR0047.KVMirror.MaxGDNSnapshots,
		},
	)
	if err != nil {
		return fmt.Errorf("adr0047 init DualHostKVMirror: %w", err)
	}

	segRAM := cfg.ADR0047.SegmentRing.MaxRAMBytes
	if segRAM == 0 {
		segRAM = DefaultRuntimeSegmentRingRAMBytes
	}
	segNVMe := cfg.ADR0047.SegmentRing.MaxNVMeSpoolBytes
	if segNVMe == 0 {
		segNVMe = DefaultRuntimeSegmentRingNVMeBytes
	}
	segRing, err := segmentring.NewSegmentRingBuffer(segmentring.RingConfig{
		MaxRAMBytes:       segRAM,
		MaxNVMeSpoolBytes: segNVMe,
		SpoolDir:          cfg.SegmentRingSpoolDir(),
		HighWatermarkBps:  cfg.ADR0047.SegmentRing.HighWatermarkBps,
		BrakeWatermarkBps: cfg.ADR0047.SegmentRing.BrakeWatermarkBps,
	})
	if err != nil {
		_ = kvMirror.Close()
		return fmt.Errorf("adr0047 init SegmentRingBuffer: %w", err)
	}

	capGate := handraise.NewNodeCapabilityGate(caps, segRing, kvMirror.InFlight)
	if err := capGate.ValidateStartup(specs); err != nil {
		_ = segRing.Close()
		_ = kvMirror.Close()
		return err
	}

	chainID := strings.TrimSpace(cfg.ChainID)
	if chainID == "" {
		chainID = "trueopen-local"
	}
	operator := strings.TrimSpace(cfg.LocalIdentity.OperatorAddress)
	if operator == "" {
		operator = "trueopen-local-worker"
	}
	acceptor, err := worker.NewPreDispatchStreamAcceptor(chainID, operator, segRing, kvMirror.InFlight, capGate)
	if err != nil {
		_ = segRing.Close()
		_ = kvMirror.Close()
		return fmt.Errorf("adr0047 init PreDispatchStreamAcceptor: %w", err)
	}

	casSpoolDir := strings.TrimSpace(cfg.ADR0047.MediaCAS.SpoolDir)
	if casSpoolDir == "" {
		switch {
		case strings.TrimSpace(cfg.Diffusion.StateDir) != "":
			casSpoolDir = filepath.Join(strings.TrimSpace(cfg.Diffusion.StateDir), "cas-spool")
		case strings.TrimSpace(cfg.Verifier.Audit.Checker.WorkDir) != "":
			casSpoolDir = filepath.Join(strings.TrimSpace(cfg.Verifier.Audit.Checker.WorkDir), "cas-spool")
		case strings.TrimSpace(cfg.Store.Path) != "":
			casSpoolDir = filepath.Join(strings.TrimSpace(cfg.Store.Path), "cas-spool")
		}
	}
	casCfg := casclient.ClientConfig{
		P2PNeighborEndpoints: cfg.ADR0047.MediaCAS.P2PNeighborEndpoints,
		RegionalCASEndpoint:  cfg.ADR0047.MediaCAS.RegionalCASEndpoint,
		MaxLoRABytes:         cfg.ADR0047.MediaCAS.MaxLoRABytes,
		MaxVoicePromptBytes:  cfg.ADR0047.MediaCAS.MaxVoicePromptBytes,
		MaxAudioInputBytes:   cfg.ADR0047.MediaCAS.MaxAudioInputBytes,
		ChainID:              chainID,
		SpoolDir:             casSpoolDir,
		DefaultDigestSigner: func(ctx context.Context, digest [32]byte) ([]byte, []byte, error) {
			_, pubHex := rt.WorkloadIdentity()
			pubBytes, decErr := hex.DecodeString(strings.TrimPrefix(strings.TrimSpace(pubHex), "0x"))
			if decErr != nil || len(pubBytes) != 33 {
				return nil, nil, fmt.Errorf("workload service pubkey unavailable for TRUEOPEN_CAS_AUTH_V1")
			}
			sig, sErr := rt.DispatchSigner()(ctx, digest)
			if sErr != nil {
				return nil, nil, sErr
			}
			return pubBytes, sig, nil
		},
	}
	casPrivHex := strings.TrimSpace(cfg.ADR0047.MediaCAS.ServicePrivKeyHex)
	if casPrivHex == "" {
		casPrivHex = strings.TrimSpace(cfg.ADR0047.OpeningDA.ServicePrivKeyHex)
	}
	if casPrivHex != "" {
		rawPriv, decErr := hex.DecodeString(strings.TrimPrefix(casPrivHex, "0x"))
		if decErr != nil || len(rawPriv) != 32 {
			segmentring.Zeroize(rawPriv)
			_ = segRing.Close()
			_ = kvMirror.Close()
			return fmt.Errorf("adr0047.media_cas.service_privkey_hex must be 64 hex chars")
		}
		priv := secp256k1.PrivKeyFromBytes(rawPriv)
		casCfg.DefaultSignerPrivKey = priv
		casCfg.DefaultDecryptionPrivKey = priv
		segmentring.Zeroize(rawPriv)
	} else if rt != nil && rt.signingClient != nil {
		if pkProvider, ok := rt.signingClient.(interface {
			PrivateKeyFor(keyRef string) (*secp256k1.PrivateKey, bool)
		}); ok {
			if priv, found := pkProvider.PrivateKeyFor(cfg.LocalIdentity.ServiceKeyRef); found && priv != nil {
				casCfg.DefaultSignerPrivKey = priv
				casCfg.DefaultDecryptionPrivKey = priv
			}
		}
	}
	mediaCAS := casclient.NewClient(casCfg)

	shadowModelID := strings.TrimSpace(cfg.ModelManagement.ModelName)
	if shadowModelID == "" && len(specs) > 0 {
		shadowModelID = strings.TrimSpace(specs[0].ModelID)
	}
	if shadowModelID == "" {
		if refs, refErr := cfg.LocalIdentity.ModelProfiles(); refErr == nil && len(refs) > 0 {
			shadowModelID = refs[0].ModelID
		}
	}
	loraShadow, err := lorahotswap.NewDefaultRuntimeShadow(shadowModelID)
	if err != nil {
		_ = segRing.Close()
		_ = kvMirror.Close()
		return fmt.Errorf("adr0047 init CleanBaseWeightShadow: %w", err)
	}

	rt.KVMirror = kvMirror
	rt.SegmentRing = segRing
	rt.CapabilityGate = capGate
	rt.ProfileGates = specByKey
	rt.StreamAcceptor = acceptor
	rt.MediaCAS = mediaCAS
	rt.LoRAShadow = loraShadow
	rt.closers = append(rt.closers, segRing, kvMirror)

	// Activate 60% PanelCapacity work-unit gate immediately when Verifier.Audit is enabled.
	if cfg.Verifier.Audit.Enabled {
		_ = rt.PanelCapacity()
	}

	// Optional OpeningDA RelayCustodyServer + HTTP push transport initialization from config.
	if privHex := strings.TrimSpace(cfg.ADR0047.OpeningDA.ServicePrivKeyHex); privHex != "" {
		rawPriv, err := hex.DecodeString(strings.TrimPrefix(privHex, "0x"))
		if err != nil || len(rawPriv) != 32 {
			segmentring.Zeroize(rawPriv)
			return fmt.Errorf("adr0047.opening_da.service_privkey_hex must be 64 hex chars")
		}
		privKey := secp256k1.PrivKeyFromBytes(rawPriv)
		segmentring.Zeroize(rawPriv)

		partyIdx := 0
		if cfg.ADR0047.OpeningDA.PartyIndex != nil {
			partyIdx = *cfg.ADR0047.OpeningDA.PartyIndex
		}
		if _, err := rt.EnableRelayCustodyServer(partyIdx, privKey); err != nil {
			return err
		}
		if len(cfg.ADR0047.OpeningDA.PanelEndpoints) == 3 {
			var panelEPs [3]string
			copy(panelEPs[:], cfg.ADR0047.OpeningDA.PanelEndpoints[:3])
			var proverEPs [2]string
			copy(proverEPs[:], cfg.ADR0047.OpeningDA.ProverEndpoints)
			transport := &openingda.HTTPOpeningTransport{
				SenderPrivKey:   privKey,
				PanelEndpoints:  panelEPs,
				ProverEndpoints: proverEPs,
				ChunkBytes:      cfg.ADR0047.OpeningDA.RelayChunkBytes,
			}
			rt.SetOpeningDATargets(transport, transport)
		}
	}

	// Register live H+2 segment VRF chain event observer on Reconciler.
	rt.SetSegmentVRFObserver(rt.observeSegmentVRFKeeperEvent)
	return nil
}

// EnsurePanelCapacity returns the runtime's PanelCapacity initialized with the 60%
// in-flight verification work-unit admission gate (SetMaxEpochVerifyCapacityUnits),
// constructing one even when rt was instantiated directly as &Runtime{} in tests.
func (r *Runtime) EnsurePanelCapacity(auditCfg config.AuditDutyConfig) *auditduty.PanelCapacity {
	maxUnits := EffectiveMaxEpochVerifyCapacityUnits(auditCfg.MaxEpochVerifyCapacityUnits)
	if r == nil {
		cap := auditduty.NewPanelCapacity(int(auditCfg.MaxOpenPanelDuties))
		cap.SetMaxEpochVerifyCapacityUnits(maxUnits)
		return cap
	}
	r.panelCapacityOnce.Do(func() {
		maxOpen := auditCfg.MaxOpenPanelDuties
		if maxOpen == 0 {
			maxOpen = r.cfg.Verifier.Audit.MaxOpenPanelDuties
		}
		r.panelCapacity = auditduty.NewPanelCapacity(int(maxOpen))
		r.panelCapacity.SetMaxEpochVerifyCapacityUnits(maxUnits)
	})
	if r.panelCapacity != nil && r.panelCapacity.MaxEpochVerifyCapacityUnits() == 0 {
		r.panelCapacity.SetMaxEpochVerifyCapacityUnits(maxUnits)
	}
	return r.panelCapacity
}

// ProfileSpecFor returns the configured handraise.ProfileSpec for modelID@profileVersion,
// or a baseline spec carrying modelID and profileVersion so AdmissionBrake checks always run.
func (r *Runtime) ProfileSpecFor(modelID string, profileVersion uint32) handraise.ProfileSpec {
	if r != nil && r.ProfileGates != nil {
		if spec, ok := r.ProfileGates[config.MinPriceBidKey(modelID, profileVersion)]; ok {
			return spec
		}
	}
	if profileVersion == 0 {
		profileVersion = 1
	}
	return handraise.ProfileSpec{
		ModelID:        modelID,
		ProfileVersion: profileVersion,
	}
}

// EnableRelayCustodyServer mounts an authenticated H+2 5-party RelayCustodyServer on Runtime
// with <0.5s pure-CPU SLPOPN standalone opening check wired in.
func (r *Runtime) EnableRelayCustodyServer(partyIndex int, privKey *secp256k1.PrivateKey) (*openingda.RelayCustodyServer, error) {
	if r == nil {
		return nil, fmt.Errorf("daemon: nil runtime")
	}
	chainID := strings.TrimSpace(r.cfg.ChainID)
	if chainID == "" {
		chainID = "trueopen-local"
	}
	srv, err := openingda.NewRelayCustodyServer(chainID, partyIndex, privKey)
	if err != nil {
		return nil, err
	}
	srv.CheckOpeningOnly = func(segDigest [32]byte, plaintext []byte) error {
		op, err := segmentring.UnmarshalSegmentOpening(plaintext)
		if err != nil {
			return err
		}
		defer op.Zeroize()
		if op.Header.Digest() != segDigest {
			return fmt.Errorf("openingda: segment digest mismatch")
		}
		return op.VerifyStandalone()
	}
	r.adr0047Mu.Lock()
	r.RelayCustody = srv
	r.adr0047Mu.Unlock()
	return srv, nil
}

// SetOpeningDATargets binds the Panel {V1,V2,V3} and Prover {P1,P2} push transports used when
// H+2 VRF samples a SubStreamSegment from SegmentRingBuffer.
func (r *Runtime) SetOpeningDATargets(panel openingda.PanelPushTarget, prover openingda.ProverPushTarget) {
	if r == nil {
		return
	}
	r.adr0047Mu.Lock()
	r.openingPanelTarget = panel
	r.openingProverTarget = prover
	r.adr0047Mu.Unlock()
}

// CurrentLoRAShadow returns the runtime's active CleanBaseWeightShadow safely under lock.
func (r *Runtime) CurrentLoRAShadow() *lorahotswap.CleanBaseWeightShadow {
	if r == nil {
		return nil
	}
	r.adr0047Mu.RLock()
	defer r.adr0047Mu.RUnlock()
	return r.LoRAShadow
}

// RegisterCleanBaseWeights initializes CleanBaseWeightShadow on Runtime for <15ms 0-ulp
// multi-tenant private LoRA hot-swapping on diffusion / multimodal workers.
func (r *Runtime) RegisterCleanBaseWeights(modelID string, baseLayers map[string]lorahotswap.BaseLayerTensor) (*lorahotswap.CleanBaseWeightShadow, error) {
	if r == nil {
		return nil, fmt.Errorf("daemon: nil runtime")
	}
	shadow, err := lorahotswap.NewCleanBaseWeightShadow(modelID, baseLayers)
	if err != nil {
		return nil, err
	}
	r.adr0047Mu.Lock()
	r.LoRAShadow = shadow
	r.adr0047Mu.Unlock()
	return shadow, nil
}

// SetSegmentVRFObserver registers the runtime's H+2 segment VRF chain event handler.
func (r *Runtime) SetSegmentVRFObserver(fn func(context.Context, chainclient.KeeperEvent) error) {
	if r == nil || r.segmentVRFObserver == nil || fn == nil {
		return
	}
	r.segmentVRFObserver.fn.Store(&fn)
}

// PreDispatchTokenStep describes one prefill or decode token step pushed through the
// PreDispatchStreamAcceptor -> DualHostKVMirror -> StreamSegmenter -> SegmentRingBuffer pipeline.
type PreDispatchTokenStep struct {
	IsPrefill    bool
	TokenID      uint32
	KVBF16       []byte
	KVCommitment [48]byte
	AnchorData   []byte
	FeeMicro     uint64
	NextCapsule  segmentring.BoundaryCapsule
	BlockHeight  uint64
	StepTime     time.Time
}

// PreDispatchStreamResult reports the accepted stream handle and emitted segment headers.
type PreDispatchStreamResult struct {
	Accepted       *worker.AcceptedPreDispatchStream
	SegmentHeaders []dispatch.SubStreamSegmentHeader
	SegmentDigests [][32]byte
}

// ExecutePreDispatchStream runs the full hot-path streaming execution loop:
//  1. PreDispatchStreamAcceptor.AcceptAndFlushHeader (<5ms X-TrueOpen-Stream-Accepted: 1, brake & InFlightKVRing reservation);
//  2. Streams every token's bf16 K||V + BLS12-381 C_t into DualHostKVMirror.InFlight (updating CumKVMMRRoot);
//  3. Feeds StreamSegmenter to emit self-contained SLPOPN\x02\n SubStreamSegments into SegmentRingBuffer;
//  4. Registers every committed segment range on InFlightKVRing and marks the stream [DONE] on completion.
func (r *Runtime) ExecutePreDispatchStream(
	ctx context.Context,
	rw http.ResponseWriter,
	acceptReq worker.StreamAcceptRequest,
	taskID [32]byte,
	steps []PreDispatchTokenStep,
	finalizeEOS bool,
) (*PreDispatchStreamResult, error) {
	if r == nil || r.StreamAcceptor == nil || r.KVMirror == nil || r.SegmentRing == nil {
		return nil, fmt.Errorf("daemon: ADR-0047 streaming pipeline is not initialized")
	}
	if acceptReq.Profile.ProfileVersion == 0 {
		acceptReq.Profile = r.ProfileSpecFor(acceptReq.Profile.ModelID, 1)
	}
	accepted, err := r.StreamAcceptor.AcceptAndFlushHeader(ctx, rw, acceptReq)
	if err != nil {
		return nil, err
	}
	if len(steps) == 0 && !finalizeEOS {
		return &PreDispatchStreamResult{Accepted: accepted}, nil
	}

	winDur := DefaultStreamSegmentWindowFlush
	if r.cfg.ADR0047.SegmentRing.WindowFlushMS > 0 {
		winDur = time.Duration(r.cfg.ADR0047.SegmentRing.WindowFlushMS) * time.Millisecond
	}
	segBuilder := segmentring.NewStreamSegmenter(taskID, winDur, r.SegmentRing)
	kvBytesPerTok := r.KVMirror.InFlight.KVBytesPerToken()
	if kvBytesPerTok == 0 {
		kvBytesPerTok = kvmirror.DefaultBF16KVBytesPerToken
	}

	registerEmitted := func(hdr dispatch.SubStreamSegmentHeader) error {
		return r.KVMirror.InFlight.RegisterSegment(accepted.StreamID, hdr.Digest(), hdr.StartTokenPos, hdr.EndTokenPos)
	}

	for idx, st := range steps {
		kvSlice := st.KVBF16
		if len(kvSlice) == 0 {
			kvSlice = make([]byte, kvBytesPerTok)
		}
		mmrRoot, err := r.KVMirror.InFlight.AppendToken(accepted.StreamID, uint32(idx), kvSlice, st.KVCommitment)
		if err != nil {
			_ = accepted.AbortBeforeSegments()
			return nil, err
		}
		now := st.StepTime
		if now.IsZero() {
			now = time.Now()
		}
		height := st.BlockHeight
		if height == 0 {
			height = acceptReq.CurrentHeight
		}
		stepIn := segmentring.StepInput{
			TokenID:      st.TokenID,
			AnchorData:   st.AnchorData,
			KVCommitment: st.KVCommitment,
			FeeMicro:     st.FeeMicro,
			CumKVMMRRoot: mmrRoot,
			NextCapsule:  st.NextCapsule,
		}
		isLastEOS := finalizeEOS && idx == len(steps)-1 && !st.IsPrefill
		if isLastEOS {
			emitted, err := segBuilder.FinalizeEOS(&stepIn, now, height)
			if err != nil {
				return nil, err
			}
			for _, seg := range emitted {
				if err := registerEmitted(seg.Header); err != nil {
					return nil, err
				}
			}
			continue
		}
		if st.IsPrefill {
			em, err := segBuilder.PushPrefillStep(stepIn, now, height)
			if err != nil {
				return nil, err
			}
			if em != nil {
				if err := registerEmitted(em.Header); err != nil {
					return nil, err
				}
			}
		} else {
			emitted, err := segBuilder.PushDecodeStep(stepIn, now, height)
			if err != nil {
				return nil, err
			}
			for _, seg := range emitted {
				if err := registerEmitted(seg.Header); err != nil {
					return nil, err
				}
			}
		}
	}

	// If finalizeEOS was requested and all steps were prefill or final segment still buffered, flush EOS.
	headersSoFar := segBuilder.EmittedHeaders()
	if finalizeEOS && (len(headersSoFar) == 0 || !headersSoFar[len(headersSoFar)-1].HasEOS) {
		emitted, err := segBuilder.FinalizeEOS(nil, time.Now(), acceptReq.CurrentHeight)
		if err != nil {
			return nil, err
		}
		for _, seg := range emitted {
			if err := registerEmitted(seg.Header); err != nil {
				return nil, err
			}
		}
	}

	if err := accepted.MarkDone(); err != nil {
		return nil, err
	}

	headers := segBuilder.EmittedHeaders()
	digests := make([][32]byte, len(headers))
	for i, h := range headers {
		digests[i] = h.Digest()
	}
	return &PreDispatchStreamResult{
		Accepted:       accepted,
		SegmentHeaders: headers,
		SegmentDigests: digests,
	}, nil
}

// HPlus2SegmentVRFOutcome represents the chain's H+2 VRF audit draw outcome for one SubStreamSegment.
type HPlus2SegmentVRFOutcome struct {
	TaskID        [32]byte
	StreamID      [32]byte
	SegmentDigest [32]byte
	DrawHeight    uint64
	Sampled       bool
	FivePartyPubs [dispatch.FivePartyCount][]byte
	WorkerPubKey  []byte
	PanelTarget   openingda.PanelPushTarget
	ProverTarget  openingda.ProverPushTarget
}

// HandleHPlus2SegmentVRFOutcome links chain H+2 VRF audit draws to SegmentRingBuffer,
// DualHostKVMirror.InFlight, and OpeningDA:
//   - Non-sampled: immediately calls SegmentRing.ResolveNotSampled + InFlightKVRing.OnSegmentVRFNotSampled (0x00 wipe);
//   - Sampled: extracts standalone SLPOPN\x02\n opening, authorizes RelayCustodyServer peers, seals with KC_tag
//     via openingda.DistributeSampledOpening, collects >= 2/3 staked Panel OpeningDAReceipt, and releases custody.
func (r *Runtime) HandleHPlus2SegmentVRFOutcome(ctx context.Context, outcome HPlus2SegmentVRFOutcome) (*openingda.DistributionResult, error) {
	if r == nil || r.SegmentRing == nil {
		return nil, fmt.Errorf("daemon: SegmentRingBuffer is not initialized")
	}
	var zero [32]byte
	if !outcome.Sampled {
		if err := r.SegmentRing.ResolveNotSampled(outcome.SegmentDigest, outcome.DrawHeight); err != nil {
			return nil, err
		}
		if r.KVMirror != nil && r.KVMirror.InFlight != nil && outcome.StreamID != zero {
			if err := r.KVMirror.InFlight.OnSegmentVRFNotSampled(outcome.StreamID, outcome.SegmentDigest); err != nil && !errors.Is(err, kvmirror.ErrStreamNotFound) {
				return nil, err
			}
		}
		return nil, nil
	}

	sampledOpening, err := r.SegmentRing.ExtractSampledOpening(outcome.SegmentDigest, outcome.DrawHeight)
	if err != nil {
		return nil, err
	}
	defer sampledOpening.Zeroize()

	if r.KVMirror != nil && r.KVMirror.InFlight != nil && outcome.StreamID != zero {
		if err := r.KVMirror.InFlight.OnSegmentVRFSampled(outcome.StreamID, outcome.SegmentDigest); err != nil && !errors.Is(err, kvmirror.ErrStreamNotFound) {
			return nil, err
		}
	}

	slpopnBlob, err := sampledOpening.MarshalSLPOPNV2()
	if err != nil {
		return nil, err
	}
	defer segmentring.Zeroize(slpopnBlob)

	r.adr0047Mu.RLock()
	relaySrv := r.RelayCustody
	panelTarget := outcome.PanelTarget
	if panelTarget == nil {
		panelTarget = r.openingPanelTarget
	}
	proverTarget := outcome.ProverTarget
	if proverTarget == nil {
		proverTarget = r.openingProverTarget
	}
	r.adr0047Mu.RUnlock()

	taskID := outcome.TaskID
	if taskID == zero {
		taskID = sampledOpening.Header.TaskID
	}
	if relaySrv != nil {
		relaySrv.AuthorizeSegmentPeers(taskID, outcome.SegmentDigest, outcome.FivePartyPubs, outcome.WorkerPubKey)
	}
	if panelTarget == nil {
		return nil, fmt.Errorf("daemon: sampled segment %x requires OpeningDA PanelPushTarget", outcome.SegmentDigest)
	}

	chainID := strings.TrimSpace(r.cfg.ChainID)
	if chainID == "" {
		chainID = "trueopen-local"
	}
	distRes, err := openingda.DistributeSampledOpening(
		ctx,
		openingda.SampledOpeningJob{
			ChainID:       chainID,
			TaskID:        taskID,
			SegmentDigest: outcome.SegmentDigest,
			FivePartyPubs: outcome.FivePartyPubs,
			OpeningBlob:   slpopnBlob,
		},
		panelTarget,
		proverTarget,
		nil,
	)
	if err != nil {
		return nil, err
	}

	panelPubs := openingda.ExtractPanelPubKeys(outcome.FivePartyPubs)
	if err := r.SegmentRing.ConfirmOpeningDAReceipt(outcome.SegmentDigest, distRes.DAReceipt, panelPubs); err != nil {
		return nil, err
	}
	if r.KVMirror != nil && r.KVMirror.InFlight != nil && outcome.StreamID != zero {
		if err := r.KVMirror.InFlight.OnSegmentOpeningDAReceiptConfirmed(outcome.StreamID, outcome.SegmentDigest); err != nil && !errors.Is(err, kvmirror.ErrStreamNotFound) {
			return nil, err
		}
	}
	return &distRes, nil
}

func (r *Runtime) observeSegmentVRFKeeperEvent(ctx context.Context, event chainclient.KeeperEvent) error {
	if r == nil || r.SegmentRing == nil {
		return nil
	}
	segHex := strings.TrimSpace(event.Attributes["segment_digest"])
	if segHex == "" {
		return nil
	}
	rawSeg, err := hex.DecodeString(strings.TrimPrefix(segHex, "0x"))
	if err != nil || len(rawSeg) != 32 {
		return fmt.Errorf("invalid segment_digest attribute %q", segHex)
	}
	var outcome HPlus2SegmentVRFOutcome
	copy(outcome.SegmentDigest[:], rawSeg)
	outcome.DrawHeight = event.Position.Height
	outcome.Sampled = strings.EqualFold(strings.TrimSpace(event.Attributes["sampled"]), "true") ||
		strings.TrimSpace(event.Attributes["sampled"]) == "1"

	if rawTask, err := hex.DecodeString(strings.TrimPrefix(strings.TrimSpace(event.TaskID), "0x")); err == nil && len(rawTask) == 32 {
		copy(outcome.TaskID[:], rawTask)
	}
	if streamHex := strings.TrimSpace(event.Attributes["stream_id"]); streamHex != "" {
		if rawStream, err := hex.DecodeString(strings.TrimPrefix(streamHex, "0x")); err == nil && len(rawStream) == 32 {
			copy(outcome.StreamID[:], rawStream)
		}
	}
	if pubsCSV := strings.TrimSpace(event.Attributes["five_party_pubkeys"]); pubsCSV != "" {
		parts := strings.Split(pubsCSV, ",")
		if len(parts) == dispatch.FivePartyCount {
			for i, ph := range parts {
				dec, err := hex.DecodeString(strings.TrimPrefix(strings.TrimSpace(ph), "0x"))
				if err != nil || len(dec) != 33 {
					return fmt.Errorf("invalid five_party_pubkeys[%d]", i)
				}
				outcome.FivePartyPubs[i] = dec
			}
		}
	}
	_, err = r.HandleHPlus2SegmentVRFOutcome(ctx, outcome)
	if errors.Is(err, segmentring.ErrSegmentNotFound) {
		return nil // segment belonged to another worker node
	}
	return err
}

// PrivateMultimodalTaskRequest describes an image/video/speech task referencing a private
// MediaCAS `voice_prompt_sha256` and/or private user LoRA adapter (`TVP1` + `TRUEOPEN_CAS_AUTH_V1`).
type PrivateMultimodalTaskRequest struct {
	Credential        casclient.AuthCredential
	HasVoicePrompt    bool
	VoicePromptSHA256 [32]byte
	VoiceCASKey       [32]byte

	HasPrivateLoRA  bool
	LoRAAdapterID   string
	LoRAPlainSHA256 [32]byte
	LoRACASKey      [32]byte
	// ParseLoRADeltas decodes the decrypted in-RAM LoRA payload into target BaseLayer deltas.
	ParseLoRADeltas func(loraPlain []byte) ([]lorahotswap.LoRALayerDelta, error)
}

// ExecutePrivateMultimodalTask pulls encrypted `voice_prompt_sha256` and/or private LoRA from
// MediaCAS strictly in RAM (`TVP1` + `TRUEOPEN_CAS_AUTH_V1`), mounts the LoRA onto
// CleanBaseWeightShadow, runs execFn, and deterministically zeroizes all biometric / LoRA
// secret buffers (`0x00`) while restoring clean base weights bit-for-bit (`0-ulp`).
func (r *Runtime) ExecutePrivateMultimodalTask(
	ctx context.Context,
	req PrivateMultimodalTaskRequest,
	execFn func(ctx context.Context, voicePromptPlain []byte) error,
) (retErr error) {
	if r == nil || r.MediaCAS == nil {
		return fmt.Errorf("daemon: MediaCAS client is not initialized")
	}
	var voiceBuf *casclient.EphemeralSecretBuffer
	if req.HasVoicePrompt {
		var err error
		voiceBuf, err = r.MediaCAS.FetchVoicePrompt(ctx, req.VoicePromptSHA256, req.VoiceCASKey, req.Credential)
		if err != nil {
			segmentring.Zeroize(req.VoiceCASKey[:])
			segmentring.Zeroize(req.LoRACASKey[:])
			return err
		}
		defer func() {
			if cErr := voiceBuf.Close(); cErr != nil && retErr == nil {
				retErr = cErr
			}
		}()
	}

	var mountedLoRA bool
	if req.HasPrivateLoRA {
		r.adr0047Mu.RLock()
		shadow := r.LoRAShadow
		r.adr0047Mu.RUnlock()
		if shadow == nil {
			return fmt.Errorf("daemon: CleanBaseWeightShadow is not registered for private LoRA execution")
		}
		loraBuf, err := r.MediaCAS.FetchPrivateLoRA(ctx, req.LoRAPlainSHA256, req.LoRACASKey, req.Credential)
		if err != nil {
			return err
		}
		loraPlain, err := loraBuf.Bytes()
		if err != nil {
			_ = loraBuf.Close()
			return err
		}
		if req.ParseLoRADeltas == nil {
			_ = loraBuf.Close()
			return fmt.Errorf("daemon: ParseLoRADeltas is required when HasPrivateLoRA is true")
		}
		deltas, parseErr := req.ParseLoRADeltas(loraPlain)
		_ = loraBuf.Close() // wipe raw LoRA bytes immediately after extracting layer deltas
		if parseErr != nil {
			for i := range deltas {
				deltas[i].Zeroize()
			}
			return parseErr
		}
		adapterID := req.LoRAAdapterID
		if adapterID == "" {
			adapterID = hex.EncodeToString(req.LoRAPlainSHA256[:8])
		}
		_, mountErr := shadow.SwitchLoRA(adapterID, deltas)
		for i := range deltas {
			deltas[i].Zeroize()
		}
		if mountErr != nil {
			return mountErr
		}
		mountedLoRA = true
		defer func() {
			if _, uErr := shadow.UnmountLoRA(); uErr != nil && retErr == nil {
				retErr = uErr
			}
		}()
	}
	_ = mountedLoRA

	var voiceView []byte
	if voiceBuf != nil {
		var err error
		voiceView, err = voiceBuf.Bytes()
		if err != nil {
			return err
		}
	}
	if execFn == nil {
		return nil
	}
	return execFn(ctx, voiceView)
}

type preDispatchHTTPWireReq struct {
	Ticket             dispatch.PreDispatchTicket `json:"ticket"`
	NexusPubKeyHex     string                     `json:"nexus_pubkey_hex"`
	CurrentHeight      uint64                     `json:"current_height"`
	Profile            handraise.ProfileSpec      `json:"profile"`
	TaskIDHex          string                     `json:"task_id_hex,omitempty"`
	FinalizeEOS        bool                       `json:"finalize_eos,omitempty"`
	SyntheticStepCount int                        `json:"synthetic_step_count,omitempty"`
}

// ADR0047HTTPHandler mounts `/v1/predispatch/stream` (PreDispatchStreamAcceptor `<5ms`
// `X-TrueOpen-Stream-Accepted: 1` ingress) and `/v1/openingda/` (RelayCustodyServer)
// onto cortexd's HTTP server while delegating all other routes to fallback.
func (r *Runtime) ADR0047HTTPHandler(fallback http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if r != nil {
			switch {
			case req.URL.Path == "/v1/predispatch/stream":
				r.handlePreDispatchStreamHTTP(w, req)
				return
			case strings.HasPrefix(req.URL.Path, "/v1/openingda/"):
				r.adr0047Mu.RLock()
				relay := r.RelayCustody
				r.adr0047Mu.RUnlock()
				if relay == nil {
					http.Error(w, "openingda RelayCustodyServer not active on this node", http.StatusServiceUnavailable)
					return
				}
				relay.Handler().ServeHTTP(w, req)
				return
			}
		}
		if fallback != nil {
			fallback.ServeHTTP(w, req)
			return
		}
		http.NotFound(w, req)
	})
}

func (r *Runtime) handlePreDispatchStreamHTTP(w http.ResponseWriter, req *http.Request) {
	if req.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if r == nil || r.StreamAcceptor == nil {
		http.Error(w, "stream acceptor unavailable", http.StatusServiceUnavailable)
		return
	}
	body, err := io.ReadAll(io.LimitReader(req.Body, 4<<20))
	if err != nil {
		http.Error(w, "read request body: "+err.Error(), http.StatusBadRequest)
		return
	}
	var wireReq preDispatchHTTPWireReq
	if err := json.Unmarshal(body, &wireReq); err != nil {
		http.Error(w, "decode request json: "+err.Error(), http.StatusBadRequest)
		return
	}
	nexusPub, err := hex.DecodeString(strings.TrimPrefix(strings.TrimSpace(wireReq.NexusPubKeyHex), "0x"))
	if err != nil || len(nexusPub) != 33 {
		http.Error(w, "invalid nexus_pubkey_hex", http.StatusBadRequest)
		return
	}
	height := wireReq.CurrentHeight
	if height == 0 {
		height = r.ChainTipHeight()
	}
	profile := wireReq.Profile
	if profile.ProfileVersion == 0 {
		profile = r.ProfileSpecFor(profile.ModelID, 1)
	}
	acceptReq := worker.StreamAcceptRequest{
		Ticket:             wireReq.Ticket,
		NexusPubCompressed: nexusPub,
		CurrentHeight:      height,
		Profile:            profile,
	}

	if wireReq.SyntheticStepCount <= 0 {
		accepted, err := r.StreamAcceptor.AcceptAndFlushHeader(req.Context(), w, acceptReq)
		if err != nil {
			return
		}
		if wireReq.FinalizeEOS {
			_ = accepted.MarkDone()
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"stream_id":         hex.EncodeToString(accepted.StreamID[:]),
			"accept_latency_us": accepted.AcceptLatency.Microseconds(),
		})
		return
	}

	var taskID [32]byte
	if wireReq.TaskIDHex != "" {
		rawTID, err := hex.DecodeString(strings.TrimPrefix(strings.TrimSpace(wireReq.TaskIDHex), "0x"))
		if err != nil || len(rawTID) != 32 {
			http.Error(w, "invalid task_id_hex", http.StatusBadRequest)
			return
		}
		copy(taskID[:], rawTID)
	} else {
		taskID = wireReq.Ticket.SessionID
	}
	steps := make([]PreDispatchTokenStep, wireReq.SyntheticStepCount)
	for i := range steps {
		steps[i] = PreDispatchTokenStep{
			TokenID:     uint32(100 + i),
			FeeMicro:    10,
			BlockHeight: height,
		}
	}
	res, err := r.ExecutePreDispatchStream(req.Context(), w, acceptReq, taskID, steps, wireReq.FinalizeEOS)
	if err != nil {
		return
	}
	digHexes := make([]string, len(res.SegmentDigests))
	for i, d := range res.SegmentDigests {
		digHexes[i] = hex.EncodeToString(d[:])
	}
	_ = json.NewEncoder(w).Encode(map[string]any{
		"stream_id":         hex.EncodeToString(res.Accepted.StreamID[:]),
		"accept_latency_us": res.Accepted.AcceptLatency.Microseconds(),
		"segments":          digHexes,
		"segment_count":     strconv.Itoa(len(digHexes)),
	})
}
