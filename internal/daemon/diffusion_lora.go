package daemon

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"

	"github.com/TrueOpen/cortex/internal/builderclient"
	"github.com/TrueOpen/cortex/internal/chainclient"
	"github.com/TrueOpen/cortex/internal/codec"
	"github.com/TrueOpen/cortex/internal/imgvid"
)

// LoRA files of image orders (wire ANCHOR_DIFFUSION_LORA_V1 section 5): the Worker and every panel member fetch
// each file by its SHA-256 from the Task Builders' LoRA stores, GET <endpoint>/v1/loras/<sha256> on the Builder's
// ingress origin, over the same pinned-TLS dial as the task-data calls. A panel member also falls back to the
// Worker's data endpoint (imgvid.HTTPMaterial.Lora). Every body is bounded and hashed by imgvid.FetchLoraFile, so a
// Builder that serves nothing or other bytes is only skipped.

// BuilderLoraStores lists the LoRA stores a task's files are read from.
type BuilderLoraStores struct {
	// Endpoints resolves a Builder operator's descriptor endpoint and TLS pin.
	Endpoints BuilderEndpointResolver
	// Selected reads the task's frozen Task Builder list, asked first and in the chain's order.
	Selected chainclient.SelectedTaskBuildersReader
	// Extra are further Builder operators asked after the task's own (the Worker's configured dispatch
	// Builders), skipping any already asked. A panel member sets none: the contract names the Task Builders.
	Extra []string
	// HTTP is the client; nil uses builderclient.NewLoraStoreHTTPClient.
	HTTP *http.Client
	// Transport is the task-data transport decision (nexus.allow_insecure_descriptor,
	// nexus.downgrade_descriptor_tls), applied to the store's address the same way.
	Transport builderclient.TaskDataTransport
	// Auth signs each download with this node's service key for the profile it is for; the stores serve
	// files only to the Workers and Auditors of a profile they were checked against. Nil sends unsigned
	// reads, which such a store refuses.
	Auth ServiceRequestSigner
}

// ServiceRequestSigner signs a service request outside the task-data RPCs (*taskdataauth.Authenticator).
type ServiceRequestSigner interface {
	SignServiceRequest(ctx context.Context, audience, method string, bodyDigest codec.Hash) (builderclient.TaskDataRequestAuth, error)
}

// signedHeader is the ServiceRequestAuthHeader of one request, or nil without a signer.
func signedHeader(ctx context.Context, signer ServiceRequestSigner, audience, method string, digest codec.Hash) (http.Header, error) {
	if signer == nil {
		return nil, nil
	}
	auth, err := signer.SignServiceRequest(ctx, audience, method, digest)
	if err != nil {
		return nil, err
	}
	value, err := builderclient.EncodeServiceRequestAuth(auth)
	if err != nil {
		return nil, err
	}
	return http.Header{builderclient.ServiceRequestAuthHeader: {value}}, nil
}

// Sources returns one source per Builder, the task's Task Builders first. A failure to read the task's list is
// returned with the Extra sources, so the caller can still try those.
func (s BuilderLoraStores) Sources(ctx context.Context, taskID, modelID string, profileVersion uint32) ([]imgvid.LoraSource, error) {
	if s.Endpoints == nil {
		return nil, errors.New("no Builder endpoint resolver for the LoRA stores")
	}
	var operators []string
	var listErr error
	if s.Selected != nil {
		selected, err := s.Selected.SelectedTaskBuilders(ctx, taskID)
		if err != nil {
			listErr = err
		}
		operators = append(operators, selected...)
	} else if len(s.Extra) == 0 {
		listErr = errors.New("no Task Builder list reader for the LoRA stores")
	}
	seen := map[string]bool{}
	for _, operator := range operators {
		seen[operator] = true
	}
	for _, operator := range s.Extra {
		operator = strings.TrimSpace(operator)
		if operator != "" && !seen[operator] {
			seen[operator] = true
			operators = append(operators, operator)
		}
	}
	client := s.HTTP
	if client == nil {
		client = builderclient.NewLoraStoreHTTPClient()
	}
	sources := make([]imgvid.LoraSource, 0, len(operators))
	for _, operator := range operators {
		sources = append(sources, imgvid.LoraSource{Name: "Builder " + operator,
			Open: func(ctx context.Context, sha256Hex string) (io.ReadCloser, error) {
				header, err := signedHeader(ctx, s.Auth, operator, builderclient.ServiceRequestGetLoraFile,
					builderclient.LoraDownloadBodyDigest(builderclient.ServiceRequestGetLoraFile, sha256Hex, modelID, profileVersion))
				if err != nil {
					return nil, fmt.Errorf("sign the LoRA download: %w", err)
				}
				if header != nil {
					header.Set(builderclient.LoraModelIDHeader, strings.ToLower(strings.TrimPrefix(modelID, "0x")))
					header.Set(builderclient.LoraProfileVersionHeader, strconv.FormatUint(uint64(profileVersion), 10))
				}
				var body io.ReadCloser
				err = dialBuilder(ctx, s.Endpoints, operator, func(ctx context.Context, endpoint BuilderEndpoint) error {
					opened, err := builderclient.OpenLoraFile(ctx, client, endpoint.Endpoint, sha256Hex, s.Transport, header)
					body = opened
					return err
				})
				return body, err
			}})
	}
	return sources, listErr
}
