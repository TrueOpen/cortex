package taskdataauth

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/TrueOpen/cortex/internal/builderclient"
	"github.com/TrueOpen/cortex/internal/chainclient"
	"github.com/TrueOpen/cortex/internal/codec"
	"github.com/TrueOpen/cortex/internal/signer"
)

// SignServiceRequest authenticates a service request outside the task-data RPCs (a LoRA download
// from a Builder's store, a read of a Worker's data endpoint): the task-data CORTEX_SERVICE request
// authentication with method and bodyDigest, addressed to audience (the Builder or the Worker).
func (a *Authenticator) SignServiceRequest(ctx context.Context, audience, method string, bodyDigest codec.Hash) (builderclient.TaskDataRequestAuth, error) {
	serviceNonce, _, expiry, err := a.committedIdentity(ctx)
	if err != nil {
		return builderclient.TaskDataRequestAuth{}, err
	}
	nonce, err := freshNonce()
	if err != nil {
		return builderclient.TaskDataRequestAuth{}, err
	}
	request := builderclient.TaskDataRequestAuth{
		SchemaVersion: 1, ChainID: a.cfg.ChainID, BuilderAddress: audience,
		Method: method, BodyDigest: bodyDigest,
		RequesterKind: builderclient.TaskDataRequesterCortexService, Requester: a.cfg.OperatorAddress,
		ServiceAuthorizationNonce: serviceNonce, RequestNonce: nonce, ExpiresAtHeight: expiry,
	}
	digest, err := builderclient.TaskDataRequestSigningHash(request)
	if err != nil {
		return builderclient.TaskDataRequestAuth{}, err
	}
	if request.Signature, err = a.sign(ctx, digest); err != nil {
		return builderclient.TaskDataRequestAuth{}, err
	}
	return request, nil
}

// ErrServiceRequestRefused marks a service request that is not acceptable, as opposed to a chain
// read that failed.
var ErrServiceRequestRefused = errors.New("service request refused")

// ErrServiceRequestAhead marks a refusal this node's own chain view may be
// behind on: the requester has no service key yet in that view, or signs with
// an authorization nonce newer than the one the view holds. It wraps
// ErrServiceRequestRefused; a server may answer it as retryable.
var ErrServiceRequestAhead = errors.New("the request is ahead of this node's chain view")

// VerifyServiceRequest checks a service request addressed to this node (audience): bound to
// chainID, method and bodyDigest, signed by the requester's current ACTIVE Cortex service key under
// its current service_authorization_nonce, and not expired (expiry within maxExpiryBlocks of the
// height the key was read at). It returns the requester's operator address. An error wrapping
// ErrServiceRequestRefused is the request's; any other is the chain read's.
func VerifyServiceRequest(ctx context.Context, keys CurrentServiceKeyReader, chainID, audience, method string, bodyDigest codec.Hash,
	auth builderclient.TaskDataRequestAuth, maxExpiryBlocks uint64) (string, error) {
	refuse := func(format string, args ...any) (string, error) {
		return "", fmt.Errorf("%w: %s", ErrServiceRequestRefused, fmt.Sprintf(format, args...))
	}
	if auth.ChainID != chainID || auth.BuilderAddress != audience || auth.Method != method || auth.BodyDigest != bodyDigest {
		return refuse("the request is not for this node, chain, method and object")
	}
	digest, err := builderclient.TaskDataRequestSigningHash(auth)
	if err != nil {
		return refuse("%v", err)
	}
	if keys == nil {
		return "", errors.New("no service key reader")
	}
	binding, height, err := keys.CommittedCurrentServiceKey(ctx, chainclient.ParticipantTypeCortexNode, auth.Requester)
	if errors.Is(err, chainclient.ErrNotFound) {
		return "", fmt.Errorf("%w: %w: %s has no Cortex service key", ErrServiceRequestRefused, ErrServiceRequestAhead, auth.Requester)
	}
	if err != nil {
		return "", err
	}
	switch {
	case binding.OperatorAddress != auth.Requester:
		return refuse("the service key read is not %s's", auth.Requester)
	case binding.RevokedHeight.Uint64() != 0 && binding.RevokedHeight.Uint64() <= height,
		binding.RevokedHeight.Uint64() == 0 && !strings.EqualFold(binding.Status, "ACTIVE"):
		return refuse("%s's service key is not active", auth.Requester)
	case auth.ServiceAuthorizationNonce > binding.AuthorizationNonce.Uint64():
		return "", fmt.Errorf("%w: %w: service_authorization_nonce %d is newer than %d", ErrServiceRequestRefused, ErrServiceRequestAhead,
			auth.ServiceAuthorizationNonce, binding.AuthorizationNonce.Uint64())
	case auth.ServiceAuthorizationNonce == 0 || auth.ServiceAuthorizationNonce != binding.AuthorizationNonce.Uint64():
		return refuse("stale service_authorization_nonce")
	case auth.ExpiresAtHeight < height || auth.ExpiresAtHeight-height > maxExpiryBlocks:
		return refuse("the request expired or expires too far ahead (%d at height %d)", auth.ExpiresAtHeight, height)
	}
	if err := signer.VerifyDigestSignature(binding.ServicePubkey, digest, auth.Signature); err != nil {
		return refuse("signature: %v", err)
	}
	return auth.Requester, nil
}
