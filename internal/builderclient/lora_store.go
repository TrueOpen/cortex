package builderclient

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

// The Task Builders' LoRA store (wire docs/ANCHOR_DIFFUSION_LORA_V1.md section 5.1): a content-addressed store,
// keyed by the SHA-256 of the canonical LoRA file and served on the Builder's ingress origin.
//
//	GET <endpoint>/v1/loras/<sha256>   200 with the bytes, or 404
//
// The read is signed with this node's Cortex service key (ServiceRequestAuthHeader, method
// ServiceRequestGetLoraFile) for the profile it fetches the file for: the Builder serves a file only to the Workers
// and Auditors of a profile it was checked against. The bytes are never trusted: the caller bounds the body and
// hashes it against the name it asked for.

// LoraStoreTimeout bounds one LoRA download, the whole body included. Files are up to a few hundred MB.
const LoraStoreTimeout = 30 * time.Minute

// NewLoraStoreHTTPClient is the client LoRA downloads from a Builder use: the Nexus client (TLS floor, same-origin
// redirects only) with one transport per descriptor pin, so a request whose context carries a tls_pubkey_hash
// (WithTLSPubkeyHash) checks the certificate's public key at the dial.
func NewLoraStoreHTTPClient() *http.Client {
	return newNexusHTTPClient(nil, LoraStoreTimeout)
}

// LoraStoreURL is the address of one LoRA file in the store of the Builder published at endpoint, dialled as the
// task-data client dials it (the same downgrade and plaintext gate).
func LoraStoreURL(endpoint, sha256Hex string, transport TaskDataTransport) (string, error) {
	origin, err := TaskDataDialOrigin(endpoint, transport)
	if err != nil {
		return "", err
	}
	return strings.TrimRight(origin, "/") + "/v1/loras/" + sha256Hex, nil
}

// OpenLoraFile GETs one LoRA file from a Builder's store and returns the body of a 200. ctx should carry the
// Builder's pin. The caller closes the body.
func OpenLoraFile(ctx context.Context, client *http.Client, endpoint, sha256Hex string, transport TaskDataTransport, header http.Header) (io.ReadCloser, error) {
	address, err := LoraStoreURL(endpoint, sha256Hex, transport)
	if err != nil {
		return nil, err
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, address, nil)
	if err != nil {
		return nil, err
	}
	for key, values := range header {
		request.Header[key] = values
	}
	if client == nil {
		client = NewLoraStoreHTTPClient()
	}
	response, err := client.Do(request)
	if err != nil {
		return nil, err
	}
	if response.StatusCode != http.StatusOK {
		response.Body.Close()
		return nil, fmt.Errorf("LoRA store %s answered %s", address, response.Status)
	}
	return response.Body, nil
}
