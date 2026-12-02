package daemon

import (
	"context"
	"strconv"
	"strings"
	"sync"

	"github.com/TrueOpen/cortex/internal/chainclient"
)

// registeredProfileCacheLimit bounds the cached (model, profile version)
// pairs. A node serves a handful; the bound only keeps a stream of foreign
// pairs (a Verifier drawn for many models) from growing the map without end.
const registeredProfileCacheLimit = 256

// RegisteredProfileCache answers CurrentModelProfile for the task runner from
// memory after the first read of each (model, profile version).
//
// It serves only what the task executors and Verifiers read: the profile's
// registered content - evidence schema and its hash, required top-k, the
// verification profile. That content is fixed when the profile version is
// registered; a new content is a new version, read under its own key. The
// snapshot also carries the model's and the profile's status, which do change
// (FROZEN, DELISTED) and which the cache would keep as of the first read: no
// caller of this cache reads them, and a caller that does must use the Keeper
// client directly. Handraise eligibility, the reconciler and the manifest gate
// do.
//
// Every task read the profile from the chain at least twice (inference and
// receipt), each a round trip to the node: about 0.6 seconds each on the devnet
// across continents, before the first frame.
//
// Failures are not cached: the next call reads the chain again.
type RegisteredProfileCache struct {
	reader KeeperProfileReader

	mu      sync.Mutex
	entries map[profileCacheKey]chainclient.CurrentModelProfileSnapshot
}

type profileCacheKey struct{ modelID, profileVersion string }

// NewRegisteredProfileCache wraps reader; a nil reader stays nil so callers
// keep their "no profile reader" handling.
func NewRegisteredProfileCache(reader KeeperProfileReader) KeeperProfileReader {
	if reader == nil {
		return nil
	}
	return &RegisteredProfileCache{reader: reader, entries: map[profileCacheKey]chainclient.CurrentModelProfileSnapshot{}}
}

func (c *RegisteredProfileCache) CurrentModelProfile(ctx context.Context, modelID, profileVersion string) (chainclient.CurrentModelProfileSnapshot, error) {
	key := profileCacheKey{modelID: canonicalModelID(modelID), profileVersion: strings.TrimSpace(profileVersion)}
	c.mu.Lock()
	cached, ok := c.entries[key]
	c.mu.Unlock()
	if ok {
		return cached, nil
	}
	snapshot, err := c.reader.CurrentModelProfile(ctx, modelID, profileVersion)
	if err != nil {
		return chainclient.CurrentModelProfileSnapshot{}, err
	}
	// Only an answer for the key asked is kept: a reader that answered another
	// profile must not seed this key.
	if sameModelID(snapshot.Profile.ModelID, modelID) && strconv.FormatUint(uint64(snapshot.Profile.ProfileVersion.Uint32()), 10) == strings.TrimSpace(profileVersion) {
		c.mu.Lock()
		if len(c.entries) >= registeredProfileCacheLimit {
			c.entries = map[profileCacheKey]chainclient.CurrentModelProfileSnapshot{}
		}
		c.entries[key] = snapshot
		c.mu.Unlock()
	}
	return snapshot, nil
}

// sameModelID compares two model ids as Hash32 text, ignoring a 0x prefix and
// case.
func sameModelID(a, b string) bool {
	return canonicalModelID(a) != "" && canonicalModelID(a) == canonicalModelID(b)
}

func canonicalModelID(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	return strings.TrimPrefix(s, "0x")
}
