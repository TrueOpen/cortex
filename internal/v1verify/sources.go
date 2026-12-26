package v1verify

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/TrueOpen/wire/auditmaterial"

	taskv1 "github.com/TrueOpen/cortex/proto/task/v1"
)

// TaskBuilderLister is the optional chain query of a task's selected Task
// Builders. Any of them may keep a copy of the locked material, and every copy
// proves itself against MaterialLockState (bundle_hash, size_bytes,
// key_fingerprint), so the seat needs no trust in who served it. Without it
// only the holder is asked.
type TaskBuilderLister interface {
	SelectedTaskBuilders(ctx context.Context, taskID [32]byte) ([]string, error)
}

// DefaultSourceHedgeAfter is Config.SourceHedgeAfter when unset.
const DefaultSourceHedgeAfter = 30 * time.Second

// otherBuilders are the task's selected Task Builders without the holder, in
// the chain's order; none when the chain cannot name them.
func (e *Engine) otherBuilders(ctx context.Context, id [32]byte, holder string) []string {
	lister, ok := e.chain.(TaskBuilderLister)
	if !ok {
		return nil
	}
	all, err := lister.SelectedTaskBuilders(ctx, id)
	if err != nil {
		e.log.Warn("cannot read the task's Task Builders: only the holder is asked for the V1 material", "task", hex.EncodeToString(id[:]), "error", err)
		return nil
	}
	seen := map[string]bool{holder: true, "": true}
	var out []string
	for _, b := range all {
		if !seen[b] {
			seen[b] = true
			out = append(out, b)
		}
	}
	return out
}

type sourceResult struct {
	index    int
	download Download
	err      error
}

// downloadAny gets the locked material from the holder or, when the holder
// fails or has not finished within SourceHedgeAfter, from the task's other
// Task Builders. The first envelope and key that match the chain's lock win.
//
// Only the holder's own answer is ever held against the holder: a copy that
// does not match the lock is dropped as that source's failure, and when no
// source serves the material the holder's result (a mismatching download or its
// error) is returned, to be classified as before. A download still running at
// the holder is not cut when another source starts: it is waited for until
// every source ended, so an envelope this node's socket took in full is never
// reported as missing.
func (e *Engine) downloadAny(ctx context.Context, id [32]byte, lock *taskv1.MaterialLockState) (Download, error) {
	holder := lock.GetHolderBuilder()
	others := e.otherBuilders(ctx, id, holder)
	if len(others) == 0 {
		return e.downloadInSlot(ctx, id, holder)
	}
	sources := append([]string{holder}, others...)
	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	results := make(chan sourceResult, len(sources))
	started := 0
	start := func() {
		if started == len(sources) {
			return
		}
		i := started
		started++
		go func() {
			r := sourceResult{index: i}
			if i == 0 {
				r.download, r.err = e.downloadInSlot(runCtx, id, sources[i])
			} else {
				r.download, r.err = e.fetchInSlot(runCtx, id, sources[i])
			}
			results <- r
		}()
	}
	start()
	hedge := time.NewTicker(e.cfg.SourceHedgeAfter)
	defer hedge.Stop()
	var ofHolder sourceResult
	var failures []string
	for done := 0; done < len(sources); {
		select {
		case <-hedge.C:
			start()
			continue
		case r := <-results:
			done++
			if r.err == nil {
				r.err = matchesLock(e.cfg.ChainID, id, lock, r.download)
				if r.err == nil {
					ofHolder.download.Key.Zero()
					go discardResults(results, started-done)
					if r.index > 0 {
						e.count(func(s *Stats) { s.ReplicaDownloads++ })
						e.log.Warn("V1 material served by another Task Builder of the task", "task", hex.EncodeToString(id[:]), "holder", holder, "served_by", sources[r.index], "failures", strings.Join(failures, "; "))
					}
					return r.download, nil
				}
				if r.index == 0 {
					// Kept for CheckMaterial, which classifies it.
					ofHolder = r
					ofHolder.err = nil
				} else {
					r.download.Key.Zero()
				}
			} else if r.index == 0 {
				ofHolder = r
			}
			failures = append(failures, fmt.Sprintf("%s: %v", sources[r.index], r.err))
			if ctx.Err() != nil {
				// The attempt ended: no further source is asked, the running
				// ones drain.
				if done == started {
					return holderFailure(ofHolder, failures)
				}
				sources = sources[:started]
				continue
			}
			start()
		}
	}
	return holderFailure(ofHolder, failures)
}

// holderFailure is what downloadAny returns when no source served: the
// holder's own mismatching download, or its error (still matching
// ErrLocalFault and NotHolderError) with the other sources' failures as text.
func holderFailure(h sourceResult, failures []string) (Download, error) {
	if h.err == nil {
		return h.download, nil
	}
	if len(failures) < 2 {
		return Download{}, h.err
	}
	return Download{}, fmt.Errorf("%w (every Task Builder of the task was asked: %s)", h.err, strings.Join(failures, "; "))
}

func discardResults(results <-chan sourceResult, n int) {
	for ; n > 0; n-- {
		r := <-results
		r.download.Key.Zero()
	}
}

// matchesLock is the self-proof of a copy: the locked length and SHA-256, and
// the key of the locked fingerprint.
func matchesLock(chainID string, id [32]byte, lock *taskv1.MaterialLockState, d Download) error {
	if uint64(len(d.Envelope)) != lock.GetSizeBytes() {
		return fmt.Errorf("served %d bytes, the chain locked %d", len(d.Envelope), lock.GetSizeBytes())
	}
	if sum := sha256.Sum256(d.Envelope); !bytes.Equal(sum[:], lock.GetBundleHash()) {
		return errors.New("the served envelope is not the one the chain locked")
	}
	if fp := auditmaterial.Fingerprint(chainID, id, d.Key); !bytes.Equal(fp[:], lock.GetKeyFingerprint()) {
		return errors.New("the served key is not the one of the locked fingerprint")
	}
	return nil
}
