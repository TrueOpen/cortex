package modelservice

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"runtime"
	"strconv"
	"testing"
	"time"
)

// TestMeasureTokenizerLoad times what a profile's vocabulary load costs on
// this machine, phase by phase -- reading tokenizer.json, hashing it (the
// manifest digest check), parsing it -- and the heap the loaded vocabulary
// keeps. It is a measurement, not a check: it runs only when
// CORTEX_TOKENIZER_MEASURE names a tokenizer.json (optionally
// CORTEX_TOKENIZER_MEASURE_SHA256 its expected digest and
// CORTEX_TOKENIZER_MEASURE_RUNS the number of runs, default 5).
func TestMeasureTokenizerLoad(t *testing.T) {
	path := os.Getenv("CORTEX_TOKENIZER_MEASURE")
	if path == "" {
		t.Skip("CORTEX_TOKENIZER_MEASURE is not set")
	}
	runs := 5
	if n, err := strconv.Atoi(os.Getenv("CORTEX_TOKENIZER_MEASURE_RUNS")); err == nil && n > 0 {
		runs = n
	}
	var read, hash, parse time.Duration
	var heap, allocated uint64
	for run := range runs {
		var before, after runtime.MemStats
		runtime.GC()
		runtime.ReadMemStats(&before)

		started := time.Now()
		body, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		readDone := time.Now()
		digest := sha256.Sum256(body)
		hashDone := time.Now()
		vocab, err := ParseTokenizerVocabulary(body)
		if err != nil {
			t.Fatal(err)
		}
		parseDone := time.Now()
		if want := os.Getenv("CORTEX_TOKENIZER_MEASURE_SHA256"); want != "" && hex.EncodeToString(digest[:]) != want {
			t.Fatalf("sha256 %x, want %s", digest, want)
		}
		body = nil
		runtime.GC()
		runtime.ReadMemStats(&after)
		retained := after.HeapAlloc - before.HeapAlloc
		alloc := after.TotalAlloc - before.TotalAlloc
		runtime.KeepAlive(vocab)

		r, h, p := readDone.Sub(started), hashDone.Sub(readDone), parseDone.Sub(hashDone)
		read, hash, parse, heap, allocated = read+r, hash+h, parse+p, heap+retained, allocated+alloc
		t.Logf("run %d: read %v, sha256 %v, parse %v, total %v; vocabulary %d ids, retained heap %.1f MiB, allocated during the load %.1f MiB",
			run+1, r, h, p, r+h+p, len(vocab.pieces), float64(retained)/(1<<20), float64(alloc)/(1<<20))
	}
	n := time.Duration(runs)
	t.Logf("mean over %d runs: read %v, sha256 %v, parse %v, total %v; retained heap %.1f MiB, allocated during the load %.1f MiB",
		runs, read/n, hash/n, parse/n, (read+hash+parse)/n, float64(heap)/float64(runs)/(1<<20), float64(allocated)/float64(runs)/(1<<20))
}
