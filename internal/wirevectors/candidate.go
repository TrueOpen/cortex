package wirevectors

import (
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"fmt"
)

// CandidateWireCommit is the wire commit the candidate fixtures were copied
// from: the head of the speech generation contract
// (docs/ANCHOR_SPEECH_GENERATION_V1.md), which go.mod pins by pseudo-version
// until wire tags a release that carries it. The released set above stays on
// WireVersion: the candidate adds one file and changes none of the released
// ones, so only that file is vendored here.
const CandidateWireCommit = "12ca85c92afb45a30f559c9297ed504b844005c1"

//go:embed testdata/candidate-12ca85c
var candidate embed.FS

// candidateSums are the SHA-256 of each candidate fixture, as the candidate
// commit's own testdata/v1/manifest.json records them.
var candidateSums = map[string]string{
	"task/anchor_speech_v1.json": "65b2646d1d8c0eb04a907dd589d5f17526a4126319692ce058e81b2e42ac35af",
}

// CandidateFile returns exact candidate fixture bytes after checking them
// against the pinned checksum. It moves into File when the release is tagged
// and the released set is recopied.
func CandidateFile(path string) ([]byte, error) {
	want, ok := candidateSums[path]
	if !ok {
		return nil, fmt.Errorf("wire candidate %s fixture %s is not registered", CandidateWireCommit[:12], path)
	}
	data, err := candidate.ReadFile("testdata/candidate-12ca85c/" + path)
	if err != nil {
		return nil, err
	}
	if sum := sha256.Sum256(data); hex.EncodeToString(sum[:]) != want {
		return nil, fmt.Errorf("wire candidate fixture %s hash mismatch", path)
	}
	return data, nil
}
