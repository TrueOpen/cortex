package imgvid

import (
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
)

// The delivered file's leaf and its audit path (§4.4). The Worker sends the path with the file so that a Task
// Builder can link the file to the receipt's anchor root before it signs a confirmation and submits the receipt,
// without holding the opening: the Worker commits to every denoiser output and to the file in one tree, and only
// the file's leaf is needed to check delivery.
//
//	file_leaf = SHA-256(0x00 || "IVC1" || 0x04 || u32_be(len(request_id)) || request_id || u32_be(0) || SHA-256(file))
//	n         = steps × calls_per_step + steps + 2
//	m         = steps × calls_per_step + steps + 1
//	node      = SHA-256(0x01 || left || right)
const (
	leafPrefix = 0x00
	nodePrefix = 0x01
	// leafTypeFile is the FILE leaf type; DEN, XIN and FRAMES are 1, 2 and 3 and belong to the opening, which
	// only the step checker reads.
	leafTypeFile = 0x04
	// MaxFilePathLength bounds the audit path a Builder accepts, as the wire field does.
	MaxFilePathLength = 64
)

// LeafCount is the number of leaves in the commitment tree of a request (§4.4).
func LeafCount(steps, callsPerStep uint64) (uint64, error) {
	if steps < 2 {
		return 0, fmt.Errorf("a registered spec has at least 2 steps, got %d", steps)
	}
	if callsPerStep == 0 {
		return 0, errors.New("a registered entry has at least one denoiser call per step")
	}
	return steps*callsPerStep + steps + 2, nil
}

// FileLeafIndex is the index of the delivered file's leaf: the last one, after the denoiser outputs, the input
// latents and the frames leaf.
func FileLeafIndex(steps, callsPerStep uint64) (uint64, error) {
	count, err := LeafCount(steps, callsPerStep)
	if err != nil {
		return 0, err
	}
	return count - 1, nil
}

// FileLeafHash is the leaf the delivered file's bytes hash to.
func FileLeafHash(requestID string, file []byte) ([32]byte, error) {
	if !isLowerHex(requestID) || len(requestID) != RequestIDSize {
		return [32]byte{}, fmt.Errorf("IVC request ID must be %d lowercase hex characters", RequestIDSize)
	}
	fileSum := sha256.Sum256(file)
	hasher := sha256.New()
	hasher.Write([]byte{leafPrefix})
	hasher.Write([]byte("IVC1"))
	hasher.Write([]byte{leafTypeFile})
	hasher.Write(binary.BigEndian.AppendUint32(nil, uint32(len(requestID))))
	hasher.Write([]byte(requestID))
	hasher.Write(binary.BigEndian.AppendUint32(nil, 0)) // the file leaf's index within its type
	hasher.Write(fileSum[:])
	var leaf [32]byte
	copy(leaf[:], hasher.Sum(nil))
	return leaf, nil
}

func nodeHash(left, right [32]byte) [32]byte {
	hasher := sha256.New()
	hasher.Write([]byte{nodePrefix})
	hasher.Write(left[:])
	hasher.Write(right[:])
	var node [32]byte
	copy(node[:], hasher.Sum(nil))
	return node
}

// RootFromFilePath recomputes the anchor root from the delivered file and its audit path, the check a Task Builder
// makes before it confirms the upload and submits the receipt. It is RFC 9162 section 2.1.3.2 over the RFC 6962
// tree shape, which splits at the largest power of two smaller than the leaf count.
func RootFromFilePath(requestID string, file []byte, steps, callsPerStep uint64, path [][32]byte) ([32]byte, error) {
	leaf, err := FileLeafHash(requestID, file)
	if err != nil {
		return [32]byte{}, err
	}
	count, err := LeafCount(steps, callsPerStep)
	if err != nil {
		return [32]byte{}, err
	}
	index, err := FileLeafIndex(steps, callsPerStep)
	if err != nil {
		return [32]byte{}, err
	}
	if len(path) > MaxFilePathLength {
		return [32]byte{}, fmt.Errorf("audit path has %d siblings, at most %d are accepted", len(path), MaxFilePathLength)
	}
	return rootFromPath(leaf, index, count, path)
}

// rootFromPath is RFC 9162 section 2.1.3.2: walk the path bottom-up, folding each sibling on the side the index
// says. A path that runs out before the root, or one longer than the tree, is refused rather than folded into
// something that happens to hash.
func rootFromPath(leaf [32]byte, index, count uint64, path [][32]byte) ([32]byte, error) {
	if index >= count {
		return [32]byte{}, fmt.Errorf("leaf index %d is outside a tree of %d leaves", index, count)
	}
	node, last := index, count-1
	root := leaf
	for _, sibling := range path {
		if last == 0 {
			return [32]byte{}, errors.New("audit path is longer than the tree is deep")
		}
		if node&1 == 1 || node == last {
			root = nodeHash(sibling, root)
			if node&1 == 0 {
				for node&1 == 0 && node != 0 {
					node >>= 1
					last >>= 1
				}
			}
		} else {
			root = nodeHash(root, sibling)
		}
		node >>= 1
		last >>= 1
	}
	if last != 0 {
		return [32]byte{}, errors.New("audit path ends before the root")
	}
	return root, nil
}
