package segmentring

import (
	"bytes"
	"compress/zlib"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"sort"
	"strconv"
	"strings"
)

// Canonical SLPOPN\x02\n container constants, byte-for-byte aligned with
// bls12_compute_1208/anchor-offchain/engine/slp_opening_codec.py and go_verifier/slpopn.go.
const (
	SLPOPNHeaderBytes       = 44
	SLPOPNEnt1Bytes         = 9
	SLPOPNEnt2Bytes         = 17
	SLPOPNFlagZlib          = 1
	CanonicalSLPOPNChunkRaw = uint32(16 << 20) // 16 MiB mandatory chunk_raw
	slpOpnMinBase64Len      = 64
	slpOpnKind2Block        = 64
	slpOpnIntLim            = int64(1) << 55
	slpOpnMaxDepth          = 64
)

var (
	SLPOPNMagicV1 = [8]byte{'S', 'L', 'P', 'O', 'P', 'N', 0x01, '\n'}
	SLPOPNMagicV2 = [8]byte{'S', 'L', 'P', 'O', 'P', 'N', 0x02, '\n'}
)

// IsCompactSLPOPN reports whether data begins with SLPOPN\x01\n or SLPOPN\x02\n.
func IsCompactSLPOPN(data []byte) bool {
	if len(data) < 8 {
		return false
	}
	var m [8]byte
	copy(m[:], data[:8])
	return m == SLPOPNMagicV1 || m == SLPOPNMagicV2
}

func classifySLPOPNString(s string) (kind uint8, raw []byte, ok bool) {
	n := len(s)
	if n == 64 {
		for i := 0; i < 64; i++ {
			c := s[i]
			if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
				return 0, nil, false
			}
		}
		dec, err := hex.DecodeString(s)
		if err == nil && len(dec) == 32 && hex.EncodeToString(dec) == s {
			return 1, dec, true
		}
		return 0, nil, false
	}
	if n >= slpOpnMinBase64Len && (n&3) == 0 {
		for i := 0; i < n; i++ {
			if s[i] >= 0x80 {
				return 0, nil, false
			}
		}
		dec, err := base64.StdEncoding.DecodeString(s)
		if err == nil && len(dec) > 0 && base64.StdEncoding.EncodeToString(dec) == s {
			return 0, dec, true
		}
	}
	return 0, nil, false
}

func minimalSLPOPNIntWidth(v int64) uint8 {
	if v == 0 {
		return 0
	}
	u := uint64(v)
	if v < 0 {
		u = ^u
	}
	bitLen := 64
	for bitLen > 0 && (u>>(bitLen-1)) == 0 {
		bitLen--
	}
	return uint8((bitLen + 8) / 8)
}

func float64CanonicalBlockWidth(vals []float64) (uint8, [slpOpnKind2Block]int64) {
	var w uint8
	var ints [slpOpnKind2Block]int64
	for i, x := range vals {
		if math.IsNaN(x) || math.IsInf(x, 0) {
			return 8, ints
		}
		if x == 0 && math.Signbit(x) {
			return 8, ints // -0.0 must use width 8 verbatim
		}
		if x < -float64(slpOpnIntLim) || x >= float64(slpOpnIntLim) || x != math.Floor(x) {
			return 8, ints
		}
		iv := int64(x)
		ints[i] = iv
		iw := minimalSLPOPNIntWidth(iv)
		if iw > w {
			w = iw
		}
	}
	return w, ints
}

func packCanonicalKind2Ints(raw []byte) []byte {
	n := len(raw) / 8
	nb := (n + slpOpnKind2Block - 1) / slpOpnKind2Block
	widths := make([]byte, nb)
	var dataBuf bytes.Buffer

	var blkFloats [slpOpnKind2Block]float64
	for b := 0; b < nb; b++ {
		cnt := slpOpnKind2Block
		if rem := n - b*slpOpnKind2Block; rem < cnt {
			cnt = rem
		}
		baseOff := b * slpOpnKind2Block * 8
		for j := 0; j < cnt; j++ {
			bits := binary.LittleEndian.Uint64(raw[baseOff+j*8 : baseOff+(j+1)*8])
			blkFloats[j] = math.Float64frombits(bits)
		}
		w, ints := float64CanonicalBlockWidth(blkFloats[:cnt])
		widths[b] = w
		switch w {
		case 0:
			// all +0.0: 0 data bytes
		case 8:
			dataBuf.Write(raw[baseOff : baseOff+cnt*8])
		default:
			wi := int(w)
			var scratch [8]byte
			for j := 0; j < cnt; j++ {
				binary.LittleEndian.PutUint64(scratch[:], uint64(ints[j]))
				dataBuf.Write(scratch[:wi])
			}
		}
	}
	out := make([]byte, len(widths)+dataBuf.Len())
	copy(out, widths)
	copy(out[len(widths):], dataBuf.Bytes())
	return out
}

func unpackCanonicalKind2Ints(stored []byte, rawLen uint64) ([]byte, error) {
	if rawLen%8 != 0 || rawLen < 64 {
		return nil, fmt.Errorf("%w: invalid kind-2 rawLen %d", ErrInvalidSegmentOpening, rawLen)
	}
	n := int(rawLen / 8)
	nb := (n + slpOpnKind2Block - 1) / slpOpnKind2Block
	if len(stored) < nb {
		return nil, fmt.Errorf("%w: kind-2 integer array truncated widths", ErrInvalidSegmentOpening)
	}
	bw := stored[:nb]
	var expectedData int
	for i, w := range bw {
		if w > 8 {
			return nil, fmt.Errorf("%w: kind-2 invalid block width %d", ErrInvalidSegmentOpening, w)
		}
		cnt := slpOpnKind2Block
		if rem := n - i*slpOpnKind2Block; rem < cnt {
			cnt = rem
		}
		expectedData += int(w) * cnt
	}
	if expectedData != len(stored)-nb {
		return nil, fmt.Errorf("%w: kind-2 payload length mismatch", ErrInvalidSegmentOpening)
	}
	out := make([]byte, n*8)
	pos := nb
	var blkVals [slpOpnKind2Block]float64
	for i, w := range bw {
		cnt := slpOpnKind2Block
		if rem := n - i*slpOpnKind2Block; rem < cnt {
			cnt = rem
		}
		outBase := i * slpOpnKind2Block * 8
		switch w {
		case 0:
			for j := 0; j < cnt; j++ {
				blkVals[j] = 0
			}
		case 8:
			copy(out[outBase:outBase+cnt*8], stored[pos:pos+cnt*8])
			for j := 0; j < cnt; j++ {
				blkVals[j] = math.Float64frombits(binary.LittleEndian.Uint64(stored[pos+j*8 : pos+(j+1)*8]))
			}
			pos += cnt * 8
		default:
			wi := int(w)
			for j := 0; j < cnt; j++ {
				var raw8 [8]byte
				copy(raw8[:wi], stored[pos+j*wi:pos+(j+1)*wi])
				if (raw8[wi-1] & 0x80) != 0 {
					for k := wi; k < 8; k++ {
						raw8[k] = 0xff
					}
				}
				iv := int64(binary.LittleEndian.Uint64(raw8[:]))
				fv := float64(iv)
				blkVals[j] = fv
				binary.LittleEndian.PutUint64(out[outBase+j*8:outBase+(j+1)*8], math.Float64bits(fv))
			}
			pos += cnt * wi
		}
		if canonW, _ := float64CanonicalBlockWidth(blkVals[:cnt]); canonW != w {
			return nil, fmt.Errorf("%w: non-canonical kind-2 width %d at block %d", ErrInvalidSegmentOpening, w, i)
		}
	}
	return out, nil
}

type slpRawBlobKey struct {
	kind uint8
	raw  string
}

type slpEncodedEntry struct {
	kind   uint8
	stored []byte
	rawLen uint64
}

func zlibCompress(raw []byte) ([]byte, error) {
	var buf bytes.Buffer
	zw, err := zlib.NewWriterLevel(&buf, zlib.DefaultCompression)
	if err != nil {
		return nil, err
	}
	if _, err := zw.Write(raw); err != nil {
		_ = zw.Close()
		return nil, err
	}
	if err := zw.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func zlibInflateExact(compressed []byte, rawLen uint64) ([]byte, error) {
	br := bytes.NewReader(compressed)
	zr, err := zlib.NewReader(br)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid zlib stream: %v", ErrInvalidSegmentOpening, err)
	}
	lr := io.LimitReader(zr, int64(rawLen)+1)
	out, err := io.ReadAll(lr)
	if err != nil {
		_ = zr.Close()
		return nil, fmt.Errorf("%w: corrupt zlib data: %v", ErrInvalidSegmentOpening, err)
	}
	if err := zr.Close(); err != nil {
		return nil, fmt.Errorf("%w: zlib checksum error: %v", ErrInvalidSegmentOpening, err)
	}
	if uint64(len(out)) != rawLen || br.Len() != 0 {
		return nil, fmt.Errorf("%w: zlib inflated size %d != %d (trailing=%d)", ErrInvalidSegmentOpening, len(out), rawLen, br.Len())
	}
	return out, nil
}

// normalizeToGenericJSON normalizes typed Go slices/maps (such as []int, []string, map[string]any)
// into canonical JSON tree nodes (map[string]any, []any, string, bool, float64, json.Number, nil)
// while extracting hex32 and base64 blobs deterministically in sorted key order.
func transformDocForSLPOPN(
	v any,
	depth int,
	blobIndex map[slpRawBlobKey]int,
	blobs *[]slpRawBlobKey,
) (any, error) {
	if depth > slpOpnMaxDepth {
		return nil, fmt.Errorf("%w: opening JSON depth exceeds %d", ErrInvalidSegmentOpening, slpOpnMaxDepth)
	}
	switch tv := v.(type) {
	case nil, bool, int, int32, int64, uint, uint32, uint64, float32, float64, json.Number:
		return tv, nil
	case string:
		if strings.HasPrefix(tv, "\x00") {
			return nil, fmt.Errorf("%w: opening string starts with NUL byte", ErrInvalidSegmentOpening)
		}
		if k, raw, ok := classifySLPOPNString(tv); ok {
			key := slpRawBlobKey{kind: k, raw: string(raw)}
			idx, exists := blobIndex[key]
			if !exists {
				idx = len(*blobs)
				blobIndex[key] = idx
				*blobs = append(*blobs, key)
			}
			return "\x00" + strconv.Itoa(idx), nil
		}
		return tv, nil
	case map[string]any:
		keys := make([]string, 0, len(tv))
		for k := range tv {
			if strings.HasPrefix(k, "\x00") {
				return nil, fmt.Errorf("%w: opening map key starts with NUL byte", ErrInvalidSegmentOpening)
			}
			keys = append(keys, k)
		}
		sort.Strings(keys)
		out := make(map[string]any, len(tv))
		for _, k := range keys {
			 sub, err := transformDocForSLPOPN(tv[k], depth+1, blobIndex, blobs)
			if err != nil {
				return nil, err
			}
			out[k] = sub
		}
		return out, nil
	case []any:
		out := make([]any, len(tv))
		for i := range tv {
			sub, err := transformDocForSLPOPN(tv[i], depth+1, blobIndex, blobs)
			if err != nil {
				return nil, err
			}
			out[i] = sub
		}
		return out, nil
	case []string:
		out := make([]any, len(tv))
		for i := range tv {
			sub, err := transformDocForSLPOPN(tv[i], depth+1, blobIndex, blobs)
			if err != nil {
				return nil, err
			}
			out[i] = sub
		}
		return out, nil
	case []int:
		out := make([]any, len(tv))
		for i := range tv {
			out[i] = tv[i]
		}
		return out, nil
	case []uint32:
		out := make([]any, len(tv))
		for i := range tv {
			out[i] = tv[i]
		}
		return out, nil
	default:
		// Fallback through JSON roundtrip for any custom struct values.
		rawJSON, err := json.Marshal(v)
		if err != nil {
			return nil, err
		}
		dec := json.NewDecoder(bytes.NewReader(rawJSON))
		dec.UseNumber()
		var generic any
		if err := dec.Decode(&generic); err != nil {
			return nil, err
		}
		return transformDocForSLPOPN(generic, depth, blobIndex, blobs)
	}
}

// EncodeSLPOPNV2 encodes an opening JSON object into the canonical `SLPOPN\x02\n` binary container
// (extracting 32-byte hex digests as kind-1, binary base64 payloads as kind-0, and exact integer
// float64 limb arrays as kind-2, with 16 MiB chunk_raw framing).
// Byte-for-byte compatible with `go_verifier/slpopn.go:ParseSLPOPN` and `slp_opening_codec.py:decode`.
func EncodeSLPOPNV2(doc map[string]any, compress bool) ([]byte, error) {
	if doc == nil {
		return nil, fmt.Errorf("%w: nil opening document", ErrInvalidSegmentOpening)
	}
	blobIndex := make(map[slpRawBlobKey]int)
	var rawBlobs []slpRawBlobKey

	skelTree, err := transformDocForSLPOPN(doc, 0, blobIndex, &rawBlobs)
	if err != nil {
		return nil, err
	}
	var skelBuf bytes.Buffer
	enc := json.NewEncoder(&skelBuf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(skelTree); err != nil {
		return nil, err
	}
	skelRaw := bytes.TrimRight(skelBuf.Bytes(), "\n")
	skelStored := skelRaw
	var flags uint8
	if compress {
		flags = SLPOPNFlagZlib
		skelStored, err = zlibCompress(skelRaw)
		if err != nil {
			return nil, err
		}
	}

	entries := make([]slpEncodedEntry, len(rawBlobs))
	var totalStored uint64
	for i, b := range rawBlobs {
		rawBytes := []byte(b.raw)
		if b.kind == 0 && len(rawBytes) >= 64 && len(rawBytes)%8 == 0 {
			packed := packCanonicalKind2Ints(rawBytes)
			if len(packed) < len(rawBytes) {
				entries[i] = slpEncodedEntry{
					kind:   2,
					stored: packed,
					rawLen: uint64(len(rawBytes)),
				}
				totalStored += uint64(len(packed))
				continue
			}
		}
		entries[i] = slpEncodedEntry{
			kind:   b.kind,
			stored: rawBytes,
			rawLen: uint64(len(rawBytes)),
		}
		totalStored += uint64(len(rawBytes))
	}

	var out bytes.Buffer
	var hdr [SLPOPNHeaderBytes]byte
	copy(hdr[0:8], SLPOPNMagicV2[:])
	hdr[8] = flags
	binary.LittleEndian.PutUint32(hdr[12:16], uint32(len(entries)))
	binary.LittleEndian.PutUint64(hdr[16:24], uint64(len(skelRaw)))
	binary.LittleEndian.PutUint64(hdr[24:32], uint64(len(skelStored)))
	binary.LittleEndian.PutUint64(hdr[32:40], totalStored)
	binary.LittleEndian.PutUint32(hdr[40:44], CanonicalSLPOPNChunkRaw)
	out.Write(hdr[:])

	var entBuf [SLPOPNEnt2Bytes]byte
	for _, e := range entries {
		entBuf[0] = e.kind
		binary.LittleEndian.PutUint64(entBuf[1:9], uint64(len(e.stored)))
		binary.LittleEndian.PutUint64(entBuf[9:17], e.rawLen)
		out.Write(entBuf[:])
	}
	out.Write(skelStored)

	if totalStored > 0 {
		streamBuf := make([]byte, 0, totalStored)
		for _, e := range entries {
			streamBuf = append(streamBuf, e.stored...)
		}
		chunkSize := int(CanonicalSLPOPNChunkRaw)
		for off := 0; off < len(streamBuf); off += chunkSize {
			end := off + chunkSize
			if end > len(streamBuf) {
				end = len(streamBuf)
			}
			piece := streamBuf[off:end]
			storedPiece := piece
			if compress {
				storedPiece, err = zlibCompress(piece)
				if err != nil {
					return nil, err
				}
			}
			var lenLE [4]byte
			binary.LittleEndian.PutUint32(lenLE[:], uint32(len(storedPiece)))
			out.Write(lenLE[:])
			out.Write(storedPiece)
		}
	}
	return out.Bytes(), nil
}

func parseSLPOPNBlobRef(s string, nBlobs int) (int, bool) {
	if len(s) < 2 || s[0] != 0 {
		return -1, false
	}
	numStr := s[1:]
	if len(numStr) > 1 && numStr[0] == '0' {
		return -1, false
	}
	for i := 0; i < len(numStr); i++ {
		if numStr[i] < '0' || numStr[i] > '9' {
			return -1, false
		}
	}
	idx, err := strconv.Atoi(numStr)
	if err != nil || idx < 0 || idx >= nBlobs {
		return -1, false
	}
	return idx, true
}

// DecodeSLPOPNV2 bounds-checks and decodes a `SLPOPN\x01\n` or `SLPOPN\x02\n` container
// back into its canonical JSON opening document map.
func DecodeSLPOPNV2(data []byte) (map[string]any, error) {
	if len(data) < SLPOPNHeaderBytes {
		return nil, fmt.Errorf("%w: truncated SLPOPN header (%d bytes)", ErrInvalidSegmentOpening, len(data))
	}
	var magic [8]byte
	copy(magic[:], data[0:8])
	ver := 0
	switch magic {
	case SLPOPNMagicV1:
		ver = 1
	case SLPOPNMagicV2:
		ver = 2
	default:
		return nil, fmt.Errorf("%w: bad SLPOPN container magic", ErrInvalidSegmentOpening)
	}
	flags := data[8]
	if (flags & ^uint8(SLPOPNFlagZlib)) != 0 {
		return nil, fmt.Errorf("%w: unsupported SLPOPN flags %#x", ErrInvalidSegmentOpening, flags)
	}
	isZlib := (flags & SLPOPNFlagZlib) != 0
	nBlobs := binary.LittleEndian.Uint32(data[12:16])
	skelRawLen := binary.LittleEndian.Uint64(data[16:24])
	skelStoredLen := binary.LittleEndian.Uint64(data[24:32])
	totalStored := binary.LittleEndian.Uint64(data[32:40])
	chunkRaw := binary.LittleEndian.Uint32(data[40:44])

	if chunkRaw != CanonicalSLPOPNChunkRaw {
		return nil, fmt.Errorf("%w: non-canonical SLPOPN chunk_raw %d", ErrInvalidSegmentOpening, chunkRaw)
	}
	const (
		maxBlobs    = 1_000_000
		maxSkel     = 64 << 20
		maxRawTotal = 512 << 20
	)
	if nBlobs > maxBlobs || skelRawLen > maxSkel || totalStored > maxRawTotal {
		return nil, fmt.Errorf("%w: SLPOPN header bounds exceeded", ErrInvalidSegmentOpening)
	}

	entSize := uint64(SLPOPNEnt1Bytes)
	if ver == 2 {
		entSize = SLPOPNEnt2Bytes
	}
	tabLen := uint64(nBlobs) * entSize
	rem := uint64(len(data) - SLPOPNHeaderBytes)
	if tabLen > rem || skelStoredLen > rem-tabLen || (!isZlib && skelStoredLen != skelRawLen) {
		return nil, fmt.Errorf("%w: truncated SLPOPN blob table or skeleton", ErrInvalidSegmentOpening)
	}

	type blobMeta struct {
		kind      uint8
		storedLen uint64
		rawLen    uint64
		text      string
	}
	blobs := make([]blobMeta, nBlobs)
	var sumStored, sumRaw uint64
	pos := uint64(SLPOPNHeaderBytes)
	for i := uint32(0); i < nBlobs; i++ {
		eOff := pos + uint64(i)*entSize
		k := data[eOff]
		var ln, rl uint64
		if ver == 2 {
			ln = binary.LittleEndian.Uint64(data[eOff+1 : eOff+9])
			rl = binary.LittleEndian.Uint64(data[eOff+9 : eOff+17])
		} else {
			ln = binary.LittleEndian.Uint64(data[eOff+1 : eOff+9])
			rl = ln
		}
		maxKind := uint8(1)
		if ver == 2 {
			maxKind = 2
		}
		if k > maxKind || (k == 1 && ln != 32) || (k != 2 && rl != ln) {
			return nil, fmt.Errorf("%w: invalid SLPOPN blob entry %d", ErrInvalidSegmentOpening, i)
		}
		if k == 2 {
			minBlocks := ((rl / 8) + slpOpnKind2Block - 1) / slpOpnKind2Block
			if rl%8 != 0 || rl < 64 || ln >= rl || ln < minBlocks {
				return nil, fmt.Errorf("%w: invalid kind-2 blob entry %d", ErrInvalidSegmentOpening, i)
			}
		}
		if ln > totalStored-sumStored || rl > maxRawTotal-sumRaw {
			return nil, fmt.Errorf("%w: blob table sum overflow", ErrInvalidSegmentOpening)
		}
		sumStored += ln
		sumRaw += rl
		blobs[i] = blobMeta{kind: k, storedLen: ln, rawLen: rl}
	}
	if sumStored != totalStored {
		return nil, fmt.Errorf("%w: blob stored sum %d != %d", ErrInvalidSegmentOpening, sumStored, totalStored)
	}
	pos += tabLen

	var skelBytes []byte
	var err error
	if isZlib {
		skelBytes, err = zlibInflateExact(data[pos:pos+skelStoredLen], skelRawLen)
		if err != nil {
			return nil, err
		}
	} else {
		skelBytes = data[pos : pos+skelStoredLen]
	}
	pos += skelStoredLen

	dec := json.NewDecoder(bytes.NewReader(skelBytes))
	dec.UseNumber()
	var rootAny any
	if err := dec.Decode(&rootAny); err != nil {
		return nil, fmt.Errorf("%w: malformed skeleton JSON: %v", ErrInvalidSegmentOpening, err)
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("%w: trailing skeleton JSON tokens", ErrInvalidSegmentOpening)
	}
	docObj, ok := rootAny.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("%w: skeleton root is not an object", ErrInvalidSegmentOpening)
	}

	rawStream := make([]byte, totalStored)
	var got uint64
	for got < totalStored {
		if uint64(len(data))-pos < 4 {
			return nil, fmt.Errorf("%w: truncated stream chunk header", ErrInvalidSegmentOpening)
		}
		stLen := uint64(binary.LittleEndian.Uint32(data[pos : pos+4]))
		pos += 4
		want := uint64(chunkRaw)
		if remStream := totalStored - got; remStream < want {
			want = remStream
		}
		if stLen > uint64(len(data))-pos || (!isZlib && stLen != want) {
			return nil, fmt.Errorf("%w: truncated stream chunk payload", ErrInvalidSegmentOpening)
		}
		if isZlib {
			piece, err := zlibInflateExact(data[pos:pos+stLen], want)
			if err != nil {
				return nil, err
			}
			copy(rawStream[got:got+want], piece)
		} else {
			copy(rawStream[got:got+want], data[pos:pos+stLen])
		}
		pos += stLen
		got += want
	}
	if pos != uint64(len(data)) {
		return nil, fmt.Errorf("%w: trailing %d bytes after SLPOPN container", ErrInvalidSegmentOpening, uint64(len(data))-pos)
	}

	var bOff uint64
	for i := range blobs {
		slice := rawStream[bOff : bOff+blobs[i].storedLen]
		bOff += blobs[i].storedLen
		rawB := slice
		if blobs[i].kind == 2 {
			rawB, err = unpackCanonicalKind2Ints(slice, blobs[i].rawLen)
			if err != nil {
				return nil, err
			}
		}
		if blobs[i].kind == 1 {
			blobs[i].text = hex.EncodeToString(rawB)
		} else {
			blobs[i].text = base64.StdEncoding.EncodeToString(rawB)
		}
	}

	// Iterative explicit-stack walk resolving \x00<i> references and verifying 100% blob coverage.
	type frame struct {
		m     map[string]any
		s     []any
		k     string
		i     int
		depth int
	}
	seen := make([]bool, nBlobs)
	var nSeen uint32
	stack := make([]frame, 0, 64)
	for k := range docObj {
		if strings.HasPrefix(k, "\x00") {
			return nil, fmt.Errorf("%w: object key starts with NUL", ErrInvalidSegmentOpening)
		}
		stack = append(stack, frame{m: docObj, k: k, depth: 1})
	}
	for len(stack) > 0 {
		fr := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if fr.depth > slpOpnMaxDepth {
			return nil, fmt.Errorf("%w: skeleton depth exceeds %d", ErrInvalidSegmentOpening, slpOpnMaxDepth)
		}
		var val any
		if fr.m != nil {
			val = fr.m[fr.k]
		} else {
			val = fr.s[fr.i]
		}
		switch tv := val.(type) {
		case string:
			if strings.HasPrefix(tv, "\x00") {
				idx, ok := parseSLPOPNBlobRef(tv, int(nBlobs))
				if !ok {
					return nil, fmt.Errorf("%w: invalid blob ref %q", ErrInvalidSegmentOpening, tv)
				}
				if !seen[idx] {
					seen[idx] = true
					nSeen++
				}
				if fr.m != nil {
					fr.m[fr.k] = blobs[idx].text
				} else {
					fr.s[fr.i] = blobs[idx].text
				}
			}
		case map[string]any:
			for kk := range tv {
				if strings.HasPrefix(kk, "\x00") {
					return nil, fmt.Errorf("%w: object key starts with NUL", ErrInvalidSegmentOpening)
				}
				stack = append(stack, frame{m: tv, k: kk, depth: fr.depth + 1})
			}
		case []any:
			for ii := range tv {
				stack = append(stack, frame{s: tv, i: ii, depth: fr.depth + 1})
			}
		}
	}
	if nSeen != nBlobs {
		return nil, fmt.Errorf("%w: container carries %d unreferenced blobs", ErrInvalidSegmentOpening, nBlobs-nSeen)
	}
	return docObj, nil
}
