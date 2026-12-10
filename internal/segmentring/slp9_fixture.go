package segmentring

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math"
	"os"
	"path/filepath"

	"github.com/TrueOpen/wire/dispatch"
)

const (
	QuantSphereW8A16    = "W8A16"
	QuantSphereW8A8G128 = "W8A8_E4M3_G128"
	slp9E4M3GroupSize   = 128
	slp9E4M3MaxFinite   = float32(448.0)
	slp9XFTZBits        = 39
	slp9LimbBaseF64     = float64(1 << 16)
	slp9LMShards        = 16
)

var (
	slpPureDataMagic    = [8]byte{'S', 'L', 'P', 'P', 'D', 'T', '1', '\n'}
	slp9BaseAnchorKinds = [4]string{"xin", "kv", "yo", "z"}

	slp9E4M3ToF32LUT = func() [256]float32 {
		var lut [256]float32
		for code := 0; code < 256; code++ {
			s := float32(1.0)
			if (code & 0x80) != 0 {
				s = -1.0
			}
			e := (code >> 3) & 0x0f
			m := code & 0x07
			switch {
			case e == 0 && m == 0:
				lut[code] = 0.0
			case e == 0:
				lut[code] = s * float32(m) * float32(1.0/512.0)
			case e == 15 && m == 7:
				lut[code] = float32(math.NaN())
			default:
				scale := math.Float32frombits(uint32(e-10+127) << 23)
				lut[code] = s * float32(8+m) * scale
			}
		}
		return lut
	}()
)

// SLP9SegmentFixture bundles a self-contained 64-layer segment opening produced by `segmentring`
// along with its zero-weight pure-data registration directory and commitment file for direct
// adjudication via `go_verifier --check-opening-only`.
type SLP9SegmentFixture struct {
	RegDir       string
	CommitPath   string
	OpeningPath  string
	OpeningBytes []byte
	Opening      SegmentOpening
	CommitDoc    map[string]any
}

type slpPureDataHeader struct {
	Arrays []slpPureDataEntry `json:"arrays"`
}

type slpPureDataEntry struct {
	Name   string `json:"name"`
	DType  string `json:"dtype"`
	Shape  []int  `json:"shape"`
	Offset int64  `json:"offset"`
	NBytes int64  `json:"nbytes"`
	SHA256 string `json:"sha256"`
}

func slp9F32ToBF16BitsRNE(x float32) uint16 {
	bits := math.Float32bits(x)
	if (bits&0x7f800000) == 0x7f800000 && (bits&0x007fffff) != 0 {
		return 0x7fc0
	}
	bias := uint32(0x7fff) + ((bits >> 16) & 1)
	return uint16((bits + bias) >> 16)
}

func slp9BF16ToF64(u uint16) float64 {
	return float64(math.Float32frombits(uint32(u) << 16))
}

func slp9BF64(x float64) float64 {
	return slp9BF16ToF64(slp9F32ToBF16BitsRNE(float32(x)))
}

func slp9F64SliceToBF16Bytes(vec []float64) []byte {
	b := make([]byte, len(vec)*2)
	for i, v := range vec {
		binary.LittleEndian.PutUint16(b[2*i:], slp9F32ToBF16BitsRNE(float32(v)))
	}
	return b
}

func slp9DecodeBF16Bytes(raw []byte) []float64 {
	out := make([]float64, len(raw)/2)
	for i := range out {
		out[i] = slp9BF16ToF64(binary.LittleEndian.Uint16(raw[2*i : 2*(i+1)]))
	}
	return out
}

func slp9F32BitsToE4M3FNRNE(u uint32) uint8 {
	sign := uint8((u >> 31) & 1)
	sMask := sign << 7
	exp32 := int((u >> 23) & 0xff)
	mant32 := u & 0x7fffff
	if exp32 == 0xff {
		if mant32 != 0 {
			return 0x7f
		}
		return sMask | 0x7e
	}
	if exp32 == 0 {
		return 0x00
	}
	sig := (uint32(1) << 23) | mant32
	unbiased := exp32 - 127
	if unbiased > 8 {
		return sMask | 0x7e
	}
	if unbiased >= -6 {
		e4 := unbiased + 7
		q := sig >> 20
		rem := sig & ((1 << 20) - 1)
		const half = 1 << 19
		if rem > half || (rem == half && (q&1) == 1) {
			q++
		}
		if q == 16 {
			q = 8
			e4++
		}
		if e4 > 15 || (e4 == 15 && q > 14) {
			return sMask | 0x7e
		}
		return sMask | (uint8(e4) << 3) | uint8(q&7)
	}
	sh := 14 - unbiased
	if sh > 25 {
		return 0x00
	}
	shU := uint(sh)
	q := sig >> shU
	rem := sig & ((uint32(1) << shU) - 1)
	half := uint32(1) << (shU - 1)
	if rem > half || (rem == half && (q&1) == 1) {
		q++
	}
	if q == 0 {
		return 0x00
	}
	if q == 8 {
		return sMask | 0x08
	}
	return sMask | uint8(q)
}

func slp9W8A8QuantizedKind(key string) bool {
	for i := len(key) - 1; i >= 0; i-- {
		if key[i] == ':' {
			switch key[i+1:] {
			case "gu", "inz", "qkv", "o", "d":
				return true
			}
			return false
		}
	}
	return false
}

func slp9QuantizeActivation(key string, x []float64, sphere string) ([]float64, error) {
	if sphere == "" || sphere == QuantSphereW8A16 || !slp9W8A8QuantizedKind(key) {
		return x, nil
	}
	if sphere != QuantSphereW8A8G128 {
		return nil, fmt.Errorf("unsupported quant_sphere %q", sphere)
	}
	k := len(x)
	deq := make([]float64, k)
	x32 := make([]float32, k)
	for i, v := range x {
		x32[i] = float32(v)
	}
	nGroups := (k + slp9E4M3GroupSize - 1) / slp9E4M3GroupSize
	minPosF32 := math.Float32frombits(1)
	for g := 0; g < nGroups; g++ {
		lo := g * slp9E4M3GroupSize
		hi := (g + 1) * slp9E4M3GroupSize
		if hi > k {
			hi = k
		}
		var amax float32
		for j := lo; j < hi; j++ {
			av := float32(math.Abs(float64(x32[j])))
			if av > amax {
				amax = av
			}
		}
		var sg float32 = 1.0
		if amax > 0 {
			sg = amax / slp9E4M3MaxFinite
			if sg == 0 {
				sg = minPosF32
			}
		}
		for j := lo; j < hi; j++ {
			qc := slp9F32BitsToE4M3FNRNE(math.Float32bits(x32[j] / sg))
			dv := slp9E4M3ToF32LUT[qc] * sg
			if dv == 0 {
				dv = 0
			}
			u16 := slp9F32ToBF16BitsRNE(dv)
			if u16 == 0x8000 {
				u16 = 0
			}
			deq[j] = slp9BF16ToF64(u16)
		}
	}
	return deq, nil
}

func slp9GemmaNorm1D(s, wRaw []float64, eps float64) []float64 {
	var sumSq float64
	for _, v := range s {
		sumSq += v * v
	}
	inv := 1.0 / math.Sqrt(sumSq/float64(len(s))+eps)
	out := make([]float64, len(s))
	for i, v := range s {
		out[i] = slp9BF64(v * inv * (1.0 + wRaw[i]))
	}
	return out
}

func slp9GemmaNormHeads(x []float64, nHeads, hd int, wRaw []float64, eps float64) []float64 {
	out := make([]float64, nHeads*hd)
	for h := 0; h < nHeads; h++ {
		copy(out[h*hd:(h+1)*hd], slp9GemmaNorm1D(x[h*hd:(h+1)*hd], wRaw, eps))
	}
	return out
}

func slp9RoPEPartialHeads(xn []float64, nHeads, hd int, cos, sin []float64, rd int) []float64 {
	out := make([]float64, nHeads*hd)
	d := rd / 2
	for h := 0; h < nHeads; h++ {
		base := h * hd
		for i := 0; i < d; i++ {
			x1 := xn[base+i]
			x2 := xn[base+d+i]
			out[base+i] = slp9BF64(x1*cos[i] - x2*sin[i])
			out[base+d+i] = slp9BF64(x2*cos[i] + x1*sin[i])
		}
		for i := rd; i < hd; i++ {
			out[base+i] = slp9BF64(xn[base+i])
		}
	}
	return out
}

func slp9AttentionFp64(q []float64, histKV [][]float64, nh, nkv, hd int, scale float64) []float64 {
	T := len(histKV)
	g := nh / nkv
	vBase := nkv * hd
	out := make([]float64, nh*hd)
	scores := make([]float64, T)
	for h := 0; h < nh; h++ {
		kh := h / g
		qh := q[h*hd : (h+1)*hd]
		maxS := math.Inf(-1)
		for t := 0; t < T; t++ {
			kt := histKV[t][kh*hd : (kh+1)*hd]
			var dot float64
			for d := 0; d < hd; d++ {
				dot += qh[d] * kt[d]
			}
			s := dot * scale
			scores[t] = s
			if s > maxS {
				maxS = s
			}
		}
		var sumExp float64
		for t := 0; t < T; t++ {
			w := math.Exp(scores[t] - maxS)
			scores[t] = w
			sumExp += w
		}
		invSum := 1.0 / sumExp
		oh := out[h*hd : (h+1)*hd]
		for t := 0; t < T; t++ {
			p := scores[t] * invSum
			vt := histKV[t][vBase+kh*hd : vBase+(kh+1)*hd]
			for d := 0; d < hd; d++ {
				oh[d] += p * vt[d]
			}
		}
	}
	return out
}

func slp9AttnGate1D(oAttn, gateBF []float64) []float64 {
	out := make([]float64, len(oAttn))
	for i := range oAttn {
		sig := 1.0 / (1.0 + math.Exp(-gateBF[i]))
		out[i] = slp9BF64(slp9BF64(oAttn[i]) * slp9BF64(sig))
	}
	return out
}

func slp9RMSGated1D(oBF, zBF, wBF []float64, eps float64, lvh, dv int) []float64 {
	out := make([]float64, lvh*dv)
	for h := 0; h < lvh; h++ {
		base := h * dv
		var sumSq float64
		for d := 0; d < dv; d++ {
			v := oBF[base+d]
			sumSq += v * v
		}
		inv := 1.0 / math.Sqrt(sumSq/float64(dv)+eps)
		for d := 0; d < dv; d++ {
			z := zBF[base+d]
			siluZ := z / (1.0 + math.Exp(-z))
			out[base+d] = slp9BF64(oBF[base+d] * inv * wBF[d] * siluZ)
		}
	}
	return out
}

func slp9SiLUMul1D(aBF []float64, inter int) []float64 {
	out := make([]float64, inter)
	for i := 0; i < inter; i++ {
		g := aBF[i]
		u := aBF[inter+i]
		s := slp9BF64(g / (1.0 + math.Exp(-g)))
		out[i] = slp9BF64(s * u)
	}
	return out
}

func slp9IntScaleRow(x []float64) ([]float64, int) {
	const bigExp = 1 << 20
	emax := -bigExp
	exps := make([]int, len(x))
	for i, v := range x {
		if v != 0 {
			_, e := math.Frexp(v)
			exps[i] = e
			if e > emax {
				emax = e
			}
		}
	}
	emin := bigExp
	keep := make([]bool, len(x))
	for i, v := range x {
		if v != 0 && exps[i] >= emax-slp9XFTZBits {
			keep[i] = true
			if exps[i] < emin {
				emin = exps[i]
			}
		}
	}
	if emin == bigExp {
		emin = 0
	}
	sx := 8 - emin
	xi := make([]float64, len(x))
	for i, v := range x {
		if keep[i] {
			xi[i] = math.Ldexp(v, sx)
		}
	}
	return xi, sx
}

func slp9LeafIndex(kind string, layer, token, rows, nl int) int {
	kIdx := 0
	for i, k := range slp9BaseAnchorKinds {
		if k == kind {
			kIdx = i
			break
		}
	}
	return (kIdx*nl + layer)*rows + token
}

func slp9TokenLeaf(a, b uint32) [8]byte {
	var out [8]byte
	binary.LittleEndian.PutUint32(out[0:4], a)
	binary.LittleEndian.PutUint32(out[4:8], b)
	return out
}

// BuildSynthetic64LayerSLPOPNFixture builds a complete, standalone 64-layer (`48` linear GDN layers
// + `16` full-attention layers) `SubStreamSegment` opening at `[256, 260)` ending with EOS (`token 15`),
// encapsulating a non-initial `BoundaryCapsule` `(S_{256}, X_in[253..255])`, `112B SLPBCP1\x00` leaf 0,
// `64B SLPEOS1\x00` terminal leaf, `merkle-node/v2.2` BLAKE3 segment Merkle tree, 2D `MST2D` work-offset
// proof, and `SLPOPN\x02\n` binary container produced entirely by `cortex/internal/segmentring`.
func BuildSynthetic64LayerSLPOPNFixture(outDir string, nl int, quantSphere string) (*SLP9SegmentFixture, error) {
	if nl <= 0 || nl > 64 {
		return nil, fmt.Errorf("segmentring: invalid nl=%d (expected 1..64)", nl)
	}
	if quantSphere == "" {
		quantSphere = QuantSphereW8A8G128
	}
	regDir := filepath.Join(outDir, "reg")
	if err := os.MkdirAll(regDir, 0o755); err != nil {
		return nil, err
	}

	const (
		H   = 128
		NH  = 4
		NKV = 2
		HD  = 32
		I   = 256
		RD  = 16
		LVH = 4
		DK  = 16
		DV  = 32
		VD  = LVH * DV
		EPS = 1e-6
		R   = 4 // segment [256, 260)
	)

	layerTypes := make([]string, nl)
	isLin := make([]bool, nl)
	var linLayers []int
	for l := 0; l < nl; l++ {
		if l%4 != 3 {
			layerTypes[l] = "linear_attention"
			isLin[l] = true
			linLayers = append(linLayers, l)
		} else {
			layerTypes[l] = "full_attention"
		}
	}

	// 1. Write rope.bin (512 rows x RD bf16)
	const maxPos = 512
	ropeRaw := make([]byte, maxPos*RD*2)
	ropeF64 := make([]float64, maxPos*RD)
	for pos := 0; pos < maxPos; pos++ {
		for j := 0; j < RD/2; j++ {
			ang := float64(pos) / math.Pow(10000.0, float64(2*j)/float64(RD))
			cBits := slp9F32ToBF16BitsRNE(float32(math.Cos(ang)))
			sBits := slp9F32ToBF16BitsRNE(float32(math.Sin(ang)))
			binary.LittleEndian.PutUint16(ropeRaw[(pos*RD+j)*2:], cBits)
			binary.LittleEndian.PutUint16(ropeRaw[(pos*RD+RD/2+j)*2:], sBits)
			ropeF64[pos*RD+j] = slp9BF16ToF64(cBits)
			ropeF64[pos*RD+RD/2+j] = slp9BF16ToF64(sBits)
		}
	}
	if err := os.WriteFile(filepath.Join(regDir, "rope.bin"), ropeRaw, 0o644); err != nil {
		return nil, err
	}
	ropeB3 := dispatch.BLAKE3Sum256(ropeRaw)

	// 2. Write gammas.pdt (SLPPDT1\n)
	type arrSpec struct {
		name string
		vals []float32
	}
	mkVec := func(n int, base float32) []float32 {
		v := make([]float32, n)
		for i := range v {
			v[i] = base + float32(i%7)*0.01
		}
		return v
	}
	var specs []arrSpec
	for l := 0; l < nl; l++ {
		specs = append(specs,
			arrSpec{fmt.Sprintf("%d:in", l), mkVec(H, 0.05)},
			arrSpec{fmt.Sprintf("%d:post", l), mkVec(H, -0.03)},
		)
		if isLin[l] {
			specs = append(specs, arrSpec{fmt.Sprintf("%d:gn", l), mkVec(DV, 0.95)})
		} else {
			specs = append(specs,
				arrSpec{fmt.Sprintf("%d:q", l), mkVec(HD, 0.02)},
				arrSpec{fmt.Sprintf("%d:k", l), mkVec(HD, -0.02)},
			)
		}
	}
	specs = append(specs, arrSpec{"final", mkVec(H, 0.04)})

	gammas := make(map[string][]float64, len(specs))
	pdtEntries := make([]slpPureDataEntry, 0, len(specs))
	var pdtPayload bytes.Buffer
	for _, sp := range specs {
		raw := make([]byte, len(sp.vals)*2)
		f64s := make([]float64, len(sp.vals))
		for i, fv := range sp.vals {
			u16 := slp9F32ToBF16BitsRNE(fv)
			binary.LittleEndian.PutUint16(raw[2*i:], u16)
			f64s[i] = slp9BF16ToF64(u16)
		}
		gammas[sp.name] = f64s
		sum := sha256.Sum256(raw)
		pdtEntries = append(pdtEntries, slpPureDataEntry{
			Name:   sp.name,
			DType:  "bf16",
			Shape:  []int{len(sp.vals)},
			Offset: int64(pdtPayload.Len()),
			NBytes: int64(len(raw)),
			SHA256: hex.EncodeToString(sum[:]),
		})
		pdtPayload.Write(raw)
	}
	hdrJSON, err := json.Marshal(slpPureDataHeader{Arrays: pdtEntries})
	if err != nil {
		return nil, err
	}
	var pdtBuf bytes.Buffer
	pdtBuf.Write(slpPureDataMagic[:])
	var hLen [4]byte
	binary.LittleEndian.PutUint32(hLen[:], uint32(len(hdrJSON)))
	pdtBuf.Write(hLen[:])
	pdtBuf.Write(hdrJSON)
	pdtBuf.Write(pdtPayload.Bytes())
	if err := os.WriteFile(filepath.Join(regDir, "gammas.pdt"), pdtBuf.Bytes(), 0o644); err != nil {
		return nil, err
	}

	// 3. Build embedding Merkle tree (`merkle-node/v2.2`)
	const nEmb = 16
	embRowsBytes := make([][]byte, nEmb)
	embLeaves := make([][32]byte, nEmb)
	for tok := 0; tok < nEmb; tok++ {
		rb := make([]byte, H*2)
		for j := 0; j < H; j++ {
			fv := float32((tok+1)*((j%11)-5)) * 0.0625
			binary.LittleEndian.PutUint16(rb[2*j:], slp9F32ToBF16BitsRNE(fv))
		}
		embRowsBytes[tok] = rb
		embLeaves[tok] = SLPLeafHash(rb)
	}
	embLevels, embRoot := BuildSLPMerkleLevels(embLeaves)

	swMap := make(map[string]int)
	for l := 0; l < nl; l++ {
		if isLin[l] {
			swMap[fmt.Sprintf("%d:inz", l)] = 8
		} else {
			swMap[fmt.Sprintf("%d:qkv", l)] = 8
		}
		swMap[fmt.Sprintf("%d:o", l)] = 8
		swMap[fmt.Sprintf("%d:gu", l)] = 8
		swMap[fmt.Sprintf("%d:d", l)] = 8
	}
	for sh := 0; sh < slp9LMShards; sh++ {
		swMap[fmt.Sprintf("lm:%d", sh)] = 8
	}

	regJSON := map[string]any{
		"fmt":         "anc2-q35",
		"opening_fmt": "o2",
		"rope_blake3": hex.EncodeToString(ropeB3[:]),
		"emb_root":    hex.EncodeToString(embRoot[:]),
		"n_emb":       nEmb,
		"sw":          swMap,
		"thresholds":  map[string]float64{"glue_ulps": 0.0},
		"cfg": map[string]any{
			"NL":            nl,
			"H":             H,
			"NH":            NH,
			"NKV":           NKV,
			"HD":            HD,
			"I":             I,
			"EPS":           EPS,
			"RD":            RD,
			"VD":            VD,
			"LKH":           2,
			"LVH":           LVH,
			"DK":            DK,
			"DV":            DV,
			"layer_types":   layerTypes,
			"residual":      "split",
			"quant_sphere":  quantSphere,
			"eos_token_ids": []int{15},
		},
	}
	regRawBytes, err := json.MarshalIndent(regJSON, "", " ")
	if err != nil {
		return nil, err
	}
	if err := os.WriteFile(filepath.Join(regDir, "registration.json"), regRawBytes, 0o644); err != nil {
		return nil, err
	}

	// 4. Execute exact 64-layer forward across R=4 tokens at segment [256, 260) (EOS token 15)
	const startPos = 256
	tokIDs := []int{3, 5, 7, 9, 15}
	encodeDiagGEMM := func(key string, xIn []float64, outCols int, scale float64) (map[string]any, []float64, error) {
		xq, err := slp9QuantizeActivation(key, xIn, quantSphere)
		if err != nil {
			return nil, nil, err
		}
		xi, sx := slp9IntScaleRow(xq)
		sw := swMap[key]
		wCoeff := math.Round(scale * math.Ldexp(1.0, sw))
		rawC := make([]byte, outCols*8)
		val := make([]float64, outCols)
		scaleExp := -(sx + sw)
		for j := 0; j < outCols; j++ {
			cVal := xi[j%len(xi)] * wCoeff
			binary.LittleEndian.PutUint64(rawC[j*8:(j+1)*8], math.Float64bits(cVal))
			val[j] = math.Ldexp(cVal, scaleExp)
		}
		rec := map[string]any{
			"key": key,
			"sx":  sx,
			"sw":  sw,
			"S":   1,
			"C":   base64.StdEncoding.EncodeToString(rawC),
		}
		return rec, val, nil
	}

	baseN := 4 * nl * R
	baseLeaves := make([][]byte, baseN)
	kvw := 2 * NKV * HD
	kvHistByLayer := make([][][]float64, nl)
	for l := 0; l < nl; l++ {
		if !isLin[l] {
			kvHistByLayer[l] = make([][]float64, R)
		}
	}

	freeByT := make([]map[string]any, R)
	for tPos := 0; tPos < R; tPos++ {
		embVec := slp9DecodeBF16Bytes(embRowsBytes[tokIDs[tPos]])
		s := append([]float64(nil), embVec...)
		ropeRow := ropeF64[(startPos+tPos)*RD : (startPos+tPos+1)*RD]
		cos, sin := ropeRow[:RD/2], ropeRow[RD/2:RD]

		var gemmRecs []any
		var layerFree []any
		for l := 0; l < nl; l++ {
			xinRef := slp9GemmaNorm1D(s, gammas[fmt.Sprintf("%d:in", l)], EPS)
			var oRef, kvAnchor []float64
			if isLin[l] {
				gRec, yRaw, err := encodeDiagGEMM(fmt.Sprintf("%d:inz", l), xinRef, VD, 0.25)
				if err != nil {
					return nil, err
				}
				gemmRecs = append(gemmRecs, gRec)
				yBF := make([]float64, VD)
				for i, v := range yRaw {
					yBF[i] = slp9BF64(v)
				}
				kvAnchor = make([]float64, VD)
				for i := range kvAnchor {
					kvAnchor[i] = slp9BF64(float64((i%9)-4) * 0.125)
				}
				oRef = slp9RMSGated1D(kvAnchor, yBF, gammas[fmt.Sprintf("%d:gn", l)], EPS, LVH, DV)
			} else {
				qkvCols := 2*NH*HD + 2*NKV*HD
				gRec, yRaw, err := encodeDiagGEMM(fmt.Sprintf("%d:qkv", l), xinRef, qkvCols, 0.25)
				if err != nil {
					return nil, err
				}
				gemmRecs = append(gemmRecs, gRec)
				yBF := make([]float64, qkvCols)
				for i, v := range yRaw {
					yBF[i] = slp9BF64(v)
				}
				q := make([]float64, NH*HD)
				gate := make([]float64, NH*HD)
				for hh := 0; hh < NH; hh++ {
					copy(q[hh*HD:(hh+1)*HD], yBF[hh*2*HD:hh*2*HD+HD])
					copy(gate[hh*HD:(hh+1)*HD], yBF[hh*2*HD+HD:(hh+1)*2*HD])
				}
				qn := slp9GemmaNormHeads(q, NH, HD, gammas[fmt.Sprintf("%d:q", l)], EPS)
				qRot := slp9RoPEPartialHeads(qn, NH, HD, cos, sin, RD)
				kn := slp9GemmaNormHeads(yBF[2*NH*HD:2*NH*HD+NKV*HD], NKV, HD, gammas[fmt.Sprintf("%d:k", l)], EPS)
				kRot := slp9RoPEPartialHeads(kn, NKV, HD, cos, sin, RD)
				kvAnchor = make([]float64, kvw)
				copy(kvAnchor[:NKV*HD], kRot)
				copy(kvAnchor[NKV*HD:], yBF[2*NH*HD+NKV*HD:])
				kvHistByLayer[l][tPos] = kvAnchor
				aOut := slp9AttentionFp64(qRot, kvHistByLayer[l][:tPos+1], NH, NKV, HD, 1.0/math.Sqrt(float64(HD)))
				oRef = slp9AttnGate1D(aOut, gate)
			}

			gO, yoRaw, err := encodeDiagGEMM(fmt.Sprintf("%d:o", l), oRef, H, 0.125)
			if err != nil {
				return nil, err
			}
			gemmRecs = append(gemmRecs, gO)
			yoA := make([]float64, H)
			for i, v := range yoRaw {
				yoA[i] = slp9BF64(v)
			}
			s2 := make([]float64, H)
			for i := 0; i < H; i++ {
				s2[i] = slp9BF64(s[i]) + yoA[i]
			}
			x2Ref := slp9GemmaNorm1D(s2, gammas[fmt.Sprintf("%d:post", l)], EPS)
			gGU, guRaw, err := encodeDiagGEMM(fmt.Sprintf("%d:gu", l), x2Ref, 2*I, 0.25)
			if err != nil {
				return nil, err
			}
			gemmRecs = append(gemmRecs, gGU)
			guBF := make([]float64, 2*I)
			for i, v := range guRaw {
				guBF[i] = slp9BF64(v)
			}
			actRef := slp9SiLUMul1D(guBF, I)
			gD, zRaw, err := encodeDiagGEMM(fmt.Sprintf("%d:d", l), actRef, H, 0.125)
			if err != nil {
				return nil, err
			}
			gemmRecs = append(gemmRecs, gD)
			zA := make([]float64, H)
			for i, v := range zRaw {
				zA[i] = slp9BF64(v)
			}
			for i := 0; i < H; i++ {
				s[i] = s2[i] + zA[i]
			}

			for _, item := range []struct {
				k string
				v []float64
			}{{"xin", xinRef}, {"kv", kvAnchor}, {"yo", yoA}, {"z", zA}} {
				li := slp9LeafIndex(item.k, l, tPos, R, nl)
				baseLeaves[li] = slp9F64SliceToBF16Bytes(item.v)
			}
			layerFree = append(layerFree, map[string]any{
				"o":   base64.StdEncoding.EncodeToString(slp9F64SliceToBF16Bytes(oRef)),
				"x2":  base64.StdEncoding.EncodeToString(slp9F64SliceToBF16Bytes(x2Ref)),
				"act": base64.StdEncoding.EncodeToString(slp9F64SliceToBF16Bytes(actRef)),
			})
		}
		xfinRef := slp9GemmaNorm1D(s, gammas["final"], EPS)
		for sh := 0; sh < slp9LMShards; sh++ {
			gLM, _, err := encodeDiagGEMM(fmt.Sprintf("lm:%d", sh), xfinRef, 4, 0.0)
			if err != nil {
				return nil, err
			}
			gemmRecs = append(gemmRecs, gLM)
		}
		freeByT[tPos] = map[string]any{
			"token":  tPos,
			"layers": layerFree,
			"xfin":   base64.StdEncoding.EncodeToString(slp9F64SliceToBF16Bytes(xfinRef)),
			"gemms":  gemmRecs,
		}
	}

	// 5. Build BoundaryCapsule using `segmentring.NewLinearBoundaryCapsule`!
	stBytesLen := LVH * DV * DK * 4
	tailBytesLen := 3 * H * 2
	gdnStates := make([][]byte, len(linLayers))
	convTails := make([][]byte, len(linLayers))
	for ci := range linLayers {
		stRaw := make([]byte, stBytesLen)
		binary.LittleEndian.PutUint32(stRaw[0:4], math.Float32bits(0.5))
		binary.LittleEndian.PutUint32(stRaw[4:8], math.Float32bits(float32(ci)*0.03125))
		gdnStates[ci] = stRaw

		tlRaw := make([]byte, tailBytesLen)
		for j := 0; j < 3*H; j++ {
			fv := float32(((ci+j)%5)-2) * 0.0625
			binary.LittleEndian.PutUint16(tlRaw[2*j:], slp9F32ToBF16BitsRNE(fv))
		}
		convTails[ci] = tlRaw
	}
	capsule, err := NewLinearBoundaryCapsule(linLayers, gdnStates, convTails)
	if err != nil {
		return nil, err
	}
	capMap, bcapRoot, startGDNHash, startTailHash := capsule.ToBoundaryCapsuleJSON(uint32(startPos))

	var taskID [32]byte
	taskID[0] = 0x77
	taskID[31] = 0x42

	segHdr := dispatch.SubStreamSegmentHeader{
		TaskID:              taskID,
		SegmentIndex:        1,
		IsPrefill:           false,
		StartTokenPos:       uint32(startPos),
		EndTokenPos:         uint32(startPos + R),
		FeeMicro:            uint64(R * 25),
		AuditWorkTokens:     uint64(R),
		BoundaryCapsuleRoot: bcapRoot,
		PrevSegHash:         [32]byte{1},
		StartGDNCkptHash:    startGDNHash,
		EndGDNCkptHash:      [32]byte{2},
		StartConvTailHash:   startTailHash,
		EndConvTailHash:     [32]byte{3},
		CumKVMMRRoot:        [32]byte{4},
		HasEOS:              true,
	}

	segOpening := SegmentOpening{
		Header:           segHdr,
		Capsule:          capsule,
		BaseLeaves:       baseLeaves,
		EOSTokenID:       uint32(tokIDs[R]),
		HasEOSTokenID:    true,
		FinishReasonCode: FinishReasonStopEOS,
	}
	allRawLeaves := segOpening.RawMerkleLeaves()
	allLeafDigests := make([][32]byte, len(allRawLeaves))
	for i, b := range allRawLeaves {
		allLeafDigests[i] = SLPLeafHash(b)
	}
	segLevels, segRoot := BuildSLPMerkleLevels(allLeafDigests)
	segOpening.Header.SegmentMerkleRoot = segRoot
	segHdr = segOpening.Header
	segHeaderMap := SubStreamHeaderToMap(segHdr)

	// 6. Build token tree and 2D MST proof via `dispatch.BuildMST2D` / `dispatch.ProveMST2D`
	tokDigests := make([][32]byte, R)
	for i := 0; i < R; i++ {
		tl := slp9TokenLeaf(uint32(tokIDs[i]), uint32(tokIDs[i+1]))
		tokDigests[i] = SLPLeafHash(tl[:])
	}
	tokLevels, tokRoot := BuildSLPMerkleLevels(tokDigests)

	mstLeaves := []dispatch.MSTLeaf2D{
		{PayloadHash: [32]byte{0xaa}, FeeMicro: 2560, AuditWorkTokens: 256},
		segHdr.ToMSTLeaf(),
		{PayloadHash: [32]byte{0xbb}, FeeMicro: 1280, AuditWorkTokens: 128},
	}
	mstRoot, err := dispatch.BuildMST2D(dispatch.DomainMST2DV1, mstLeaves)
	if err != nil {
		return nil, err
	}
	mstSteps, err := dispatch.ProveMST2D(dispatch.DomainMST2DV1, mstLeaves, 1)
	if err != nil {
		return nil, err
	}
	mstStepsJSON := make([]any, len(mstSteps))
	for i, st := range mstSteps {
		mstStepsJSON[i] = map[string]any{
			"is_right": st.IsRight,
			"sibling": map[string]any{
				"hash":              hex.EncodeToString(st.Sibling.Hash[:]),
				"fee_micro":         st.Sibling.FeeMicro,
				"audit_work_tokens": st.Sibling.AuditWorkTokens,
			},
		}
	}

	const openedPos = 2 // global token 258
	var committedJSON []any
	committedJSON = append(committedJSON, map[string]any{
		"index":     0,
		"kind":      "bcap",
		"layer":     0,
		"token":     0,
		"bytes_b64": base64.StdEncoding.EncodeToString(allRawLeaves[0]),
		"path":      SLPMerklePathHex(segLevels, 0),
	})
	for l := 0; l < nl; l++ {
		for _, k := range slp9BaseAnchorKinds {
			li := slp9LeafIndex(k, l, openedPos, R, nl)
			idx := 1 + li
			committedJSON = append(committedJSON, map[string]any{
				"index":     idx,
				"kind":      k,
				"layer":     l,
				"token":     openedPos,
				"bytes_b64": base64.StdEncoding.EncodeToString(allRawLeaves[idx]),
				"path":      SLPMerklePathHex(segLevels, idx),
			})
		}
		if !isLin[l] {
			for tHist := 0; tHist < openedPos; tHist++ {
				for _, k := range []string{"kv", "xin"} {
					li := slp9LeafIndex(k, l, tHist, R, nl)
					idx := 1 + li
					committedJSON = append(committedJSON, map[string]any{
						"index":     idx,
						"kind":      k,
						"layer":     l,
						"token":     tHist,
						"bytes_b64": base64.StdEncoding.EncodeToString(allRawLeaves[idx]),
						"path":      SLPMerklePathHex(segLevels, idx),
					})
				}
			}
		}
	}
	eosLeafIdx := 1 + baseN
	committedJSON = append(committedJSON, map[string]any{
		"index":     eosLeafIdx,
		"kind":      "eos",
		"layer":     0,
		"token":     R - 1,
		"bytes_b64": base64.StdEncoding.EncodeToString(allRawLeaves[eosLeafIdx]),
		"path":      SLPMerklePathHex(segLevels, eosLeafIdx),
	})

	totalN := len(allRawLeaves)
	commitDoc := map[string]any{
		"fmt":               "anc2-q35",
		"rows":              R,
		"prompt_tokens":     16,
		"n_leaves":          totalN,
		"root":              hex.EncodeToString(segRoot[:]),
		"tokens_root":       hex.EncodeToString(tokRoot[:]),
		"token_ids":         tokIDs,
		"quant_sphere":      quantSphere,
		"stream_completed":  true,
		"substream_segment": segHeaderMap,
	}
	commitBytes, err := json.Marshal(commitDoc)
	if err != nil {
		return nil, err
	}
	commitPath := filepath.Join(outDir, "commit.json")
	if err := os.WriteFile(commitPath, commitBytes, 0o644); err != nil {
		return nil, err
	}

	tokIn := tokIDs[openedPos]
	segOpening.OpeningDoc = map[string]any{
		"fmt":               "anc2-q35",
		"opening_fmt":       "o2",
		"rows":              R,
		"prompt_tokens":     16,
		"quant_sphere":      quantSphere,
		"positions":         []int{openedPos},
		"committed":         committedJSON,
		"free":              []any{freeByT[openedPos]},
		"substream_segment": segHeaderMap,
		"boundary_capsule":  capMap,
		"mst2d_proof": map[string]any{
			"domain":             dispatch.DomainMST2DV1,
			"index":              1,
			"count":              3,
			"target_work_offset": startPos + openedPos,
			"expected_local_pos": openedPos,
			"root": map[string]any{
				"hash":              hex.EncodeToString(mstRoot.Hash[:]),
				"fee_micro":         mstRoot.FeeMicro,
				"audit_work_tokens": mstRoot.AuditWorkTokens,
			},
			"steps": mstStepsJSON,
		},
		"tokens": []any{
			map[string]any{
				"t":    openedPos,
				"a":    tokIDs[openedPos],
				"b":    tokIDs[openedPos+1],
				"path": SLPMerklePathHex(tokLevels, openedPos),
			},
		},
		"emb": []any{
			map[string]any{
				"tok":       tokIn,
				"n":         nEmb,
				"bytes_b64": base64.StdEncoding.EncodeToString(embRowsBytes[tokIn]),
				"path":      SLPMerklePathHex(embLevels, tokIn),
			},
		},
	}

	slpopnBytes, err := segOpening.MarshalSLPOPNV2()
	if err != nil {
		return nil, err
	}
	openingPath := filepath.Join(outDir, "opening.slpopn")
	if err := os.WriteFile(openingPath, slpopnBytes, 0o644); err != nil {
		return nil, err
	}
	return &SLP9SegmentFixture{
		RegDir:       regDir,
		CommitPath:   commitPath,
		OpeningPath:  openingPath,
		OpeningBytes: slpopnBytes,
		Opening:      segOpening,
		CommitDoc:    commitDoc,
	}, nil
}
