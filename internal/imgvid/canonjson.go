package imgvid

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"
	"strconv"
	"strings"
)

// Checker canonical JSON (§3) sorts object keys, writes no whitespace, writes integers in shortest decimal form,
// true, false and null as such, and escapes in strings only ", \ and U+0000..U+001F. Every other character,
// non-ASCII and U+2028/U+2029 included, is written as raw UTF-8.
//
// encoding/json cannot produce it: it escapes <, > and & unconditionally and U+2028/U+2029 as  / , and
// it has no stable number form for a decoded document. So that every language reproduces it, the contract bars
// floating-point numbers, integers outside ±2^53 and non-ASCII object keys from the documents hashed this way;
// canonicalJSON refuses a document that breaks those rules rather than writing bytes another reader would not
// reproduce.
const maxCanonicalInt = 1 << 53

// CanonicalJSON re-encodes one JSON document in checker canonical JSON.
func CanonicalJSON(document []byte) ([]byte, error) {
	value, err := decodeExact(document)
	if err != nil {
		return nil, err
	}
	var out bytes.Buffer
	if err := writeCanonical(&out, value); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}

// decodeExact decodes a document keeping numbers as text, so that an integer is never routed through float64.
func decodeExact(document []byte) (any, error) {
	decoder := json.NewDecoder(bytes.NewReader(document))
	decoder.UseNumber()
	var value any
	if err := decoder.Decode(&value); err != nil {
		return nil, fmt.Errorf("decode JSON: %w", err)
	}
	if decoder.More() {
		return nil, fmt.Errorf("decode JSON: trailing data after the first value")
	}
	return value, nil
}

func writeCanonical(out *bytes.Buffer, value any) error {
	switch v := value.(type) {
	case nil:
		out.WriteString("null")
	case bool:
		out.WriteString(strconv.FormatBool(v))
	case string:
		writeCanonicalString(out, v)
	case json.Number:
		number, err := canonicalNumber(v)
		if err != nil {
			return err
		}
		out.WriteString(number)
	case []any:
		out.WriteByte('[')
		for i, item := range v {
			if i > 0 {
				out.WriteByte(',')
			}
			if err := writeCanonical(out, item); err != nil {
				return err
			}
		}
		out.WriteByte(']')
	case map[string]any:
		keys := make([]string, 0, len(v))
		for key := range v {
			if strings.IndexFunc(key, func(r rune) bool { return r > 0x7f }) >= 0 {
				return fmt.Errorf("checker canonical JSON takes only ASCII object keys, got %q", key)
			}
			keys = append(keys, key)
		}
		sort.Strings(keys)
		out.WriteByte('{')
		for i, key := range keys {
			if i > 0 {
				out.WriteByte(',')
			}
			writeCanonicalString(out, key)
			out.WriteByte(':')
			if err := writeCanonical(out, v[key]); err != nil {
				return err
			}
		}
		out.WriteByte('}')
	default:
		return fmt.Errorf("checker canonical JSON cannot write %T", value)
	}
	return nil
}

// canonicalNumber is the shortest decimal form of an integer the contract allows. A fraction, an exponent or a
// magnitude above 2^53 is refused: both would be read back differently by a reader with double-precision numbers,
// which is the drift the canonical form exists to prevent.
func canonicalNumber(number json.Number) (string, error) {
	text := number.String()
	if strings.ContainsAny(text, ".eE") {
		return "", fmt.Errorf("checker canonical JSON takes no floating-point number, got %s", text)
	}
	value, err := strconv.ParseInt(text, 10, 64)
	if err != nil {
		return "", fmt.Errorf("checker canonical JSON takes no integer outside int64, got %s", text)
	}
	if value > maxCanonicalInt || value < -maxCanonicalInt {
		return "", fmt.Errorf("checker canonical JSON takes no integer outside ±2^53, got %s", text)
	}
	return strconv.FormatInt(value, 10), nil
}

// writeCanonicalString escapes only what §3 escapes. U+2028 and U+2029 stay raw, which is where this differs from
// wire canonical JSON, and non-ASCII is written as the UTF-8 the decoder produced.
func writeCanonicalString(out *bytes.Buffer, s string) {
	out.WriteByte('"')
	for _, r := range s {
		switch r {
		case '"':
			out.WriteString(`\"`)
		case '\\':
			out.WriteString(`\\`)
		case '\b':
			out.WriteString(`\b`)
		case '\t':
			out.WriteString(`\t`)
		case '\n':
			out.WriteString(`\n`)
		case '\f':
			out.WriteString(`\f`)
		case '\r':
			out.WriteString(`\r`)
		default:
			if r < 0x20 {
				fmt.Fprintf(out, `\u%04x`, r)
				continue
			}
			out.WriteRune(r)
		}
	}
	out.WriteByte('"')
}

// ModelID is the identity of one registry entry (§3):
//
//	model_id(entry) = SHA-256(checker_canonical_json([env_class_id, entry]))
//
// A version-3 profile's registration_hash is the model id of exactly one entry, which pins the profile version to
// one environment class and one spec list. The model id commits to env_class_id only, so a reader that relies on
// env_class checks EnvClassID separately.
func ModelID(envClassID string, entry json.RawMessage) (string, error) {
	if !isLowerHex(envClassID) || len(envClassID) != 64 {
		return "", fmt.Errorf("env_class_id must be 64 lowercase hex characters, got %q", envClassID)
	}
	// Built as bytes rather than through json.Marshal, which would HTML-escape the entry before CanonicalJSON
	// decoded it again; envClassID is already known to be hex, so it needs no escaping.
	pair := []byte(`["` + envClassID + `",` + string(entry) + `]`)
	canonical, err := CanonicalJSON(pair)
	if err != nil {
		return "", fmt.Errorf("canonicalise the model id preimage: %w", err)
	}
	sum := sha256.Sum256(canonical)
	return hex.EncodeToString(sum[:]), nil
}

// EnvClassID is SHA-256 of the checker canonical JSON of env_class. A reader that decides whether it can check a
// class recomputes it, because the model id commits to the identifier and not to the block it names.
func EnvClassID(envClass json.RawMessage) (string, error) {
	canonical, err := CanonicalJSON(envClass)
	if err != nil {
		return "", fmt.Errorf("canonicalise env_class: %w", err)
	}
	sum := sha256.Sum256(canonical)
	return hex.EncodeToString(sum[:]), nil
}
