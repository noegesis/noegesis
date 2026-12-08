package evalvm

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	ncrypto "github.com/noegesis/noegesis/crypto"
)

const (
	DomainTokenizer = "noegesis/v0/tokenizer"
)

var (
	ErrInvalidTokenizer = errors.New("evalvm: invalid or incomplete tokenizer vocabulary")
	ErrLossyTokenizer   = errors.New("evalvm: tokenizer round-trip failed lossless byte check")
)

// ByteTokenizer defines a deterministic, lossless byte-covered token vocabulary
// enabling models with arbitrary vocab sizes (256 bytes, 32k Llama, 128k Qwen)
// to compete fairly on the exact same raw-byte consensus exam per SPEC-002 §4.
type ByteTokenizer struct {
	Vocab        [][]byte    // Vocab[tokenID] = exact raw bytes emitted by tokenID
	ByteFallback [256]uint32 // Guaranteed lossless single-byte fallback token IDs
	BOS          uint32      // Deterministic start-of-sequence token ID
	maxTokenLen  int
	lookup       map[string]uint32
}

// ByteEvalResult wraps deterministic EvalResult with universal per-raw-byte metrics.
type ByteEvalResult struct {
	Eval                 *EvalResult
	RawBytes             int
	EncodedTokens        int
	LossPerByteMicroNats int64        // Canonical SPEC-002 §4 score: TotalMicroNats / RawBytes
	TokenizerHash        ncrypto.Hash // Zero hash if native 256-byte mode
}

// NewByteTokenizer validates a vocabulary and constructs a deterministic greedy
// longest-match encoder with guaranteed 100% lossless 256-byte coverage.
func NewByteTokenizer(vocab [][]byte, bos uint32) (*ByteTokenizer, error) {
	if len(vocab) < 256 {
		return nil, fmt.Errorf("%w: vocab size %d < 256", ErrInvalidTokenizer, len(vocab))
	}
	if int(bos) >= len(vocab) {
		return nil, fmt.Errorf("%w: BOS %d >= vocab %d", ErrInvalidTokenizer, bos, len(vocab))
	}

	bt := &ByteTokenizer{
		Vocab:  make([][]byte, len(vocab)),
		BOS:    bos,
		lookup: make(map[string]uint32, len(vocab)),
	}
	var seenByte [256]bool

	for id, tok := range vocab {
		cp := make([]byte, len(tok))
		copy(cp, tok)
		bt.Vocab[id] = cp
		if len(cp) == 0 {
			continue
		}
		if len(cp) > bt.maxTokenLen {
			bt.maxTokenLen = len(cp)
		}
		key := string(cp)
		// Lowest tokenID wins deterministically on duplicate byte strings
		if _, exists := bt.lookup[key]; !exists {
			bt.lookup[key] = uint32(id)
		}
		if len(cp) == 1 && !seenByte[cp[0]] {
			bt.ByteFallback[cp[0]] = uint32(id)
			seenByte[cp[0]] = true
		}
	}

	for b := 0; b < 256; b++ {
		if !seenByte[b] {
			return nil, fmt.Errorf("%w: missing lossless single-byte fallback for 0x%02x", ErrInvalidTokenizer, b)
		}
	}
	return bt, nil
}

// Hash computes the canonical SHA-256 commitment over the tokenizer table.
func (bt *ByteTokenizer) Hash() ncrypto.Hash {
	buf := make([]byte, 0, 8+len(bt.Vocab)*8)
	buf = binary.BigEndian.AppendUint32(buf, uint32(len(bt.Vocab)))
	buf = binary.BigEndian.AppendUint32(buf, bt.BOS)
	for _, tok := range bt.Vocab {
		buf = binary.BigEndian.AppendUint32(buf, uint32(len(tok)))
		buf = append(buf, tok...)
	}
	return ncrypto.DomainHash(DomainTokenizer, buf)
}

// EncodeGreedyLongest deterministically encodes raw bytes into token IDs using
// longest-match lookup with guaranteed single-byte fallback.
func (bt *ByteTokenizer) EncodeGreedyLongest(raw []byte) []uint32 {
	out := make([]uint32, 0, len(raw))
	pos := 0
	for pos < len(raw) {
		maxLen := bt.maxTokenLen
		if rem := len(raw) - pos; rem < maxLen {
			maxLen = rem
		}
		matched := false
		for l := maxLen; l >= 2; l-- {
			if id, ok := bt.lookup[string(raw[pos:pos+l])]; ok {
				out = append(out, id)
				pos += l
				matched = true
				break
			}
		}
		if !matched {
			out = append(out, bt.ByteFallback[raw[pos]])
			pos++
		}
	}
	return out
}

// Decode reconstructs the exact raw byte stream from token IDs.
func (bt *ByteTokenizer) Decode(tokens []uint32) ([]byte, error) {
	var out []byte
	for _, id := range tokens {
		if int(id) >= len(bt.Vocab) {
			return nil, ErrTargetOutOfRange
		}
		out = append(out, bt.Vocab[id]...)
	}
	return out, nil
}

// gpt2ByteLevelUnicodeToByte returns the canonical inverse bijection of OpenAI's
// GPT-2 bytes_to_unicode() table used by HuggingFace ByteLevel BPE tokenizers
// (GPT-2, SmolLM2, Qwen2, Llama-3, etc.).
func gpt2ByteLevelUnicodeToByte() map[rune]byte {
	direct := make([]int, 0, 256)
	seen := make([]bool, 256)
	addRange := func(lo, hi int) {
		for b := lo; b <= hi; b++ {
			direct = append(direct, b)
			seen[b] = true
		}
	}
	addRange('!', '~')
	addRange(0xA1, 0xAC)
	addRange(0xAE, 0xFF)

	u2b := make(map[rune]byte, 256)
	for _, b := range direct {
		u2b[rune(b)] = byte(b)
	}
	extra := 0
	for b := 0; b < 256; b++ {
		if !seen[b] {
			u2b[rune(256+extra)] = byte(b)
			extra++
		}
	}
	return u2b
}

func decodeByteLevelToken(tokStr string, u2b map[rune]byte) ([]byte, bool) {
	out := make([]byte, 0, len(tokStr))
	for _, r := range tokStr {
		b, ok := u2b[r]
		if !ok {
			return nil, false
		}
		out = append(out, b)
	}
	return out, true
}

// ParseHFTokenizerJSON parses a standard HuggingFace tokenizer.json file
// (supporting both SentencePiece <0x00>..<0xFF> + U+2581 '▁' vocabularies like
// Llama/Mistral and full GPT-2/SmolLM2/Qwen2/Llama-3 ByteLevel BPE vocabularies)
// into a lossless ByteTokenizer with zero external dependencies.
func ParseHFTokenizerJSON(rawJSON []byte) (*ByteTokenizer, error) {
	var parsed struct {
		Model struct {
			Vocab map[string]int `json:"vocab"`
		} `json:"model"`
		Decoder struct {
			Type     string `json:"type"`
			Decoders []struct {
				Type string `json:"type"`
			} `json:"decoders"`
		} `json:"decoder"`
		AddedTokens []struct {
			ID      int    `json:"id"`
			Content string `json:"content"`
			Special bool   `json:"special"`
		} `json:"added_tokens"`
	}
	if err := json.Unmarshal(rawJSON, &parsed); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidTokenizer, err)
	}
	if len(parsed.Model.Vocab) == 0 {
		return nil, fmt.Errorf("%w: empty model.vocab", ErrInvalidTokenizer)
	}

	isByteLevel := parsed.Decoder.Type == "ByteLevel"
	if !isByteLevel {
		for _, dec := range parsed.Decoder.Decoders {
			if dec.Type == "ByteLevel" {
				isByteLevel = true
				break
			}
		}
	}
	if !isByteLevel {
		// Heuristic fallback when decoder block is omitted: ByteLevel maps 0x00 -> U+0100 ('Ā') and 0x20 -> U+0120 ('Ġ')
		_, hasNull := parsed.Model.Vocab["\u0100"]
		_, hasSpace := parsed.Model.Vocab["\u0120"]
		_, hasSPNull := parsed.Model.Vocab["<0x00>"]
		if hasNull && hasSpace && !hasSPNull {
			isByteLevel = true
		}
	}

	maxID := 0
	for _, id := range parsed.Model.Vocab {
		if id > maxID {
			maxID = id
		}
	}
	specialIDs := make(map[int]bool, len(parsed.AddedTokens))
	var bos uint32
	foundBOS := false
	for _, at := range parsed.AddedTokens {
		if at.ID > maxID {
			maxID = at.ID
		}
		if at.Special {
			specialIDs[at.ID] = true
			if !foundBOS && (at.Content == "<s>" || at.Content == "<|begin_of_text|>" || at.Content == "<|endoftext|>") {
				bos = uint32(at.ID)
				foundBOS = true
			}
		}
	}

	vocab := make([][]byte, maxID+1)
	u2b := gpt2ByteLevelUnicodeToByte()

	for tokStr, id := range parsed.Model.Vocab {
		if id < 0 || id >= len(vocab) {
			continue
		}
		if tokStr == "<s>" || tokStr == "<|begin_of_text|>" || tokStr == "<|endoftext|>" {
			if !foundBOS {
				bos = uint32(id)
				foundBOS = true
			}
			continue
		}
		if specialIDs[id] || tokStr == "</s>" || tokStr == "<unk>" || tokStr == "<pad>" {
			continue
		}
		// SentencePiece byte-fallback token "<0xNN>"
		if len(tokStr) == 6 && strings.HasPrefix(tokStr, "<0x") && strings.HasSuffix(tokStr, ">") {
			if b, err := hex.DecodeString(tokStr[3:5]); err == nil && len(b) == 1 {
				vocab[id] = b
				continue
			}
		}
		if isByteLevel {
			if decoded, ok := decodeByteLevelToken(tokStr, u2b); ok {
				vocab[id] = decoded
				continue
			}
		}
		// SentencePiece word-boundary marker U+2581 ('▁') -> ASCII space ' '
		cleaned := strings.ReplaceAll(tokStr, "\u2581", " ")
		// GPT-2 / Qwen byte-level BPE common markers fallback: Ġ (U+0120) -> ' ', Ċ (U+010A) -> '\n'
		cleaned = strings.ReplaceAll(cleaned, "\u0120", " ")
		cleaned = strings.ReplaceAll(cleaned, "\u010a", "\n")
		vocab[id] = []byte(cleaned)
	}

	return NewByteTokenizer(vocab, bos)
}

// EvaluateRawBytes scores ANY brain (native 256-byte or arbitrary BPE vocab
// via tok) on the exact same raw UTF-8/binary byte exam per SPEC-002 §4,
// returning canonical LossPerByteMicroNats = TotalMicroNats / RawBytes.
func EvaluateRawBytes(brain *Brain, tok *ByteTokenizer, rawExam []byte, limits TierLimits) (*ByteEvalResult, error) {
	if len(rawExam) < 2 {
		return nil, ErrInvalidExam
	}

	// Native 256-byte mode (no external tokenizer needed)
	if tok == nil {
		tokens := make([]uint32, len(rawExam))
		for i, b := range rawExam {
			tokens[i] = uint32(b)
		}
		exam := &Exam{Name: "raw-bytes-native", Tokens: tokens}
		res, err := Evaluate(brain, exam, limits)
		if err != nil {
			return nil, err
		}
		return &ByteEvalResult{
			Eval:                 res,
			RawBytes:             len(rawExam),
			EncodedTokens:        len(tokens),
			LossPerByteMicroNats: res.LossInt64,
		}, nil
	}

	if uint32(len(tok.Vocab)) != brain.Program.VocabSize {
		return nil, fmt.Errorf("%w: tokenizer vocab %d != brain vocab %d", ErrInvalidTokenizer, len(tok.Vocab), brain.Program.VocabSize)
	}

	encoded := tok.EncodeGreedyLongest(rawExam)
	if len(encoded) == 0 {
		return nil, ErrLossyTokenizer
	}
	// Anti-cheat consensus invariant: encoded tokens MUST reconstruct rawExam byte-for-byte!
	decoded, err := tok.Decode(encoded)
	if err != nil || !bytes.Equal(decoded, rawExam) {
		return nil, ErrLossyTokenizer
	}

	// Prepend BOS so EVERY token covering all len(rawExam) bytes is predicted autoregressively
	seq := make([]uint32, 0, len(encoded)+1)
	seq = append(seq, tok.BOS)
	seq = append(seq, encoded...)

	exam := &Exam{Name: "raw-bytes-tokenized", Tokens: seq}
	res, err := Evaluate(brain, exam, limits)
	if err != nil {
		return nil, err
	}

	return &ByteEvalResult{
		Eval:                 res,
		RawBytes:             len(rawExam),
		EncodedTokens:        len(encoded),
		LossPerByteMicroNats: res.TotalMicroNats / int64(len(rawExam)),
		TokenizerHash:        tok.Hash(),
	}, nil
}
