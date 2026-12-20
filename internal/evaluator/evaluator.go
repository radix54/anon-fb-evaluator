// Package evaluator is the Evaluator app's cryptography: the round key pair
// made at round creation, and the verification, linking and decryption of a
// published round. It is plain Go, tested natively; cmd/wasm compiles it to
// WebAssembly for the page. The plaintext it returns stays in the page: it is
// never sent to any service (Evaluator step 7).
package evaluator

import (
	"bytes"
	"crypto/mlkem"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json/v2"
	"errors"
	"strings"
	"uuid"

	protocol "github.com/radix54/anon-fb-protocol"
	"github.com/radix54/crypto-envelope/kem"
	"github.com/radix54/crypto-envelope/keyfile"
	"github.com/radix54/crypto-envelope/pad"
	lrs "github.com/radix54/crypto-lrs"
	"github.com/radix54/crypto-lrs/lsag"
)

// Errors shown to the Evaluator as they are.
var (
	ErrKeyFile  = errors.New("evaluator: this is not a key file: a key file holds exactly 64 bytes")
	ErrWrongKey = errors.New("evaluator: this key file belongs to another round")
	ErrResult   = errors.New("evaluator: the round's result from the server is malformed")
)

// Published is the state of a round whose items were published.
const Published = "published"

// Problems of one item. An item with the first three is invalid: it is shown
// as such and counts for no author (Evaluator step 3). The last three belong
// to a validly signed item that cannot be read (step 6).
const (
	ProblemEnvelope  = "the envelope is malformed"
	ProblemHeader    = "the envelope names another round or round key"
	ProblemSignature = "the signature does not verify over the round's ring"
	ProblemDecrypt   = "the message cannot be decrypted"
	ProblemPadding   = "the message is not padded correctly"
	ProblemText      = "the message is not printable ASCII"
)

// RoundKey is a new round's key pair, as the Evaluator's browser makes it
// (round creation steps 2 and 3).
type RoundKey struct {
	EvaluatorKey []byte                  // pk_E, for round-service
	KeyFile      []byte                  // sk_E as its 64-byte seed: the file to save (D7)
	Hash         [protocol.HashSize]byte // H(pk_E)
}

// GenerateRoundKey draws a new ML-KEM-1024 key pair. The key file is the
// seed, with no passphrase: whoever holds it can read the round (D7, A3).
func GenerateRoundKey() (RoundKey, error) {
	dk, err := mlkem.GenerateKey1024()
	if err != nil {
		return RoundKey{}, err
	}
	pk := dk.EncapsulationKey().Bytes()
	return RoundKey{EvaluatorKey: pk, KeyFile: keyfile.Encode(dk), Hash: protocol.PKEHash(pk)}, nil
}

// Fingerprint returns a round key's fingerprint as people compare it: the
// first 16 bytes of H(pk_E) as 8 groups of 4 hex digits (round creation step
// 8). The Participant app shows the same string.
func Fingerprint(hash [protocol.HashSize]byte) string {
	groups := make([]string, 8)
	for i := range groups {
		groups[i] = hex.EncodeToString(hash[2*i : 2*i+2])
	}
	return strings.Join(groups, " ")
}

// Key is an opened key file: sk_E's seed and H(pk_E) of its key pair.
type Key struct {
	Seed []byte
	Hash [protocol.HashSize]byte
}

// OpenKeyFile reads a key file and checks that it belongs to the round whose
// H(pk_E) is want (Evaluator step 2). The file names no round, so the hash is
// the only way to match them (D25). The seed is copied.
func OpenKeyFile(file, want []byte) (Key, error) {
	dk, err := keyfile.Decode(file)
	if err != nil {
		return Key{}, ErrKeyFile
	}
	h := protocol.PKEHash(dk.EncapsulationKey().Bytes())
	if subtle.ConstantTimeCompare(h[:], want) != 1 {
		return Key{}, ErrWrongKey
	}
	return Key{Seed: bytes.Clone(file), Hash: h}, nil
}

// Erase overwrites the seed and forgets it. Go may have copied the bytes
// before, so this is best effort.
func (k *Key) Erase() {
	clear(k.Seed)
	k.Seed = nil
}

// Result is what the Evaluator sees of a round.
type Result struct {
	State     string // scheduled, open, closing, published or discarded
	Threshold int    // the deployment's t
	Authors   int    // k, the distinct signers of valid items; 0 when Hidden
	Hidden    bool   // k < t, so nothing is shown (Evaluator step 5)
	Invalid   int    // items that failed verification (step 3)
	Items     []Item // in published order; none when Hidden
}

// Item is one published item, as the Evaluator sees it.
type Item struct {
	Position int    // 1-based place in the shuffled batch
	Author   int    // 1 to k, by first position (step 4); 0 if invalid
	Message  string // the feedback; empty when Problem is set
	Receipt  string // d in hex, computed here from c and sigma
	Problem  string // one of the Problem constants, or empty
}

// checked is an item that passed or failed Evaluator step 3.
type checked struct {
	env     protocol.Envelope
	hdr     []byte
	tag     lrs.Tag
	problem string
}

// VerifyAndDecrypt reads the body of GET /api/rounds/v1/rounds/{rid}/result
// and runs Evaluator steps 3 to 6 with key k. It trusts none of the server's
// checks: it verifies every item, groups the valid ones by link tag, shows
// nothing if fewer than t authors remain, and decrypts with strict unpadding.
// A round that is not published, or whose items were deleted after the
// retention period, comes back with its state and no items.
func VerifyAndDecrypt(body []byte, k Key) (Result, error) {
	var r protocol.RoundResult
	if err := json.Unmarshal(body, &r, json.RejectUnknownMembers(true)); err != nil {
		return Result{}, ErrResult
	}
	if r.Threshold < 1 {
		return Result{}, ErrResult
	}
	res := Result{State: r.Round.State, Threshold: r.Threshold}
	if r.Round.State != Published || len(r.Items) == 0 {
		return res, nil
	}
	rid, err := uuid.Parse(r.Round.RoundID)
	if err != nil {
		return Result{}, ErrResult
	}
	if subtle.ConstantTimeCompare(r.Round.EvaluatorKeyHash, k.Hash[:]) != 1 {
		return Result{}, ErrWrongKey
	}
	ring, err := lrs.NewRing(r.Round.Ring, lsag.PublicKeySize)
	if err != nil {
		return Result{}, ErrResult
	}
	scope := lrs.Scope(protocol.TagLink, rid[:])
	checks := make([]checked, len(r.Items))
	for i, it := range r.Items {
		checks[i] = check(it, rid, k.Hash, ring, scope)
	}
	authors := label(checks)
	for _, n := range authors {
		res.Authors = max(res.Authors, n)
	}
	for _, c := range checks {
		if c.problem != "" {
			res.Invalid++
		}
	}
	if res.Authors < r.Threshold {
		return Result{State: res.State, Threshold: res.Threshold, Hidden: true, Invalid: res.Invalid}, nil
	}
	res.Items = make([]Item, len(r.Items))
	for i, it := range r.Items {
		d := protocol.Receipt(it.Envelope, it.Signature)
		res.Items[i] = Item{Position: i + 1, Author: authors[i], Receipt: hex.EncodeToString(d[:]), Problem: checks[i].problem}
		if checks[i].problem == "" {
			res.Items[i].Message, res.Items[i].Problem = open(k.Seed, checks[i])
		}
	}
	return res, nil
}

// check runs Evaluator step 3 on one item: the envelope parses, its header
// names this round and this key, and the signature verifies over the ring in
// the round's link scope. The tag it returns links the signer's items.
func check(it protocol.Item, rid uuid.UUID, hash [protocol.HashSize]byte, ring lrs.Ring, scope []byte) checked {
	env, err := protocol.ParseEnvelope(it.Envelope)
	if err != nil {
		return checked{problem: ProblemEnvelope}
	}
	if env.Header.RoundID != rid || env.Header.PKEHash != hash {
		return checked{problem: ProblemHeader}
	}
	tag, err := lsag.Scheme{}.Verify(protocol.SignedMessage(it.Envelope), ring, scope, it.Signature)
	if err != nil {
		return checked{problem: ProblemSignature}
	}
	return checked{env: env, hdr: it.Envelope[:protocol.HeaderSize], tag: tag}
}

// label runs Evaluator step 4: it gives each valid item its author, 1 to k,
// numbered by the first position at which a tag appears, so labels carry no
// identity. Invalid items get 0.
func label(checks []checked) []int {
	authors := make([]int, len(checks))
	seen := make(map[string]int)
	for i, c := range checks {
		if c.problem != "" {
			continue
		}
		n, ok := seen[string(c.tag)]
		if !ok {
			n = len(seen) + 1
			seen[string(c.tag)] = n
		}
		authors[i] = n
	}
	return authors
}

// open runs Evaluator step 6 on one valid item: decapsulate and decrypt under
// the header, remove the padding strictly, and check the text again. It
// returns the message, or the problem that stops it.
func open(seed []byte, c checked) (message, problem string) {
	p, err := kem.Open(seed, c.env.C0, c.env.CT, c.hdr)
	if err != nil {
		return "", ProblemDecrypt
	}
	defer clear(p)
	m, err := pad.Unpad(p)
	if err != nil {
		return "", ProblemPadding
	}
	if protocol.ValidateMessage(m) != nil {
		return "", ProblemText
	}
	return string(m), ""
}
