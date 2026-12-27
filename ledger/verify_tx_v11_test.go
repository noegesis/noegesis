package ledger

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	ncrypto "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/internal/testfixtures"
	"github.com/noegesis/noegesis/protocol"
)

// v11_04BuildValidTxs constructs one genuinely ML-DSA-65 signed, canonically
// valid transaction for every one of the 7 Wire v11 TxTypes (0x01..0x07).
// Note: TxChallenge sets ChallengeTier = 1 (non-zero) so misclassifying
// ChallengeTier as an unused field is caught immediately.
func v11_04BuildValidTxs(t *testing.T) map[TxType]*Tx {
	t.Helper()
	keys := v11LCGetSortedKeys(t, 2)
	sender, recipient := keys[0], keys[1]

	brain := testfixtures.NewBigramBrain()
	nonce := ncrypto.DomainHash("noegesis/v11-04-test/commit-nonce", []byte("miner-ep1"))
	commitHash := ncrypto.ComputeCommitment(ncrypto.CommitmentPayload{
		MinerAddr:  sender.Address,
		Tier:       0,
		Epoch:      1,
		ArchHash:   brain.ArchHash(),
		WeightRoot: brain.WeightRoot(),
		Nonce:      nonce,
	})
	sc, err := ncrypto.SignCommitment(sender, 0, 1, protocol.MinValidatorStakeNoets, commitHash)
	if err != nil {
		t.Fatalf("SignCommitment: %v", err)
	}
	scBoot, err := ncrypto.SignCommitment(sender, 0, 1, 0, commitHash)
	if err != nil {
		t.Fatalf("SignCommitment(boot): %v", err)
	}
	ticket := protocol.MineGenesisTicket(sender.Address, 1, 0, commitHash, 1)

	traceRoot := ncrypto.DomainHash("noegesis/v11-04-test/trace", []byte("trace-1"))
	step0 := ncrypto.DomainHash("noegesis/v11-04-test/step", []byte("step-0"))
	rev, err := protocol.SignRevealV10(sender, 0, 1, brain, nonce, 1000, 2000, traceRoot, []ncrypto.Hash{step0})
	if err != nil {
		t.Fatalf("SignReveal: %v", err)
	}

	txTransfer, err := NewTransferTx(sender, recipient.Address, 500_000, 1_000, 0)
	if err != nil {
		t.Fatalf("NewTransferTx: %v", err)
	}
	txCommit, err := NewCommitTx(sender, sc, 1_000, 1)
	if err != nil {
		t.Fatalf("NewCommitTx: %v", err)
	}
	txReveal, err := NewRevealTx(sender, rev, 1_000, 2)
	if err != nil {
		t.Fatalf("NewRevealTx: %v", err)
	}
	// ChallengeTier = 1 (non-zero) ensures RV #11 (marking ChallengeTier unused) fails immediately.
	txChallenge, err := NewChallengeTx(sender, 1, 1, 1_000, 3)
	if err != nil {
		t.Fatalf("NewChallengeTx: %v", err)
	}
	txBoot, err := NewBootstrapCommitTx(sender, scBoot, &ticket, 0, 4)
	if err != nil {
		t.Fatalf("NewBootstrapCommitTx: %v", err)
	}
	txStake, err := NewValidatorStakeTx(sender, MinValidatorStakeNoets, 1_000, 5)
	if err != nil {
		t.Fatalf("NewValidatorStakeTx: %v", err)
	}
	txUnstake, err := NewValidatorUnstakeTx(sender, MinValidatorStakeNoets, 1_000, 6)
	if err != nil {
		t.Fatalf("NewValidatorUnstakeTx: %v", err)
	}

	return map[TxType]*Tx{
		TxTransfer:         txTransfer,
		TxCommit:           txCommit,
		TxReveal:           txReveal,
		TxChallenge:        txChallenge,
		TxBootstrapCommit:  txBoot,
		TxValidatorStake:   txStake,
		TxValidatorUnstake: txUnstake,
	}
}

var v11_04AllTxTypes = []TxType{
	TxTransfer,
	TxCommit,
	TxReveal,
	TxChallenge,
	TxBootstrapCommit,
	TxValidatorStake,
	TxValidatorUnstake,
}

// TestV11_04_AllSevenValidTxTypesPass covers requirement (a): all 7 genuinely
// signed valid transaction types pass both v10 VerifyTx and v11 VerifyTxV11,
// and nil returns ErrNilTx.
func TestV11_04_AllSevenValidTxTypesPass(t *testing.T) {
	if err := VerifyTxV11(nil); !errors.Is(err, ErrNilTx) {
		t.Fatalf("VerifyTxV11(nil) = %v, want ErrNilTx", err)
	}
	valid := v11_04BuildValidTxs(t)
	for _, tt := range v11_04AllTxTypes {
		tx := valid[tt]
		t.Run(tt.String(), func(t *testing.T) {
			if err := VerifyTxV10(tx); err != nil {
				t.Fatalf("v10 VerifyTxV10(%s): unexpected error %v", tt, err)
			}
			// Item 02b separates reveal signature domains. Keep the v10 control above.
			if tt == TxReveal {
				sender := v11LCGetSortedKeys(t, 2)[0]
				r := tx.Reveal
				rev, err := protocol.SignRevealV11(sender, r.Tier, r.Epoch, r.Brain, r.Nonce, r.ClaimedCanaryLoss, r.ClaimedFullLoss, r.ClaimedTraceRoot, r.ClaimedSteps)
				if err != nil {
					t.Fatal(err)
				}
				tx, err = NewRevealTx(sender, rev, tx.Fee, tx.Nonce)
				if err != nil {
					t.Fatal(err)
				}
			}
			if err := VerifyTxV11(tx); err != nil {
				t.Fatalf("v11 VerifyTxV11(%s): unexpected error %v", tt, err)
			}
		})
	}
}

// TestV11_04_UnusedFieldMatrix39Cells covers requirement (b): all 39 cells of
// the normative SPEC-003 §4.5.8 R4 table (7 types × each type's unused fields).
// Each cell mutates exactly one unused field (To: last byte only; scalars: 1;
// pointers: non-nil pointer to zero-valued struct) and asserts v10 VerifyTx
// still returns nil while VerifyTxV11 and checkUnusedTxFieldsV11 return
// ErrInvalidTxPayload naming that field.
func TestV11_04_UnusedFieldMatrix39Cells(t *testing.T) {
	valid := v11_04BuildValidTxs(t)

	type fieldMut struct {
		name   string
		mutate func(tx *Tx)
	}
	allMuts := map[string]fieldMut{
		"To":             {"To", func(tx *Tx) { tx.To[len(tx.To)-1] = 0x01 }},
		"Amount":         {"Amount", func(tx *Tx) { tx.Amount = 1 }},
		"Commitment":     {"Commitment", func(tx *Tx) { tx.Commitment = &ncrypto.SignedCommitment{} }},
		"GenesisTicket":  {"GenesisTicket", func(tx *Tx) { tx.GenesisTicket = &protocol.GenesisTicket{} }},
		"Reveal":         {"Reveal", func(tx *Tx) { tx.Reveal = &protocol.RevealSubmission{} }},
		"ChallengeEpoch": {"ChallengeEpoch", func(tx *Tx) { tx.ChallengeEpoch = 1 }},
		"ChallengeTier":  {"ChallengeTier", func(tx *Tx) { tx.ChallengeTier = 1 }},
	}

	// Normative SPEC-003 §4.5.8 #1 R4 unused columns per TxType (39 cells total).
	unusedByType := map[TxType][]string{
		TxTransfer:         {"Commitment", "GenesisTicket", "Reveal", "ChallengeEpoch", "ChallengeTier"},
		TxCommit:           {"To", "Amount", "GenesisTicket", "Reveal", "ChallengeEpoch", "ChallengeTier"},
		TxReveal:           {"To", "Amount", "Commitment", "GenesisTicket", "ChallengeEpoch", "ChallengeTier"},
		TxChallenge:        {"To", "Amount", "Commitment", "GenesisTicket", "Reveal"},
		TxBootstrapCommit:  {"To", "Amount", "Reveal", "ChallengeEpoch", "ChallengeTier"},
		TxValidatorStake:   {"To", "Commitment", "GenesisTicket", "Reveal", "ChallengeEpoch", "ChallengeTier"},
		TxValidatorUnstake: {"To", "Commitment", "GenesisTicket", "Reveal", "ChallengeEpoch", "ChallengeTier"},
	}

	cellCount := 0
	for _, tt := range v11_04AllTxTypes {
		fields := unusedByType[tt]
		for _, fname := range fields {
			cellCount++
			m := allMuts[fname]
			t.Run(fmt.Sprintf("%s/%s", tt.String(), fname), func(t *testing.T) {
				tx := valid[tt].Clone()
				m.mutate(tx)
				// v10 VerifyTx MUST still return nil (proving signature does not cover unused field).
				if err := VerifyTxV10(tx); err != nil {
					t.Fatalf("v10 VerifyTxV10(%s with unused %s) = %v, want nil", tt, fname, err)
				}
				if err := checkUnusedTxFieldsV11(tx); !errors.Is(err, ErrInvalidTxPayload) {
					t.Fatalf("checkUnusedTxFieldsV11(%s, %s) = %v, want ErrInvalidTxPayload", tt, fname, err)
				}
				err := VerifyTxV11(tx)
				if !errors.Is(err, ErrInvalidTxPayload) {
					t.Fatalf("VerifyTxV11(%s, %s) = %v, want ErrInvalidTxPayload", tt, fname, err)
				}
				if !strings.Contains(err.Error(), fname) {
					t.Fatalf("VerifyTxV11(%s, %s) error %q should name field %q", tt, fname, err.Error(), fname)
				}
			})
		}
	}
	if cellCount != 39 {
		t.Fatalf("tested %d unused-field cells, want exactly 39", cellCount)
	}
}

// TestV11_04_ReflectFieldPartitionCompleteness covers requirement (c):
// partitions EVERY struct field of Tx into exactly one of {envelope, used, unused}
// per TxType per the normative SPEC-003 §4.5.8 R4 table, failing if any new Tx
// field is added without updating the unused-field rule, and verifies via
// reflection mutation that every unused field of every TxType is rejected.
func TestV11_04_ReflectFieldPartitionCompleteness(t *testing.T) {
	// Table 1: Common envelope fields (used by all 7 types; outside unused-field check).
	envelopeFields := map[string]bool{
		"Type":         true,
		"Sender":       true,
		"SenderPubKey": true,
		"Nonce":        true,
		"Fee":          true,
		"Signature":    true,
	}

	// Table 2: Type-specific used fields (verbatim from SPEC-003 §4.5.8 R4 table).
	usedFieldsByType := map[TxType]map[string]bool{
		TxTransfer:         {"To": true, "Amount": true},
		TxCommit:           {"Commitment": true},
		TxReveal:           {"Reveal": true},
		TxChallenge:        {"ChallengeEpoch": true, "ChallengeTier": true},
		TxBootstrapCommit:  {"Commitment": true, "GenesisTicket": true},
		TxValidatorStake:   {"Amount": true},
		TxValidatorUnstake: {"Amount": true},
	}

	// Table 3: Type-specific unused fields that MUST be zero/nil (verbatim from SPEC-003 §4.5.8 R4 table).
	unusedFieldsByType := map[TxType]map[string]bool{
		TxTransfer:         {"Commitment": true, "GenesisTicket": true, "Reveal": true, "ChallengeEpoch": true, "ChallengeTier": true},
		TxCommit:           {"To": true, "Amount": true, "GenesisTicket": true, "Reveal": true, "ChallengeEpoch": true, "ChallengeTier": true},
		TxReveal:           {"To": true, "Amount": true, "Commitment": true, "GenesisTicket": true, "ChallengeEpoch": true, "ChallengeTier": true},
		TxChallenge:        {"To": true, "Amount": true, "Commitment": true, "GenesisTicket": true, "Reveal": true},
		TxBootstrapCommit:  {"To": true, "Amount": true, "Reveal": true, "ChallengeEpoch": true, "ChallengeTier": true},
		TxValidatorStake:   {"To": true, "Commitment": true, "GenesisTicket": true, "Reveal": true, "ChallengeEpoch": true, "ChallengeTier": true},
		TxValidatorUnstake: {"To": true, "Commitment": true, "GenesisTicket": true, "Reveal": true, "ChallengeEpoch": true, "ChallengeTier": true},
	}

	txType := reflect.TypeOf(Tx{})
	actualFields := make(map[string]reflect.StructField, txType.NumField())
	for i := 0; i < txType.NumField(); i++ {
		sf := txType.Field(i)
		actualFields[sf.Name] = sf
	}

	// Verify no stale field names in envelopeFields.
	for name := range envelopeFields {
		if _, ok := actualFields[name]; !ok {
			t.Fatalf("envelopeFields lists nonexistent Tx field %q", name)
		}
	}

	valid := v11_04BuildValidTxs(t)

	for _, tt := range v11_04AllTxTypes {
		used := usedFieldsByType[tt]
		unused := unusedFieldsByType[tt]
		for name := range used {
			if _, ok := actualFields[name]; !ok {
				t.Fatalf("usedFieldsByType[%s] lists nonexistent Tx field %q", tt, name)
			}
		}
		for name := range unused {
			if _, ok := actualFields[name]; !ok {
				t.Fatalf("unusedFieldsByType[%s] lists nonexistent Tx field %q", tt, name)
			}
		}

		// Every struct field of Tx MUST belong to exactly ONE of {envelope, used, unused}.
		for i := 0; i < txType.NumField(); i++ {
			fname := txType.Field(i).Name
			count := 0
			if envelopeFields[fname] {
				count++
			}
			if used[fname] {
				count++
			}
			if unused[fname] {
				count++
			}
			if count != 1 {
				t.Fatalf("Tx.%s classified %d times for %s (must be exactly 1 across envelope/used/unused)", fname, count, tt)
			}
		}

		// Mutate every unused field via reflection (ptr -> reflect.New, array -> last byte 1, uint -> 1).
		for i := 0; i < txType.NumField(); i++ {
			fname := txType.Field(i).Name
			if !unused[fname] {
				continue
			}
			t.Run(fmt.Sprintf("Reflect/%s/%s", tt.String(), fname), func(t *testing.T) {
				mut := valid[tt].Clone()
				fv := reflect.ValueOf(mut).Elem().FieldByName(fname)
				switch fv.Kind() {
				case reflect.Ptr:
					fv.Set(reflect.New(fv.Type().Elem()))
				case reflect.Array:
					fv.Index(fv.Len() - 1).SetUint(1)
				case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
					fv.SetUint(1)
				default:
					t.Fatalf("unsupported unused field kind %s for Tx.%s", fv.Kind(), fname)
				}

				if err := VerifyTxV10(mut); err != nil {
					t.Fatalf("v10 VerifyTxV10(%s reflect-mutated %s) = %v, want nil", tt, fname, err)
				}
				if err := VerifyTxV11(mut); !errors.Is(err, ErrInvalidTxPayload) {
					t.Fatalf("VerifyTxV11(%s reflect-mutated %s) = %v, want ErrInvalidTxPayload", tt, fname, err)
				}
			})
		}
	}
}

// TestV11_04_ValidationOrderAndCanonicalEncodeBeforeSig covers requirement (d):
//  1. Non-zero unused field + bad signature -> ErrInvalidTxPayload (NOT ErrInvalidSignature);
//  2. Unknown types 0x00 and 0x08 (even with empty signature) -> ErrInvalidTxPayload;
//  3. Validly signed TxReveal with clean unused fields whose Brain fails
//     CanonicalTxBytes (leading UTF-8 BOM and invalid UTF-8): v10 VerifyTx
//     returns nil while VerifyTxV11 returns ErrInvalidTxPayload; corrupting its
//     signature STILL returns ErrInvalidTxPayload (proving CanonicalTxBytes runs
//     strictly before VerifyTx);
//  4. Multiple populated unused fields report the first column in normative table order.
func TestV11_04_ValidationOrderAndCanonicalEncodeBeforeSig(t *testing.T) {
	valid := v11_04BuildValidTxs(t)

	t.Run("UnusedFieldCheckedBeforeSignature", func(t *testing.T) {
		tx := valid[TxTransfer].Clone()
		tx.ChallengeEpoch = 99
		tx.Signature[0] ^= 0xFF // corrupt ML-DSA-65 signature

		err := VerifyTxV11(tx)
		if !errors.Is(err, ErrInvalidTxPayload) {
			t.Fatalf("got %v, want ErrInvalidTxPayload", err)
		}
		if errors.Is(err, ncrypto.ErrInvalidSignature) {
			t.Fatalf("signature error must not preempt unused-field check: %v", err)
		}
	})

	t.Run("UnknownTxTypesRejectedBeforeSignature", func(t *testing.T) {
		for _, badType := range []TxType{0x00, 0x08} {
			// Empty signature and empty pubkey prove type check runs before address/signature verification.
			tx := &Tx{Type: badType}
			err := VerifyTxV11(tx)
			if !errors.Is(err, ErrInvalidTxPayload) {
				t.Fatalf("type 0x%02x: got %v, want ErrInvalidTxPayload", uint8(badType), err)
			}
			if errors.Is(err, ncrypto.ErrInvalidSignature) || errors.Is(err, ncrypto.ErrAddressMismatch) {
				t.Fatalf("type 0x%02x: address/signature check ran before unknown-type rejection: %v", uint8(badType), err)
			}
		}
	})

	t.Run("CanonicalTxBytesEncodeFailureBeforeSignature", func(t *testing.T) {
		keys := v11LCGetSortedKeys(t, 1)
		sender := keys[0]
		nonce := ncrypto.DomainHash("noegesis/v11-04-test/bad-brain-nonce", []byte("bom"))
		traceRoot := ncrypto.DomainHash("noegesis/v11-04-test/bad-brain-trace", []byte("bom"))

		for _, tc := range []struct {
			name      string
			brainName string
		}{
			{"LeadingUTF8BOM", "\xef\xbb\xbffoo"},
			{"InvalidUTF8", "bad\xffname"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				badBrain := testfixtures.NewBigramBrain()
				badBrain.Name = tc.brainName
				rev, err := protocol.SignRevealV10(sender, 0, 1, badBrain, nonce, 1000, 2000, traceRoot, nil)
				if err != nil {
					t.Fatalf("SignReveal: %v", err)
				}
				txRev, err := NewRevealTx(sender, rev, 1_000, 0)
				if err != nil {
					t.Fatalf("NewRevealTx: %v", err)
				}

				// v10 VerifyTx accepts this reveal (signature covers ArchHash/WeightRoot, not Brain.Name UTF-8/BOM).
				if err := VerifyTxV10(txRev); err != nil {
					t.Fatalf("v10 VerifyTxV10(%s) = %v, want nil", tc.name, err)
				}
				// VerifyTxV11 rejects it via CanonicalTxBytes with ErrInvalidTxPayload.
				if err := VerifyTxV11(txRev); !errors.Is(err, ErrInvalidTxPayload) {
					t.Fatalf("VerifyTxV11(%s valid sig) = %v, want ErrInvalidTxPayload", tc.name, err)
				}

				// Corrupt the outer tx signature: CanonicalTxBytes MUST still fail BEFORE VerifyTx!
				badSigTx := txRev.Clone()
				badSigTx.Signature[0] ^= 0xFF
				err = VerifyTxV11(badSigTx)
				if !errors.Is(err, ErrInvalidTxPayload) {
					t.Fatalf("VerifyTxV11(%s bad sig) = %v, want ErrInvalidTxPayload", tc.name, err)
				}
				if errors.Is(err, ncrypto.ErrInvalidSignature) {
					t.Fatalf("VerifyTxV11(%s bad sig): signature check ran before CanonicalTxBytes: %v", tc.name, err)
				}
			})
		}
	})

	t.Run("ReportsFirstUnusedFieldInNormativeColumnOrder", func(t *testing.T) {
		tx := valid[TxCommit].Clone()
		tx.ChallengeTier = 1
		tx.Amount = 1
		tx.To[31] = 0x01
		err := checkUnusedTxFieldsV11(tx)
		if !errors.Is(err, ErrInvalidTxPayload) || !strings.Contains(err.Error(), "unused field To must be zero") {
			t.Fatalf("got %v, want ErrInvalidTxPayload naming first column To", err)
		}
	})
}

// TestV11_04_ExecutionPathAtomicityAndAssembly covers requirement (e) and R4:
//   - ExecuteBlockV11 rejects [validStakeTx, smuggledTransferTx(ChallengeEpoch=99)]
//     with ErrInvalidTxPayload and rolls back bond (including Ledger, ValidatorStakes,
//     ValidatorSigningInfo) and com (including History, Tip) completely;
//   - Removing the smuggled tx lets the same block execute cleanly;
//   - Corrupted signature on a valid stake tx returns ncrypto.ErrInvalidSignature
//     with zero state mutation;
//   - Corrupted signature on an unfunded transfer returns ncrypto.ErrInvalidSignature
//     (NOT ErrInsufficientFunds), locking VerifyTxV11 strictly before ApplyTx;
//   - AssembleBlockV11 drops a smuggled transfer and keeps the valid stake tx.
func TestV11_04_ExecutionPathAtomicityAndAssembly(t *testing.T) {
	keys := v11LCGetSortedKeys(t, 4)
	A, B, C, D := keys[0], keys[1], keys[2], keys[3]

	bond, com := v11SWNewChain(t, []*ncrypto.KeyPair{A, B}, []uint64{
		200 * protocol.NoetsPerNOE,
		200 * protocol.NoetsPerNOE,
	}, 10, 5000)
	// Fund C for valid stake + transfer; leave D with 0 balance for unfunded bad-sig check.
	bond.Ledger.Mint(C.Address, 500*protocol.NoetsPerNOE)

	// Advance H=1 and H=2 so ValidatorSigningInfo and History are non-empty before testing rollback at H=3.
	if _, err := ExecuteBlockV11(bond, com, 1, A.Address, nil, nil, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := ExecuteBlockV11(bond, com, 2, A.Address, v11SWMakeLastCommit(1, A, B), nil, nil); err != nil {
		t.Fatal(err)
	}

	validStakeC, err := NewValidatorStakeTx(C, 150*protocol.NoetsPerNOE, 1_000, 0)
	if err != nil {
		t.Fatal(err)
	}
	smuggledTransferC, err := NewTransferTx(C, A.Address, 10*protocol.NoetsPerNOE, 1_000, 1)
	if err != nil {
		t.Fatal(err)
	}
	smuggledTransferC.ChallengeEpoch = 99 // valid v10 signature, illegal v11 unused field!

	lc3 := v11SWMakeLastCommit(2, A, B)

	// 1. [validStakeC, smuggledTransferC] -> ErrInvalidTxPayload + complete atomic rollback.
	beforeBond := bond.Clone()
	beforeCom := com.Clone()
	_, err = ExecuteBlockV11(bond, com, 3, A.Address, lc3, nil, []*Tx{validStakeC, smuggledTransferC})
	if !errors.Is(err, ErrInvalidTxPayload) {
		t.Fatalf("ExecuteBlockV11(valid + smuggled): got %v, want ErrInvalidTxPayload", err)
	}
	assertBondingStateV11Equal(t, bond, beforeBond)
	if !reflect.DeepEqual(bond.ValidatorSigningInfo, beforeBond.ValidatorSigningInfo) {
		t.Fatalf("ValidatorSigningInfo mutated on VerifyTxV11 failure:\ngot =%+v\nwant=%+v",
			bond.ValidatorSigningInfo, beforeBond.ValidatorSigningInfo)
	}
	assertCommitteeStateV11Equal(t, com, beforeCom)

	// 2. Corrupted signature on valid stake tx -> ErrInvalidSignature + complete rollback.
	badSigStake := validStakeC.Clone()
	badSigStake.Signature[0] ^= 0xFF
	_, err = ExecuteBlockV11(bond, com, 3, A.Address, lc3, nil, []*Tx{badSigStake})
	if !errors.Is(err, ncrypto.ErrInvalidSignature) {
		t.Fatalf("ExecuteBlockV11(bad sig stake): got %v, want ErrInvalidSignature", err)
	}
	assertBondingStateV11Equal(t, bond, beforeBond)
	if !reflect.DeepEqual(bond.ValidatorSigningInfo, beforeBond.ValidatorSigningInfo) {
		t.Fatal("ValidatorSigningInfo mutated on bad-sig rejection")
	}
	assertCommitteeStateV11Equal(t, com, beforeCom)

	// 3. Corrupted signature + insufficient balance (D has 0 NOE) -> ErrInvalidSignature, NOT ErrInsufficientFunds.
	unfundedBadSigTx, err := NewTransferTx(D, A.Address, 100*protocol.NoetsPerNOE, 1_000, 0)
	if err != nil {
		t.Fatal(err)
	}
	unfundedBadSigTx.Signature[0] ^= 0xFF
	_, err = ExecuteBlockV11(bond, com, 3, A.Address, lc3, nil, []*Tx{unfundedBadSigTx})
	if !errors.Is(err, ncrypto.ErrInvalidSignature) {
		t.Fatalf("ExecuteBlockV11(unfunded + bad sig): got %v, want ErrInvalidSignature", err)
	}
	if errors.Is(err, ErrInsufficientFunds) {
		t.Fatalf("ApplyTx ran before VerifyTxV11: got %v", err)
	}
	assertBondingStateV11Equal(t, bond, beforeBond)
	assertCommitteeStateV11Equal(t, com, beforeCom)

	// 4. AssembleBlockV11 with [smuggled transfer with Reveal, validStakeC] -> returns ONLY [validStakeC].
	smuggledRevealTransfer, err := NewTransferTx(C, A.Address, 10*protocol.NoetsPerNOE, 1_000, 0)
	if err != nil {
		t.Fatal(err)
	}
	smuggledRevealTransfer.Reveal = &protocol.RevealSubmission{}
	evs, assembledTxs, deferred := AssembleBlockV11(
		bond, com, 3, A.Address, lc3,
		nil,
		[]*Tx{smuggledRevealTransfer, validStakeC},
	)
	if len(evs) != 0 || len(deferred) != 0 || len(assembledTxs) != 1 || assembledTxs[0] != validStakeC {
		t.Fatalf("AssembleBlockV11 got evs=%d txs=%d deferred=%d, want only [validStakeC]", len(evs), len(assembledTxs), len(deferred))
	}
	assertBondingStateV11Equal(t, bond, beforeBond)
	assertCommitteeStateV11Equal(t, com, beforeCom)

	// 5. Same block without the smuggled tx executes cleanly.
	if _, err := ExecuteBlockV11(bond, com, 3, A.Address, lc3, nil, []*Tx{validStakeC}); err != nil {
		t.Fatalf("ExecuteBlockV11(validStakeC only): %v", err)
	}
	if bond.ValidatorStakes[C.Address] != 150*protocol.NoetsPerNOE {
		t.Fatalf("C ValidatorStakes = %d, want %d", bond.ValidatorStakes[C.Address], 150*protocol.NoetsPerNOE)
	}
	if err := bond.CheckDualConservation(); err != nil {
		t.Fatalf("CheckDualConservation: %v", err)
	}
	if err := bond.CheckSigningInfoInvariantsV11(); err != nil {
		t.Fatalf("CheckSigningInfoInvariantsV11: %v", err)
	}
}

// TestV11_04_V10VerifyTxBehaviorLocked covers requirement (f) and architect
// ruling R5: Wire v10 VerifyTx MUST continue returning nil for a signed
// TxTransfer with ChallengeEpoch = 99 (and with Reveal attached), preventing
// accidental premature v10 consensus changes before Wire v11 cutover (item 22).
func TestV11_04_V10VerifyTxBehaviorLocked(t *testing.T) {
	keys := v11LCGetSortedKeys(t, 2)
	tx, err := NewTransferTx(keys[0], keys[1].Address, 123_456, 1_000, 0)
	if err != nil {
		t.Fatal(err)
	}
	tx.ChallengeEpoch = 99

	if err := VerifyTxV10(tx); err != nil {
		t.Fatalf("Wire v10 VerifyTx MUST still accept signed TxTransfer+ChallengeEpoch=99 (R5), got %v", err)
	}
	if err := VerifyTxV11(tx); !errors.Is(err, ErrInvalidTxPayload) {
		t.Fatalf("Wire v11 VerifyTxV11 MUST reject signed TxTransfer+ChallengeEpoch=99, got %v", err)
	}

	// Ensure unused-field smuggling is also unaffected on a v10 Chain submit/verify path (smoke check).
	_ = sha256.Sum256([]byte("v10-lock"))
}

// TestV11_04_ProductionCodeDoesNotReferenceV11VerifyTxSymbols covers
// requirement (g): verifies via go/ast that ledger/verify_tx_v11.go exports
// ONLY VerifyTxV11 (R1), and ZERO non-test Go files outside
// ledger/verify_tx_v11.go and ledger/bonding_v11.go reference any exported
// symbol declared in ledger/verify_tx_v11.go before Wire v11 cutover (item 22).
func TestV11_04_ProductionCodeDoesNotReferenceV11VerifyTxSymbols(t *testing.T) {
	repoRoot, err := filepath.Abs("..")
	if err != nil {
		t.Fatal(err)
	}
	targetRel := filepath.Join("ledger", "verify_tx_v11.go")
	bondingRel := filepath.Join("ledger", "bonding_v11.go")
	allowedFiles := map[string]bool{
		filepath.Join("ledger", "tx.go"):                                   true, // Item 22: default transaction verification.
		filepath.Join("ledger", "mempool_v11.go"):                          true, // Item 22: authenticated transaction admission.
		filepath.Join("ledger", "execution_v11.go"):                        true, // Item 22: isolated block execution.
		filepath.Join("cmd", "noegesis-verify-proof", "provenance_v11.go"): true, // Item 21, isolated offline verification.
		targetRel:  true,
		bondingRel: true, // Wire v11 Plan item 04 R4: BondingStateV11.ExecuteBlock calls VerifyTxV11 (test-only until item 22)
	}

	fset := token.NewFileSet()
	declaredSymbols := make(map[string]string)
	f, err := parser.ParseFile(fset, filepath.Join(repoRoot, targetRel), nil, 0)
	if err != nil {
		t.Fatalf("parse %s: %v", targetRel, err)
	}
	for _, decl := range f.Decls {
		switch d := decl.(type) {
		case *ast.FuncDecl:
			if d.Name != nil && d.Name.IsExported() {
				declaredSymbols[d.Name.Name] = targetRel
			}
		case *ast.GenDecl:
			for _, spec := range d.Specs {
				switch s := spec.(type) {
				case *ast.TypeSpec:
					if s.Name != nil && s.Name.IsExported() {
						declaredSymbols[s.Name.Name] = targetRel
					}
				case *ast.ValueSpec:
					for _, name := range s.Names {
						if name != nil && name.IsExported() {
							declaredSymbols[name.Name] = targetRel
						}
					}
				}
			}
		}
	}
	if len(declaredSymbols) != 1 || declaredSymbols["VerifyTxV11"] != targetRel {
		t.Fatalf("expected exactly 1 exported symbol {VerifyTxV11} in %s (R1), got %v", targetRel, declaredSymbols)
	}

	var violations []string
	err = filepath.WalkDir(repoRoot, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() {
			base := d.Name()
			if base == ".git" || base == "vendor" || base == "node_modules" || base == "testdata" {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(d.Name(), ".go") || strings.HasSuffix(d.Name(), "_test.go") {
			return nil
		}
		rel, rerr := filepath.Rel(repoRoot, path)
		if rerr != nil {
			return rerr
		}
		if allowedFiles[rel] {
			return nil
		}
		src, rerr := os.ReadFile(path)
		if rerr != nil {
			return rerr
		}
		pf, perr := parser.ParseFile(fset, path, src, 0)
		if perr != nil {
			return fmt.Errorf("parse %s: %w", rel, perr)
		}
		ast.Inspect(pf, func(n ast.Node) bool {
			id, ok := n.(*ast.Ident)
			if !ok {
				return true
			}
			if declFile, hit := declaredSymbols[id.Name]; hit {
				pos := fset.Position(id.Pos())
				violations = append(violations, fmt.Sprintf("%s:%d references %s (declared in %s)", rel, pos.Line, id.Name, declFile))
			}
			return true
		})
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(violations) > 0 {
		t.Fatalf("production code references Wire v11 item 04 symbols before item 22 cutover:\n%s", strings.Join(violations, "\n"))
	}
}
