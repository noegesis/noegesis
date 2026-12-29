package ledger

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"slices"

	ncrypto "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/protocol"
)

// StateRootInputV11 is a read-only view of the validated post-block state.
// Bonding owns the supply, policy and staking state. Committee supplies V_{H+1}
// and V_{H+2}. Both are required. Empty tries and maps can be nil.
type StateRootInputV11 struct {
	GenesisDocHash        ncrypto.Hash
	BaselineArchHash      ncrypto.Hash
	BaselineWeightRoot    ncrypto.Hash
	Nonces                *ncrypto.Trie32[uint64]
	FreeSlotBanUntilEpoch map[ncrypto.Address]uint64
	Bonding               *BondingStateV11
	Committee             *CommitteeStateV11
}

// ComputeStateRootV11 implements SPEC-003 §3.8.3 for every height, including
// genesis. It is test-only until the Wire v11 cutover (plan item 22).
func ComputeStateRootV11(s StateRootInputV11) ncrypto.Hash {
	b := s.Bonding
	// Stream the DomainHash preimage so large account tries do not require a
	// second copy of all account records. The domain separator is a single NUL.
	h := sha256.New()
	h.Write([]byte("noegesis/v1/state-root\x00"))
	buf := make([]byte, 0, 160)
	buf = binary.BigEndian.AppendUint64(buf, b.Ledger.TotalGenesis())
	buf = binary.BigEndian.AppendUint64(buf, b.Ledger.TotalMinted())
	buf = binary.BigEndian.AppendUint64(buf, b.Ledger.TotalBurned())
	buf = append(buf, s.GenesisDocHash[:]...)
	policy := protocol.PolicyHashV3(b.Policy, b.SunsetParams)
	buf = append(buf, policy[:]...)
	buf = append(buf, s.BaselineArchHash[:]...)
	buf = append(buf, s.BaselineWeightRoot[:]...)
	buf = binary.BigEndian.AppendUint32(buf, s.accountCount())
	h.Write(buf)
	s.writeAccounts(func(record []byte) { h.Write(record) })

	buf = binary.BigEndian.AppendUint64(buf[:0], b.InitialBootstrapWeight)
	buf = binary.BigEndian.AppendUint64(buf, b.TotalBootstrapBurned)
	if b.BootstrapSunsetCompleted {
		buf = append(buf, 1)
	} else {
		buf = append(buf, 0)
	}
	buf = binary.BigEndian.AppendUint64(buf, b.BootstrapSunsetEpoch)
	buf = binary.BigEndian.AppendUint32(buf, b.BootstrapDecayStep)
	buf = appendAddressValuesV11(buf, b.BootstrapInitialStakes)
	buf = appendAddressValuesV11(buf, b.BootstrapValidatorStakes)
	buf = binary.BigEndian.AppendUint32(buf, uint32(len(b.BootstrapUnbondingQueue)))
	for _, entry := range b.BootstrapUnbondingQueue {
		buf = appendUnbondingV11(buf, entry.Validator, entry.Amount, entry.UnlockHeight)
	}
	buf = appendAddressValuesV11(buf, b.ValidatorStakes)
	buf = binary.BigEndian.AppendUint32(buf, uint32(len(b.UnbondingQueue)))
	for _, entry := range b.UnbondingQueue {
		buf = appendUnbondingV11(buf, entry.Validator, entry.Amount, entry.UnlockHeight)
	}
	h.Write(buf)

	// canonicalKey already encodes Offender || be64(Height), including the
	// height tie-break when one offender has multiple recorded offenses.
	buf = binary.BigEndian.AppendUint32(buf[:0], uint32(len(b.SlashedEquivocations)))
	for _, key := range ncrypto.SortedKeys(b.SlashedEquivocations) {
		buf = append(buf, key...)
	}
	buf = binary.BigEndian.AppendUint32(buf, uint32(len(b.TombstonedValidators)))
	for _, addr := range ncrypto.SortedAddressKeys(b.TombstonedValidators) {
		buf = append(buf, addr[:]...)
	}
	buf = binary.BigEndian.AppendUint32(buf, uint32(len(b.ValidatorSigningInfo)))
	for _, addr := range ncrypto.SortedAddressKeys(b.ValidatorSigningInfo) {
		info := b.ValidatorSigningInfo[addr]
		buf = append(buf, addr[:]...)
		buf = binary.BigEndian.AppendUint64(buf, info.ObservedBlocks)
		buf = binary.BigEndian.AppendUint64(buf, info.SignedCount)
		buf = binary.BigEndian.AppendUint32(buf, uint32(len(info.WindowBitmap)))
		buf = append(buf, info.WindowBitmap...)
	}
	buf = appendAddressValuesV11(buf, s.FreeSlotBanUntilEpoch)
	buf = appendCommitteeV11(buf, s.Committee.Validators)
	buf = appendCommitteeV11(buf, s.Committee.NextValidators)
	h.Write(buf)
	var root ncrypto.Hash
	h.Sum(root[:0])
	return root
}

// A spent account can retain only its nonce. Count the union of the two tries
// once, before streaming the ordered records, without consuming dirty markers.
func (s StateRootInputV11) accountCount() uint32 {
	count := s.Nonces.Len()
	accounts := s.Bonding.Ledger.IterSorted()
	for accounts.Next() {
		if _, present := s.Nonces.Get(accounts.Key()); !present {
			count++
		}
	}
	return uint32(count)
}

func (s StateRootInputV11) writeAccounts(write func([]byte)) {
	accounts := s.Bonding.Ledger.IterSorted()
	nonces := s.Nonces.Iter()
	hasAccount, hasNonce := accounts.Next(), nonces.Next()
	var record [56]byte
	for hasAccount || hasNonce {
		var addr ncrypto.Address
		var account protocol.LedgerAccount
		var nonce uint64
		order := 0
		switch {
		case !hasAccount:
			order = 1
		case !hasNonce:
			order = -1
		default:
			ak, nk := accounts.Key(), nonces.Key()
			order = bytes.Compare(ak[:], nk[:])
		}
		if order <= 0 {
			addr, account = accounts.Key(), accounts.Value()
			hasAccount = accounts.Next()
		}
		if order >= 0 {
			addr, nonce = nonces.Key(), nonces.Value()
			hasNonce = nonces.Next()
		}
		copy(record[:32], addr[:])
		binary.BigEndian.PutUint64(record[32:40], account.Balance)
		binary.BigEndian.PutUint64(record[40:48], account.LockedBond)
		binary.BigEndian.PutUint64(record[48:], nonce)
		write(record[:])
	}
}

func appendAddressValuesV11(buf []byte, values map[ncrypto.Address]uint64) []byte {
	buf = binary.BigEndian.AppendUint32(buf, uint32(len(values)))
	for _, addr := range ncrypto.SortedAddressKeys(values) {
		buf = append(buf, addr[:]...)
		buf = binary.BigEndian.AppendUint64(buf, values[addr])
	}
	return buf
}

func appendUnbondingV11(buf []byte, addr ncrypto.Address, amount, unlockHeight uint64) []byte {
	buf = append(buf, addr[:]...)
	buf = binary.BigEndian.AppendUint64(buf, amount)
	return binary.BigEndian.AppendUint64(buf, unlockHeight)
}

func appendCommitteeV11(buf []byte, set *ValidatorSet) []byte {
	if set == nil {
		return binary.BigEndian.AppendUint32(buf, 0)
	}
	// ValidatorSet is normally canonical already. Sort a copy so hashing
	// never depends on the input order or changes the caller's proposer index.
	members := slices.Clone(set.Validators)
	slices.SortFunc(members, func(a, b Validator) int {
		return bytes.Compare(a.Address[:], b.Address[:])
	})
	buf = binary.BigEndian.AppendUint32(buf, uint32(len(members)))
	for _, v := range members {
		buf = append(buf, v.Address[:]...)
		buf = binary.BigEndian.AppendUint64(buf, v.VotingPower)
		buf = binary.BigEndian.AppendUint64(buf, uint64(v.ProposerPriority))
	}
	return buf
}
