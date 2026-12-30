package examtrial

import (
	"crypto/sha256"
	"fmt"
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"

	nc "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/protocol"
)

func trialSeed(t *testing.T, offset int) nc.Hash {
	t.Helper()
	w := schedule()
	w.epoch += uint64(offset)
	w.dataBlock = sha256.Sum256(be64(w.epoch))
	members, c, r := transcript()
	for j := range r {
		c[j].epoch = w.epoch
		r[j].epoch = w.epoch
		r[j].secret = sha256.Sum256(append(be64(w.epoch), byte(j)))
		c[j].digest = commitmentHash(w.epoch, c[j].sender, r[j].secret)
	}
	b, err := w.beacon(members, c, r)
	if err != nil {
		t.Fatal(err)
	}
	return b.seed
}

func checkVolume(t *testing.T, p paper) int {
	t.Helper()
	var volumes [families]int
	total, width := 0, 0
	for _, q := range p.items {
		if q.answer == "" || q.prompt == "" {
			t.Fatal("empty item")
		}
		width = max(width, len(q.answer))
		total += len(q.answer)
		volumes[q.family] += len(q.answer)
	}
	target := int(protocol.DefaultExamOracleParams().TargetL2AnswerBytes)
	if total < target || total-len(p.items[len(p.items)-1].answer) >= target || volumes != p.volume || slices.Max(volumes[:])-slices.Min(volumes[:]) > width {
		t.Fatal("truncated, oversampled or unbalanced", total, volumes, width)
	}
	return total
}

func TestTrialLevelsReplay(t *testing.T) {
	b, err := schedule().beacon(transcript())
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.New()
	emit := os.Getenv("NOEGESIS_L2_VECTORS") == "1"
	for level := range uint32(maxLevel + 1) {
		var l levels
		for f := range l {
			l[f] = level
		}
		p, h, err := generate(b.seed, l, history{})
		if err != nil {
			t.Fatal(err)
		}
		again, h2, err := generate(b.seed, l, history{})
		if err != nil || !reflect.DeepEqual(p, again) || !reflect.DeepEqual(h, h2) || len(h[0]) != len(p.items) {
			t.Fatal("replay or duplicate", level)
		}
		for _, q := range p.items {
			line := fmt.Sprintf("%d\t%d\t%s\t%s", level, q.family, q.prompt, q.answer)
			fmt.Fprintln(digest, line)
			if emit {
				t.Log("VECTOR\t" + line)
			}
		}
		t.Logf("level=%d items=%d bytes=%d volumes=%v", level, len(p.items), checkVolume(t, p), p.volume)
	}
	if fmt.Sprintf("%x", digest.Sum(nil)) != "96472a19674ad08a12a759011e5bfd82b0c8df72d5c1cdcd98c37dfe2085ddf1" {
		t.Fatalf("offline vector drift %x", digest.Sum(nil))
	}
	t.Logf("vectors_sha256=%x", digest.Sum(nil))
}

// Separate raw-prompt and canonical-key audit. Do not trust the generator's
// own membership check when measuring repeats.
func TestTrialExposure(t *testing.T) {
	rounds := historySize + 2
	if os.Getenv("NOEGESIS_L2_SURVEY") == "1" {
		rounds = historySize + 100
	}
	var h history
	var last [historySize]map[string]bool
	var keys [historySize]map[nc.Hash]bool
	var volumes [families]int
	items, answers, retries, spread := 0, 0, 0, 0
	for i := 0; i < rounds; i++ {
		p, next, err := generate(trialSeed(t, i), levels{}, h)
		if err != nil {
			t.Fatal(i, err)
		}
		total := checkVolume(t, p)
		prompts := make(map[string]bool)
		ids := make(map[nc.Hash]bool)
		for _, q := range p.items {
			if prompts[q.prompt] || ids[q.key] {
				t.Fatal("within paper repeat", i, q.prompt)
			}
			for j := range last {
				if last[j][q.prompt] || keys[j][q.key] {
					t.Fatal("window repeat", i, j, q.prompt)
				}
			}
			prompts[q.prompt], ids[q.key] = true, true
		}
		last[i%historySize], keys[i%historySize] = prompts, ids
		h = next
		if i >= historySize {
			items += len(p.items)
			answers += total
			retries += p.retries
			spread = max(spread, slices.Max(p.volume[:])-slices.Min(p.volume[:]))
			for f, v := range p.volume {
				volumes[f] += v
			}
		}
	}
	t.Logf("warmup=%d rounds=%d items=%d answers=%d retries=%d within=0 previous8=0 spread_max=%d volumes=%v", historySize, rounds-historySize, items, answers, retries, spread, volumes)
}

// This is a regression probe on a fixed corpus, not a score threshold:
// copying a bit (or its inverse) must no longer solve most of a paper.
func TestTrialCopyShortcut(t *testing.T) {
	var hits [3]int
	n := 0
	for _, q := range fixedTrial(t).items {
		switch q.family {
		case boolean:
			words := strings.Fields(q.prompt)
			for j, operand := range []string{words[1], words[3], strings.TrimSuffix(words[5], ";")} {
				if len(operand) != len(q.answer) {
					t.Fatal("width drift")
				}
				for i := range operand {
					if operand[i] == q.answer[i] {
						hits[j]++
					}
				}
			}
			n += len(q.answer)
		case sorting:
			if len(q.answer) != 10 || strings.Trim(q.answer, "0123456789") != "" {
				t.Fatal("predictable separator scored")
			}
		}
	}
	for _, k := range hits {
		if n == 0 || max(k, n-k)*10 > 6*n {
			t.Fatal("copy shortcut", hits, n)
		}
	}
	t.Logf("copy_hits=%v bits=%d", hits, n)
}
