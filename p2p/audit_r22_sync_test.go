package p2p

import (
	"io"
	"net"
	"strconv"
	"testing"
	"time"

	ncrypto "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/internal/testfixtures"
	"github.com/noegesis/noegesis/ledger"
	"github.com/noegesis/noegesis/protocol"
)

// 限速代理：server -> client 方向按 bps 字节/秒转发；0 表示不限速。
func r22Proxy(t *testing.T, dst string, bps int) (string, *int) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	conns := new(int)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			*conns++
			s, err := net.Dial("tcp", dst)
			if err != nil {
				c.Close()
				continue
			}
			_ = s.(*net.TCPConn).SetReadBuffer(64 << 10)
			go func() { io.Copy(s, c); s.Close(); c.Close() }()
			go func() {
				defer s.Close()
				defer c.Close()
				buf := make([]byte, 16<<10)
				for {
					n, err := s.Read(buf)
					if n > 0 {
						if _, e := c.Write(buf[:n]); e != nil {
							return
						}
						if bps > 0 {
							time.Sleep(time.Duration(n) * time.Second / time.Duration(bps))
						}
					}
					if err != nil {
						return
					}
				}
			}()
		}
	}()
	return ln.Addr().String(), conns
}

// 默认设置下，新节点必须同步完整段静态历史：
// 一页区块超过发送队列上限时不得停在半路；20 Mbit/s 的诚实慢节点不得被断开。
func TestAuditR22_FreshSyncCompletes(t *testing.T) {
	t.Run("PageLargerThanSendQueue", func(t *testing.T) { r22FreshSync(t, 150, 110, 0, 40) })
	t.Run("HonestSlowLink", func(t *testing.T) { r22FreshSync(t, 127, 125, 2_500_000, 90) })
}

func r22FreshSync(t *testing.T, nb, ntx, bps, secs int) {
	prop, recv := p2pSecKey(t, "r22-prop"), p2pSecKey(t, "r22-recv")
	ns := (ntx + 63) / 64
	alloc := map[ncrypto.Address]uint64{}
	var kps []*ncrypto.KeyPair
	for i := 0; i < ns; i++ {
		kp := p2pSecKey(t, "r22-s"+strconv.Itoa(i))
		kps = append(kps, kp)
		alloc[kp.Address] = 100_000_000_000
	}
	mk := func() *ledger.Chain {
		a := map[ncrypto.Address]uint64{}
		for k, v := range alloc {
			a[k] = v
		}
		c, err := ledger.NewChain(ledger.DefaultTestnetSchedule(), protocol.DefaultEdgePolicy().WithPhaseDurations(protocol.TestnetPhaseDurations()), prop, a, testfixtures.NewBigramBrain())
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	src := mk()
	nonces := make([]uint64, ns)
	ts := src.Tip().Header.TimestampUnix
	total := 0
	for h := 0; h < nb; h++ {
		for i := 0; i < ntx; i++ {
			k := i % ns
			tx, err := ledger.NewTransferTx(kps[k], recv.Address, 1, ledger.DefaultMinMempoolFeeNoets, nonces[k])
			if err != nil {
				t.Fatal(err)
			}
			nonces[k]++
			if err := src.SubmitTx(tx); err != nil {
				t.Fatal(err)
			}
		}
		ts += 10
		b, err := src.ProduceBlock(prop, ts)
		if err != nil {
			t.Fatal(err)
		}
		if wb, err := toWireBlock(b); err == nil {
			var w r22Count
			_ = writeFrame(&w, MsgBlock, wb)
			total += int(w)
		}
	}
	server, client := NewPeerNode("r22-server", src), NewPeerNode("r22-client", mk())
	for _, p := range []*PeerNode{server, client} {
		p.DisableAutoTimers, p.DisablePBTSClock = true, true
		if err := p.Start("127.0.0.1:0"); err != nil {
			t.Fatal(err)
		}
		defer p.Close()
	}
	addr, conns := r22Proxy(t, server.Addr(), bps)
	if err := client.Connect(addr); err != nil {
		t.Fatal(err)
	}
	t.Logf("历史 %d 块，共 %d MiB，限速 %d B/s", nb, total>>20, bps)
	start := time.Now()
	last, lastAt, drop := uint64(0), time.Duration(0), time.Duration(0)
	for time.Since(start) < time.Duration(secs)*time.Second {
		time.Sleep(50 * time.Millisecond)
		if h := client.Height(); h != last {
			last, lastAt = h, time.Since(start)
		}
		if drop == 0 && client.PeerCount() == 0 {
			drop = time.Since(start)
		}
		if last == uint64(nb) {
			break
		}
	}
	t.Logf("结果：高度 %d/%d，最后一次前进在 %v；首次断连 %v；代理连接数 %d；封禁 server=%d client=%d",
		last, nb, lastAt.Round(time.Millisecond), drop.Round(time.Millisecond), *conns, server.BannedCount(), client.BannedCount())
	if last != uint64(nb) {
		t.Fatal("同步没有完成")
	}
}

type r22Count int

func (z *r22Count) Write(b []byte) (int, error) { *z += r22Count(len(b)); return len(b), nil }
