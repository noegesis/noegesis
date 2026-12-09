# Phase A 共识与工程验收详细证据归档

> 本文件保存 [`docs/ARCHITECTURE-DIRECTION.md`](../ARCHITECTURE-DIRECTION.md) §5 状态表中核心高密项的逐条提交记录、对抗测试清单与残余缺口明细，避免 §5 表格单元格过长影响速览。

---

## 1. 共识不变量 AST 门禁（状态：`部分`，待架构验收）

- **最新提交**：`e872126`（Architect P0 #6）
- **已落地机制**（`ledger/invariants_test.go`）：
  - 按 `GOOS={linux,darwin,windows}` 分别计算 `ledger/`、`protocol/`、`evalvm/` 传递依赖闭包，默认拒绝标准库导入白名单、零外部 Go 依赖、零 `.s`/`.c`/`cgo`。
  - 禁止共识包出现 `//go:build` / `// +build`、`//go:linkname`、`//go:cgo_*`。
  - 禁止共识包导出包级 `var`（全部哨兵错误改为不可变 `crypto.SentinelError` 常量，`evalvm.TierEdge/TierDesktop/TierFlagship` 改为返回值函数）。
  - `p2p/bft_*.go` 豁免严格按 `package+receiver+funcName` 匹配，并新增类型解析同包调用图扫描（审计全部 16 个被 `bft_*.go` 可达的 `p2p` 同包 helper）。
  - 收紧标准库白名单：`runtime` 仅放行 `NumCPU`；`sync` 仅放行 `Mutex/RWMutex/Once`（禁 `sync.Map`/`sync.WaitGroup`）；共识包禁 `go` 语句；`crypto/` 移除 `crypto/rand`；禁 `json.NewDecoder` 及经接口调 `Decode/Unmarshal` 解码到 `any`。
  - 共识包全面禁止直接 `for ... range <map>`（仅放行 `crypto.SortedKeys` / `crypto.SortedKeysFunc`）。
  - 不变量 #5：状态字段不导出 + 全部导出 getter（`Validators`/`BootstrapValidators`/`StakedValidators`/`Tip`/`BlockAt`/`BlocksSnapshot`/`MempoolSnapshot`/`EpochHistorySnapshot`/`ActiveEpochBaseline*`/`ActiveEpoch*Exam`/`Summary` 等）返回深拷贝，移除 `Chain.DAStore()`。
- **对抗测试**：`TestA4ConsensusInvariantsASTGate`、`TestA4AdversarialInvariantGateRejectsAllNineAuditBypasses`、`TestStatusTableAllowedValues`、`node/security_test.go` `TestP0_6_MutatingChainGetterReturnsDoesNotMutateChainState`。
- **残余待验收**：等待架构师对 `e872126` 复验确认。

## 2. BFT（状态：`部分`，待架构验收）

- **关键提交**：Phase A5（Wire v8 + Tendermint Alg.1）、`5768855`（P0 #3）、`88a5374`（P0 #2）、`b09d857` + `66e8eff`（P0 #1）
- **已落地机制**：
  - Wire `v8` 按 Tendermint 2018（`arXiv:1807.04938v3` Algorithm 1）实现两阶段锁定/POL 解锁、`f+1` 跳轮、PBTS 窗口检查、`QC` 不入 `BlockHash`、全字段签名绑定 `GenesisHash`。
  - **P0 #1（`b09d857`、`66e8eff`）**：CometBFT 风格 WAL 重放恢复 `(height, round, step, lock)` 与周期性投票 gossip；附 `TestP0_1_AllValidatorsRestartAfterH1R2RecoversAndProducesBlocks`、`TestP0_1_QuorumMinorityFPlusOneRestartRecovers`。
  - **P0 #2（`88a5374`）**：跨高度持久化且进入 `BlockHeader.StateRoot`（标签 `0x03`）的 CometBFT `ProposerPriority` 加权轮转（与 `prevHash`/时间戳/交易集无关）；附 `TestP0_2_ProposerSelectionIndependentOfBlockContent`。
  - **P0 #3（`5768855`）**：设 `DefaultMinPeerVersion = 8` 拒绝 v7 握手；收到同 `(Height, Round, VoteType)` 冲突票时自动构造、入池并广播免手续费 `TxEquivocationEvidence`；附 `p2p/p0_3_wire_v8_equivocation_test.go`。
- **残余待验收**：等待架构师对 `5768855`/`88a5374`/`b09d857`/`66e8eff` 复验确认。

## 3. mempool / p2p 抗 DoS（状态：`部分`，待架构验收）

- **关键提交**：`0c90430`、`44f41bb`、`e213931`（P0 #4）
- **已落地机制**：
  - 原子 `ApplyBlock`（克隆+交换）、Hello 前门禁、`GetBlocks` 128 块上限、范围先检、IPv6 `/64` 聚合限流、wire 模糊测试。
  - **P0 #4（`e213931`）**：`ledger/mempool.go` 重写为增量索引 `mempoolIndex`（缓存每笔交易 ID/大小/最大花费），入池与出块后按同账户全池累计花费校验余额（`list.Filter` 语义）、出块后 nonce 缺口后 pending 降级至 queued（`demoteUnexecutables` 语义）、满池驱逐排除提交者本人、queued RBF 保留原 `queuedAtHeight` TTL；`p2p/peer.go` 新增有界 `rejectedTxLRU`、按 peer `MsgTx` 令牌桶限速、`ncrypto.ErrInvalidPublicKey` 计为客观无效扣分/封禁。
- **对抗测试**：`TestP0_4_ZombieTxCumulativeBalanceDemotionAndQueuedRBFTTL`、`TestP0_4_NoSelfEvictionOnFullPool`、`TestP0_4_FullPool4096SingleSubmitUnder1ms`（4096 满池单次提交 ~0.2ms）、`TestP0_4RejectedTxLRURateLimitAndInvalidPubKeyPenalty`。
- **残余待验收**：等待架构师对 `e213931` 复验确认。

## 4. Layer 1 考卷去中心化一致（状态：`部分`）

- **关键提交**：Phase A2（区块体 `BlockExamPayload`）、P0 #3（删除 `CanonicalRealityCorpus`）、`18291c2`（P0 #5）
- **已落地机制**：`node/node.go` 在 `NewDevnetNodeWithConfig` 启动期即拒绝未配 `-reality-feeds` 的 `testnet`/`mainnet` 验证者（返回 `ErrRealityFeedsRequired`），附 `TestP0_5_ValidatorRefusesStartupWithoutRealityFeeds`；两份本地演示 Compose 切换为 `-network devnet`。
- **已知缺口（Phase B `SPEC-004` 根治）**：仍由 proposer 本地拉取与判定，单个 proposer 仍可用空考卷（nil `ExamPayload`）否决整个纪元铸币，且素材时间戳与来源真实性未入共识。

## 5. ΔL 统计显著性与 SPEC-005 参数（状态：`部分`）

- **已落地**：`evalvm` 4096 B 分批输出 + `protocol/monetary.go` 128 位批均值检验与对数相对奖励；`protocol.PolicyForNetwork` 统一策略源，`NichePolicy.PolicyHash()` 入 `GenesisHash`、`genesis.json` 与 `MsgHello`。
- **已知缺口（待 P1 #10 关闭）**：`devnet`/`testnet` 仍跑过渡参数 `InterimDevnetDesktopPolicy`（`64 B × 16`）；`SignificanceMinBatches=0` 未在 `Validate` 禁用；`ComputeEpochReward` 仍读全局 `RMinQ16/RUnitQ16` 与按 TierID 硬编码的 λ；`MaxFreeEntrySlots`/`SlashBurnBps`/冷却期/阶段时长/`ParamSetHash` 未全量入 `PolicyHash` 且无 golden；L 域拆分误差上界待改相对 `U_t` 的 `2⁻¹⁶`。

## 6. HTTP 无托管签名（不变量 #8，状态：`已实现+有测试`）

- **关键提交**：`b246d45`、`7531013`、`554a2dc`（架构验收 `797cc82` 认可）
- **证据**：23 条路由零收种子/节点代签端点（已删 8 条代签路由与 `n.Accounts` 私钥），全局中间件强制非通配 CORS、跨域 POST 403、非 `application/json` 415、DNS rebinding 防护，`Dockerfile` 默认仅绑 `127.0.0.1`；`/api/brain/provenance` 不再用共识/节点密钥签名。
