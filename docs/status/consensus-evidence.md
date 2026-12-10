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
  - 收紧标准库白名单：彻底移除 `runtime`（禁 `NumCPU` 等全部导出）；`sync` 仅放行 `Mutex/RWMutex/Once`（禁 `sync.Map`/`sync.WaitGroup`）；共识包禁 `go`、`select`、`chan`；`fmt` 禁 `%p`、`%#v`、指针/`chan`/`func`/非 `error` 接口（含 `any`/`[]any`/`args...`）、函数值逃逸与动态格式串；`crypto/` 移除 `crypto/rand`；禁 `json.NewDecoder` 及经接口调 `Decode/Unmarshal` 解码到 `any`。
  - 共识包全面禁止直接 `for ... range <map>`（仅放行自然序 `crypto.SortedKeys` / `SortedAddressKeys` / `SortedHashKeys`）。
  - 不变量 #5：状态字段不导出 + 全部导出 getter（`Validators`/`BootstrapValidators`/`StakedValidators`/`Tip`/`BlockAt`/`BlocksSnapshot`/`MempoolSnapshot`/`EpochHistorySnapshot`/`ActiveEpochBaseline*`/`ActiveEpoch*Exam`/`Summary` 等）返回深拷贝，移除 `Chain.DAStore()`。
- **对抗测试**：`TestA4ConsensusInvariantsASTGate`、`TestA4AdversarialInvariantGateRejectsAllNineAuditBypasses`、`TestStatusTableAllowedValues`、`node/security_test.go` `TestP0_6_MutatingChainGetterReturnsDoesNotMutateChainState`。
- **残余待验收**：等待架构师对 `e872126` 复验确认。

## 2. BFT（状态：`部分`，待架构验收）

- **关键提交**：Phase A5（Wire v8 + Tendermint Alg.1）、`5768855`、`88a5374`、`b09d857`、`66e8eff`；**Round-5 P0**：`d179115`（SPEC-003 §3.6/§4.5 先行）、`af94623`（P0 #4）、`e39bc28`（P0 #2）、`5ffca5b`（P0 #1）、`1931a02`（P0 #3）
- **已落地机制**：
  - Wire `v8` 按 Tendermint 2018（`arXiv:1807.04938v3` Algorithm 1）实现两阶段锁定/POL 解锁、`f+1` 跳轮、PBTS 窗口检查、`QC` 不入 `BlockHash`、全字段签名绑定 `GenesisHash`。
  - **Round-5 Spec-First（`d179115`）**：补齐 `SPEC-003 §3.6 & §4.5`（CometBFT WRR 替代 `prevHash` 抽签、`H+2` 验证者集合切换、WAL 块本体重放、`PeerState` 增量 vote gossip、CometBFT 证据池与 `wtxid` 拒绝缓存）。
  - **Round-5 P0 #1（`5ffca5b`）**：WAL 持久化完整 `lockedValue`/`validValue`/`validPOL` 规范编码块本体（`PersistLockAndValid`）；重启恢复块与 POL 供直接提交或跳过 PBTS 重提；附 `TestAuditR5AllRestartAfterLockMustNotHalt`（`f+1` 锁定后全员重启、时钟前进 `+30s` 仍完成该高度）。
  - **Round-5 P0 #2（`e39bc28`）**：`CheckTxMempoolEligibility` 校验 `TxEquivocationEvidence` 签名与 `ValidatorSetAtHeight[h]`、`mempoolIndex.evidenceKeys` 按 `(offender, height)` 去重、块级上限 `MaxBlockEvidenceCount=16`/`MaxBlockEvidenceBytes=256KiB`、证据有效期按高度严格 `< EpochDuration`（修差一）；附 `TestP0_2_CometBFTEvidencePoolAdversarial`。
  - **Round-5 P0 #3（`1931a02`）**：`peerConn` 维护按高度重置的 `PeerState`（`knownVotes`）仅向对端发送缺失投票，`processBFTVote` 在 ML-DSA-65 验签前按 `(h,r,type,validator)` 去重（不同 `BlockHash` 仍验签以抓双签），错签投票扣分封禁；附 `TestP0_3_PeerStateSelectiveVoteGossipPreVerifyDedupAndBadSigPenalty`。
  - **Round-5 P0 #4（`af94623`）**：验证者集合变更按 CometBFT 延迟至 `H+2` 生效（`nextValidators` 入 `StateRoot` 标签 `0x04`），`rescaleAndCenter` 改为欧几里得除法 `big.Int.Div`；附 `TestP0_4_SelfStakeCannotHijackNextHeightProposerAndEuclideanCenter`。
- **残余待验收**：等待架构师对 Round-5 P0 提交 `d179115`..`1931a02` 复验确认。

## 3. mempool / p2p 抗 DoS（状态：`部分`，待架构验收）

- **关键提交**：`0c90430`、`44f41bb`、`e213931`（R4 P0 #4）、**`0a9f4ac`（Round-5 P0 #5）**
- **已落地机制**：
  - 原子 `ApplyBlock`（克隆+交换）、Hello 前门禁、`GetBlocks` 128 块上限、范围先检、IPv6 `/64` 聚合限流、wire 模糊测试。
  - **R4 P0 #4（`e213931`）**：`ledger/mempool.go` 重写为增量索引 `mempoolIndex`（缓存每笔交易 ID/大小/最大花费），入池与出块后按同账户全池累计花费校验余额（`list.Filter` 语义）、出块后 nonce 缺口后 pending 降级至 queued（`demoteUnexecutables` 语义）、满池驱逐排除提交者本人、queued RBF 保留原 `queuedAtHeight` TTL；`p2p/peer.go` 新增有界 `rejectedTxLRU`、按 peer `MsgTx` 令牌桶限速、`ncrypto.ErrInvalidPublicKey` 计为客观无效扣分/封禁。
  - **Round-5 P0 #5（`0a9f4ac`）**：`rejectedTxLRU` 改为按完整 `MsgTx` 线上字节哈希 `wtxid = DomainHash("noegesis/v0/wtxid", payload)` 做键，命中缓存时静默丢弃且 **0 扣分**，彻底阻断换公钥投毒屏蔽真交易并保护诚实转发者。
- **对抗测试**：`TestP0_4_ZombieTxCumulativeBalanceDemotionAndQueuedRBFTTL`、`TestP0_4_NoSelfEvictionOnFullPool`、`TestP0_4_FullPool4096SingleSubmitUnder1ms`、`TestP0_4RejectedTxLRURateLimitAndInvalidPubKeyPenalty`、`TestP0_5_WtxidRejectCacheBlocksPubkeyPoisoningAndProtectsHonestRelayer`。
- **残余待验收**：等待架构师对 Round-5 P0 #5 `0a9f4ac` 复验确认。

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
