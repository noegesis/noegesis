# Phase A 共识与工程验收详细证据归档

> 本文件保存 [`docs/ARCHITECTURE-DIRECTION.md`](../ARCHITECTURE-DIRECTION.md) §5 状态表中核心高密项的逐条提交记录、对抗测试清单、验收状态与复现命令，避免 §5 表格单元格过长影响速览。  
> **当前基线**：最近架构验收 `8efcd69`（Round-10，2026-12-10）；当前线协议版本：`Wire v10`（`p2p/wire.go` `CurrentProtocolVersion = 10`、`DefaultMinPeerVersion = 10`）。  
> 本文件的所有 `Test*` 测试名、7 位提交哈希与 `Wire v10` 声明均由 CI 门禁 `TestStatusTableEvidenceFreshness` 自动校验，过期即阻断合入。

---

## 1. 共识不变量 AST 门禁（状态：`部分`）

- **关键提交**：`e872126`（P0 #6）、`635c431`（Round-7 P1 #11 / Round-5 #8 门禁收窄）、`82b629d`（5 平台逐块 `StateRoot` 重放 CI 主防线）、`3e7ffbc`（Round-8 P1 #8 拆分独立 `replay` 矩阵与 AST 收紧）、`99ded07`（Round-9 P1 #5 真实执行点计数与 `fmt`/`p2p` 门禁收紧）
- **已落地机制**（`ledger/invariants_test.go`）：
  - 按 `GOOS={linux,darwin,windows}` 分别计算 `ledger/`、`protocol/`、`evalvm/` 传递依赖闭包，默认拒绝标准库导入白名单、零外部 Go 依赖、零 `.s`/`.c`/`cgo`。
  - 禁止共识包出现 `//go:build` / `// +build`、GOOS/GOARCH 文件名后缀、`//go:linkname`、`//go:cgo_*`。
  - 禁止共识包导出包级 `var` 及任意函数类型包级 `var`（含未导出；全部哨兵错误改为不可变 `crypto.SentinelError` 常量，`evalvm.TierEdge/TierDesktop/TierFlagship` 改为返回值函数）。
  - `p2p/bft_*.go` 豁免严格按 `package+receiver+funcName` 匹配，并做类型解析同包调用图扫描（含函数值引用，审计全部由 `bft_*.go` 可达的 `p2p` 同包 helper）。
  - 收紧标准库白名单：彻底移除 `runtime`（禁 `NumCPU` 等全部导出）；`sync` 仅放行 `Mutex/RWMutex/Once`（`WaitGroup` 收窄至 `startBFTVoteGossipLoop`）；共识包禁 `go`、`select`、`chan`；`fmt` 禁 `%p`、`%#v`、指针/`chan`/`func`/非 `error` 接口（含 `any`/`[]any`/`args...`）、函数值逃逸与动态格式串；`crypto/` 移除 `crypto/rand`；禁 `json.NewDecoder` 及经接口调 `Decode/Unmarshal` 解码到 `any`。
  - 共识包全面禁止直接 `for ... range <map>`（含泛型 map 约束），删除 `crypto.SortedKeysFunc`（仅放行自然序 `crypto.SortedKeys` / `SortedAddressKeys` / `SortedHashKeys`）。
  - 不变量 #5：状态字段不导出 + 全部导出 getter 返回深拷贝，移除 `Chain.DAStore()`；5 平台确定性重放 CI（`replay` + `compare-state-roots`）作为主防线。
- **对抗测试**：`TestA4ConsensusInvariantsASTGate`、`TestA4AdversarialInvariantGateRejectsAllNineAuditBypasses`、`TestStatusTableAllowedValues`、`TestStatusTableEvidenceFreshness`、`TestGlossaryAndTerminologyDiscipline`、`TestP0_6_MutatingChainGetterReturnsDoesNotMutateChainState`、`TestR9_P1_5_WorkCounterMutationGuardFailsOnExtraVerifyOrIDRecompute`。
- **验收状态**：
  - **已验收**：`e872126` 经 `1e032bc` 验收；`82b629d` 经 `1f52e59` 验收；`3e7ffbc`/`99ded07`（PR #40）经 `8efcd69`（Round-10）验收通过并已合入 `main`。
  - **仍待验收**：Round-10 P2 #8 后续加固（`fmt` 泛型 `TypeParam` 与 `error`/`Stringer` 动词限制，见开放 PR #51）。
- **复现命令**：
  ```bash
  go test -count=1 ./ledger -run 'TestA4ConsensusInvariantsASTGate|TestA4AdversarialInvariantGateRejectsAllNineAuditBypasses|TestStatusTableAllowedValues|TestStatusTableEvidenceFreshness|TestGlossaryAndTerminologyDiscipline|TestR9_P1_5_WorkCounterMutationGuardFailsOnExtraVerifyOrIDRecompute' && go test -count=1 ./node -run 'TestP0_6_MutatingChainGetterReturnsDoesNotMutateChainState'
  ```

## 2. BFT（状态：`部分`）

- **当前协议版本**：`Wire v10`（`p2p/wire.go` `CurrentProtocolVersion = 10`、`DefaultMinPeerVersion = 10`，由 `a523880` 硬切换，握手拒绝 `v9` 及更早节点）。
- **协议版本演进（`v8 → v9 → v10`）**：
  - **`v8`**（Phase A5，`5768855`/`88a5374`/`b09d857`/`66e8eff`）：引入 Tendermint 2018（`arXiv:1807.04938v3` Algorithm 1）两阶段锁定/POL 解锁、`f+1` 跳轮、CometBFT PBTS 提案时效窗口、`QC` 不入 `BlockHash`、全字段投票签名绑定 `GenesisHash`。
  - **`v9`**（`09b29f5` 规范 → `07ea3b9`、`7ad8bfd`、`63464d9`）：删除账户池 `TxEquivocationEvidence`，引入独立 `Block.Evidence`/`BlockHeader.EvidenceHash`/`EvidencePool` 与 `MsgEvidence (0x12)`（90% 销毁 / 10% 归出块人）；块头新增 `TxCount`/`ValidatorsHash`/`NextValidatorsHash` 支持 CometBFT 顺序轻客户端；引入 `MsgNewRoundStep (0x13)` 按高度过滤投票 gossip。
  - **`v10`**（`a523880`）：升级 `PolicyHash` 至 `PolicyVersion = 2`（整数参数改 `be64` 定宽与上限、引导阈值/难度/步长进入 `NichePolicy` 与 `PolicyHash`、`ExamOracleParams` 子窗口交叉校验），硬切 `CurrentProtocolVersion = 10` / `DefaultMinPeerVersion = 10`。
- **关键提交与已落地机制**：
  - **Round-5 Spec-First（`d179115`）**：补齐 `SPEC-003 §3.6 & §4.5`（CometBFT WRR 替代 `prevHash` 抽签、`H+2` 验证者集合切换、WAL 块本体重放、`PeerState` 增量 vote gossip、证据池与 `wtxid` 拒绝缓存）。
  - **Round-5 P0 #1（`5ffca5b`）**：WAL 持久化完整 `lockedValue`/`validValue`/`validPOL` 规范编码块本体（`PersistLockAndValid`）；重启恢复块与 POL 供直接提交或跳过 PBTS 重提；附 `TestAuditR5AllRestartAfterLockMustNotHalt`。
  - **Round-5 P0 #2 & Round-6/7 独立证据池（`e39bc28`、`07ea3b9`、`7ad8bfd`）**：独立 `EvidencePool` 与 `Block.Evidence` 按 `(offender, height)` 去重、每块上限 `MaxBlockEvidenceCount=16`/`MaxBlockEvidenceBytes=256KiB`、证据有效期按高度严格 `< EpochDuration`、`MsgEvidence` 按完整证据哈希验签前去重；附 `TestP0_2_CometBFTEvidencePoolAdversarial`、`TestP0_2_MsgEvidenceExactHashPreVerifyDedupAndObjectivePenalties`。
  - **Round-5 P0 #3 & Round-7 P1 #3（`1931a02`）**：`PeerRoundState` 按对端高度过滤投票发送，验签前去重提前到获取验证者集合之前，错签投票扣分封禁；附 `TestP0_3_PeerStateSelectiveVoteGossipPreVerifyDedupAndBadSigPenalty`、`TestP1_3_LaggingPeerCatchesUpAndReceivesMissedVotes`、`TestP1_3_PreVerifyDedupBeforeValidatorSetAndZeroDeepCopy`、`TestP1_3_AdversarialInvalidAndRegressiveNewRoundStep`。
  - **Round-5 P0 #4 & Round-7 P1 #5（`af94623`）**：验证者集合变更按 CometBFT 延迟至 `H+2` 生效、`rescaleAndCenter` 欧几里得除法、非空委员会与 CometBFT 初始优先级；附 `TestP0_4_SelfStakeCannotHijackNextHeightProposerAndEuclideanCenter`、`TestP1_5_BFTModeRequiresNonEmptyGenesisCommittee`、`TestP1_5_RejectsAnyMutationEmptyingValidatorSetIncludingLastSlashAndUnstake`、`TestP1_5_NewValidatorInitialPriorityUsesCometBFTPreRemovalTotalPower`。
  - **Round-7 P1 #4**：WAL 块体哈希/高度启动期强校验与同块单份去重；附 `TestP1_4_WALRefusesStartupOnCorruptOrMismatchedBlockBody`、`TestP1_4_WALDeduplicatesSameBlockAndPreservesDistinctBlocks`。
- **验收状态**：
  - **已验收**：`5768855`..`66e8eff`、`d179115`..`1931a02`、`07ea3b9`、`7ad8bfd`、`63464d9`、`a523880` 已分别经 `1e032bc`、`83cc94d`、`a03748f`、`1f52e59` 验收（`commitWithQC` 改 `cand.Clone()` 已在 `9d325f6` 验收确认）。
  - **仍待验收**：`8efcd69` 记明的残余阻断（`Disk.AppendBlock` 报错停机、`halted` 生效、缺块拉取与 `LastCommit` 见开放 PR #50；WAL 全量无状态校验与永久锁死见开放 PR #38；创世质押单一模式 / 证据 tombstone / 认证握手规范见开放 PR #35）。
- **复现命令**：
  ```bash
  go test -count=1 ./ledger -run 'TestP0_2_CometBFTEvidencePoolAdversarial|TestP0_4_SelfStakeCannotHijackNextHeightProposerAndEuclideanCenter|TestP1_5_BFTModeRequiresNonEmptyGenesisCommittee|TestP1_5_RejectsAnyMutationEmptyingValidatorSetIncludingLastSlashAndUnstake|TestP1_5_NewValidatorInitialPriorityUsesCometBFTPreRemovalTotalPower' && go test -count=1 ./p2p -run 'TestAuditR5AllRestartAfterLockMustNotHalt|TestP0_3_PeerStateSelectiveVoteGossipPreVerifyDedupAndBadSigPenalty|TestP0_2_MsgEvidenceExactHashPreVerifyDedupAndObjectivePenalties|TestP1_3_LaggingPeerCatchesUpAndReceivesMissedVotes|TestP1_3_PreVerifyDedupBeforeValidatorSetAndZeroDeepCopy|TestP1_3_AdversarialInvalidAndRegressiveNewRoundStep|TestP1_4_WALRefusesStartupOnCorruptOrMismatchedBlockBody|TestP1_4_WALDeduplicatesSameBlockAndPreservesDistinctBlocks'
  ```

## 3. mempool / p2p 抗 DoS（状态：`部分`）

- **关键提交**：`0c90430`、`44f41bb`、`e213931`（R4 P0 #4）、`0a9f4ac`（Round-5 P0 #5）、`3e7ffbc`（Round-8 P1 #8 索引最小堆与工作量门禁）、`99ded07`（Round-9 P1 #5 真实执行点计数与变异守卫）
- **已落地机制**：
  - 原子 `ApplyBlock`（克隆+交换）、Hello 前门禁、`GetBlocks` 128 块上限与 `BlockRange` 范围先检、IPv6 `/64` 聚合限流、wire 模糊测试。
  - **R4 P0 #4（`e213931`）**：`ledger/mempool.go` 重写为增量索引 `mempoolIndex`，入池与出块后按同账户全池累计花费校验余额（`list.Filter` 语义）、出块后 nonce 缺口后 pending 降级至 queued（`demoteUnexecutables` 语义）、满池驱逐排除提交者本人、queued RBF 保留原 `queuedAtHeight` TTL；`p2p/peer.go` 新增有界 `rejectedTxLRU`、按 peer `MsgTx` 令牌桶限速、`ncrypto.ErrInvalidPublicKey` 计为客观无效扣分/封禁。
  - **Round-5 P0 #5（`0a9f4ac`）**：`rejectedTxLRU` 改为按完整 `MsgTx` 线上字节哈希 `wtxid = DomainHash("noegesis/v0/wtxid", payload)` 做键，命中缓存静默丢弃且 **0 扣分**，阻断换公钥投毒并保护诚实转发者。
  - **Round-8 P1 #8 & Round-9 P1 #5（`3e7ffbc`、`99ded07`）**：`pendingTailHeap`/`queuedHeap` 索引二叉最小堆实现 `O(log N)` 驱逐，删除易抖动的 1ms 墙钟测试并替换为基于真实 `crypto.Verify`/`Tx.ID()` 计数器的确定性工作量界限与变异守卫。
- **对抗测试**：`TestP0_4_ZombieTxCumulativeBalanceDemotionAndQueuedRBFTTL`、`TestP0_4_NoSelfEvictionOnFullPool`、`TestR8_P1_8_FullPoolSubmitTxDeterministicWorkBounds`、`TestR9_P1_5_WorkCounterMutationGuardFailsOnExtraVerifyOrIDRecompute`、`TestP0_4RejectedTxLRURateLimitAndInvalidPubKeyPenalty`、`TestP0_5_WtxidRejectCacheBlocksPubkeyPoisoningAndProtectsHonestRelayer`。
- **验收状态**：
  - **已验收**：`e213931` 经 `1e032bc` 验收；`0a9f4ac` 经 `83cc94d` 验收；`3e7ffbc`/`99ded07`（PR #40）经 `8efcd69`（Round-10）验收通过并已合入 `main`。
  - **仍待验收**：去未认证 `PeerID` 驱逐（开放 PR #37）、增量 HTTP 快照与 `MempoolEvent` 流（开放 PR #36）、Bitcoin Core `addrman` 分桶与 IP-only PEX（开放 PR #43）、全路径 RBF/queued 工作量守卫（开放 PR #51）。
- **复现命令**：
  ```bash
  go test -count=1 ./ledger -run 'TestP0_4_ZombieTxCumulativeBalanceDemotionAndQueuedRBFTTL|TestP0_4_NoSelfEvictionOnFullPool|TestR8_P1_8_FullPoolSubmitTxDeterministicWorkBounds|TestR9_P1_5_WorkCounterMutationGuardFailsOnExtraVerifyOrIDRecompute' && go test -count=1 ./p2p -run 'TestP0_4RejectedTxLRURateLimitAndInvalidPubKeyPenalty|TestP0_5_WtxidRejectCacheBlocksPubkeyPoisoningAndProtectsHonestRelayer'
  ```

## 4. Layer 1 考卷去中心化一致（状态：`部分`）

- **关键提交**：Phase A2（区块体 `BlockExamPayload`）、P0 #3（删除 `CanonicalRealityCorpus`）、`18291c2`（P0 #5）
- **已落地机制**：`node/node.go` 在 `NewDevnetNodeWithConfig` 启动期即拒绝未配 `-reality-feeds` 的 `testnet`/`mainnet` 验证者（返回 `ErrRealityFeedsRequired`），附 `TestP0_5_ValidatorRefusesStartupWithoutRealityFeeds`；两份本地演示 Compose 切换为 `-network devnet`。
- **验收状态**：**已验收**（`1e032bc` 验收通过：无 feed 启动即拒、Compose 改 devnet、运行期拉取失败走 nil 卷停滞纪元且链不停）。
- **已知缺口（Phase B `SPEC-004` 根治）**：仍由 proposer 本地拉取与判定，单个 proposer 仍可用空考卷（nil `ExamPayload`）否决整个纪元铸币，且素材时间戳与来源真实性未入共识。
- **复现命令**：
  ```bash
  go test -count=1 ./node -run 'TestP0_5_ValidatorRefusesStartupWithoutRealityFeeds'
  ```

## 5. ΔL 统计显著性与 SPEC-005 参数（状态：`部分`）

- **关键提交**：`152c7f9`（P1 #10 `PolicyHash` v1、强制 `SignificanceMinBatches>=1` 与 `ComputeEpochReward` 读 `policy.*`）、`a523880`（Round-7 P1 #7 `PolicyHash` v2、`be64` 定宽上限、引导参数入 `NichePolicy`、子窗口交叉校验与 `Wire v10` 切换）
- **已落地机制**：
  - `evalvm` 4096 B 分批输出 + `protocol/monetary.go` 128 位批均值检验与对数相对奖励；`protocol.PolicyForNetwork` 统一策略源。
  - `152c7f9`：`NichePolicy.Validate()` 强制 `SignificanceMinBatches >= 1`（`protocol/monetary.go`）、`ComputeEpochReward` 改为只读 `policy.*`（移除对全局 `RMinQ16`/`RUnitQ16` 与硬编码 λ 的依赖）、全量参数纳入带版本前缀的 `PolicyHash()` 并补 golden（`protocol/policy_test.go`）。
  - `a523880`：`PolicyHash` 升至 `PolicyVersion = 2` 并同步切至 `Wire v10`；`SignificanceBatchBytes`/`SignificanceMinBatches`/`MaxFreeEntrySlots` 改按 `be64` 定宽序列化并加校验上限；`GenesisBootstrapThresholdNoets`/`PostGenesisFreeDifficultyStep`/`BootstrapDifficultyBits` 收进 `NichePolicy` 与 `PolicyHash`；删除 `ComputeEpochReward` 的 `LambdaQ48 == 0` 兜底推导；`Validate()` 交叉校验 `ExamOracleParams` 子窗口总块数等于 `PhaseDurations.FutureDelayBlocks`。
- **对抗测试**：`TestPolicyForNetworkSingleSource`、`TestDeriveLambdaQ48ExactMatch`、`TestPolicyValidateEnforcesSignificanceMinBatchesAndLambda`、`TestComputeEpochRewardReadsPolicyNotGlobals`、`TestPolicyHashDeterministicAndFieldSensitive`、`TestP1_7_PolicyHashIntU64BoundsBootstrapRuntimeNoLambdaFallbackAndSubWindowCheck`、`TestP1_7_BootstrapDifficultyDriftRejectedAtHandshake`。
- **验收状态**：**已验收**（`152c7f9` 经 `83cc94d` 验收通过；`a523880` 经 `1f52e59` 验收内容通过）。
- **已知缺口（待 Phase B 关闭）**：
  - `devnet`/`testnet` 仍使用 `InterimDevnetDesktopPolicy` 过渡参数（`64 B × 16` 批，待 Phase B `SPEC-004` 扩容至 `4096 B × 32`）。
  - L 域多期拆分误差相对 `U_t` 的 `2⁻¹⁶` 形式化上界待 Phase B `SPEC-005` 测试网校准。
- **复现命令**：
  ```bash
  go test -count=1 ./protocol -run 'TestPolicyForNetworkSingleSource|TestDeriveLambdaQ48ExactMatch|TestPolicyValidateEnforcesSignificanceMinBatchesAndLambda|TestComputeEpochRewardReadsPolicyNotGlobals|TestPolicyHashDeterministicAndFieldSensitive|TestP1_7_PolicyHashIntU64BoundsBootstrapRuntimeNoLambdaFallbackAndSubWindowCheck' && go test -count=1 ./p2p -run 'TestP1_7_BootstrapDifficultyDriftRejectedAtHandshake'
  ```

## 6. HTTP 无托管签名（不变量 #8，状态：`已实现+有测试`）

- **关键提交**：`b246d45`、`7531013`、`554a2dc`
- **验收状态**：**已验收通过**（架构验收 `797cc82` 认可，状态已晋升为 `已实现+有测试`）。
- **证据**：23 条路由零收种子/节点代签端点（已删 8 条代签路由与 `n.Accounts` 私钥），全局中间件强制非通配 CORS、跨域 POST 403、非 `application/json` 415、DNS rebinding 防护，`Dockerfile` 默认仅绑 `127.0.0.1`；`/api/brain/provenance` 不再用共识/节点密钥签名。
- **对抗测试**：`TestP0SecurityCrossOriginCSRFAndCustodialSigningBlocked`、`TestBrainProvenanceEndpointProvidesClientVerifiableChainProofWithoutSigning`。
- **复现命令**：
  ```bash
  go test -count=1 ./node -run 'TestP0SecurityCrossOriginCSRFAndCustodialSigningBlocked|TestBrainProvenanceEndpointProvidesClientVerifiableChainProofWithoutSigning'
  ```
