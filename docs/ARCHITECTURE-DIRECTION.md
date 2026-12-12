# Noegesis 架构方向与守则（Architecture North Star）

> 维护者：架构负责人（Claude）。研发执行：Google Antigravity。  
> 本文是**方向文件**，不是功能清单。任何与本文冲突的 PR，先改本文再改代码。  
> 初始审计基线快照：`8dbbad1`（2026-12-08）；最近一次架构验收：`5aad707`（2026-12-12）；§5 状态表证据已同步至 `e06e4b3` 之后（状态列晋升仍待架构师复验）。

---

## 0. 一句话定位

**Noegesis 的唯一护城河是「智能证明（PoI）」这一个机制：不可作弊的考卷 + 可复验的确定性打分 + 开源棘轮的铸币经济。**

BFT 共识、抗量子账户、P2P、Explorer、SSE、发布签名——全部是**商品化基础设施**，做到"正确、够用、照抄成熟设计"即可，不是创新点，不配占用主要研发周期。

判断任何一项工作值不值得做，只问一句：**它是否让"考卷更不可作弊 / 打分更可复验 / 棘轮更激励相容"？** 不是，就排到后面。

### 面向外部参与者与贡献者说明

- **当前阶段**：**Phase A 工程原型（`v0.9.x`，主网尚未启动）**。Phase B（考卷预言机 `SPEC-004` + 代币经济 `SPEC-005`）与 Phase C（乐观验证 `SPEC-006`）在 Phase A 验收关闭前保持冻结。
- **测试网/开发网代币价值**：当前 `devnet` / `testnet` 上的 NOE **没有任何真实经济价值**，且在机制升级或重置创世时会随时清零。
- **何时可参与**：现阶段欢迎安全研究、对抗测试与代码贡献（本地复现命令见 [`CONTRIBUTING.md`](../CONTRIBUTING.md)）；面向外部矿工的公开测试网将于 **Phase D**（仅 Edge 档、且完成 E5-a 纪元 0 基线锦标赛后）开放。
- **项目维护与安全联系**：由 Noegesis 开源维护组维护（仓库 `https://github.com/noegesis/noegesis`）；安全漏洞请严格通过 [`SECURITY.md`](../SECURITY.md) 私密渠道上报，切勿公开披露未修复漏洞。

---

## 1. 历史代码审计快照（基线 `8dbbad1`，2026-12-08）

> **阅读提示**：本节记录 2026-12-08 对基线 `8dbbad1` 的原始审计结论，用于保留架构决策背景。每条问题已标注当前解决状态；实时进展以 **§5 实现状态表** 为准。

### 1.1 已经站住的部分（要保护）

| 能力 | 稳定代码符号 / 证据 | 评价 |
|---|---|---|
| 纯整数确定性 VM（SPEC-001/002） | `evalvm/`（`Evaluate`、`WeightRootV2`、跨核数/ISA golden vectors、CI 三平台） | ✅ 项目最硬的资产 |
| HF → `.noe` 编译 | `miner/hf_import.go`（Qwen2.5-0.5B / SmolLM2 离线编译实跑） | ✅ 证明"吸收开源生态"可行 |
| 七阶段状态机由区块高度驱动 | `ledger/chain.go`（`applyBlock`、`EpochSchedule.Bounds`） | ✅ 框架正确 |
| 全节点复算 canary、复算赢家全卷 | `protocol/epoch.go`（`EpochEngine.RunCanaryScreening`、`FinalizeRatchetAndMint`） | ✅ 不信任矿工自报 |
| 交易验签 + nonce 防重放 | `ledger/tx.go`（`VerifyTx`）、`ledger/chain.go`（`applyTx`） | ✅ |
| QC 验签/去重/门限 | `ledger/bft.go`（`ValidatorSet.VerifyQC`） | ✅ |
| 工程健康 | go1.27.2、零外部依赖（无 `go.sum`）、`go vet` 与 `go test -race ./...` 三平台 CI | ✅ 测试绿 ≠ 机制成立，见 §1.2–1.4 |

### 1.2 宣称与实现的差距（`8dbbad1` 基线发现与当前状态）

| 白皮书宣称 | `8dbbad1` 实际状态 | 稳定符号定位 | 当前状态（见 §5） |
|---|---|---|---|
| O(log T) 交互式二分欺诈挑战 | **桩**：链上 O(T) 全量重跑，再对本地数组二分；`TxChallenge` 无检查点载荷 | `protocol/epoch.go` (`ChallengeProvisionalWinner`) | 仍为 `桩`（Phase C `SPEC-006`） |
| Layer 1 多源现实考卷，去中心化一致 | **由 proposer 单点决定**：分歧时采纳 proposer bundle；无来源证明 | `node/node.go` (`assembleExamPayloadOffConsensus`) | `部分`（Phase A2/P0 #5 移出共识 I/O 并启动期强制 feed；根治待 Phase B `SPEC-004`） |
| Layer 2 形式化真理题 | **未接共识**，仅展示/CLI；题目难度过低 | `miner/formal_exam.go` | `部分`（待 Phase B `SPEC-004`） |
| Layer 3 市场悬赏 | **绕过区块直接改本地账本** → 状态分叉 | 原 `node/` 悬赏 HTTP 端点 | **已止血**（Phase A1 已删除链下写端点；链上交易为 `仅设计`） |
| Merkle DAS 防扣留 | **本地自证**：刚 `PutBrain` 再本地抽样 | `protocol/epoch.go` (`SubmitReveal`)、`storage/das.go` | 仍为 `桩`（Phase C `SPEC-006`；且 P1 #8 待绑定块号） |
| 数十 GB 模型分发 | `TxReveal` 塞入完整 Brain，帧上限 **16 MiB** | `p2p/wire.go` (`MaxFrameBytes`)、`ledger/tx.go` | `仅设计`（Phase C `SPEC-006`） |

### 1.3 共识层硬伤（`8dbbad1` P0 清单与关闭记录）

1. **共识路径里有外部 HTTP**（`applyBlock` 调 `ExamProvider`）→ **已解决**（Phase A2：`H_exam+1` 区块体嵌入 `BlockExamPayload`，`ledger/`/`protocol/` 零回调零 I/O）。
2. **共识路径里有墙钟**（cutoff 兜底用 `time.Now()`）→ **已解决**（Phase A3/A9 + PBTS：时间锚定 `BlockHeader.TimestampUnix`，`TestA4ConsensusInvariantsASTGate` 静态封禁）。
3. **状态改动绕过区块**（悬赏 HTTP API 直接改 `chain.Ledger`）→ **已解决**（Phase A1 + P0 #6 `e872126`：状态字段不导出 + 导出 getter 全量深拷贝）。
4. **BFT 锁无解除路径**（无 Tendermint POL，崩溃可卡死）→ **已实现待复验**（Phase A5 Wire v8 + `b09d857` WAL 重启恢复 + `88a5374` CometBFT `ProposerPriority` + `5768855` 自动双签证据广播）。

### 1.4 机制层的根本问题（决定项目成败，Phase B/C 核心目标）

**A. 考卷预言机问题被"proposer 说了算"掩盖了。**  
proposer 同时可能是矿工。他在 `H_commit` 后已知自己锁定的模型，可向考卷注入偏袒自己模型的文本。只要这条路径存在，PoI 的"不可作弊"就不成立。（根治：`spec/SPEC-004-EXAM-ORACLE.md`）

**B. ΔL 没有统计显著性。**  
v0.9 过渡考卷仅 1,536 B（`InterimDevnetDesktopPolicy`），64 B 批短于字节自相关跨度；正式主网须满足 `SPEC-005 §3` 的 `4096 B × ≥32 批`（≥128 KiB）与 `Z=3` 批均值检验。

**C. 验证成本决定了档位能否存在。**  
纯整数 CPU 评估 Qwen2.5-0.5B ≈ 49 tok/s。1 MiB 考卷在 0.5B 模型上约 85 分钟、7B 约一天。**乐观执行 + 交互式二分（`SPEC-006`）**是 Desktop/Flagship 档开放的前提。

**D. 赢家画像要想清楚。**  
后置现实考卷奖励"知识新鲜度 × 压缩能力"。早期铸币主要流向移植者与数据管道，必须通过 **E5-a 纪元 0 基线锦标赛**消除冷启动移植暴利，并在 Phase B 明确 Layer 2 权重。

---

## 2. 不可违反的共识不变量（硬规则）

> **权威约定**：本节与 [`AGENTS.md`](../AGENTS.md) §2 保持一一同步；英文规范与豁免细则以 [`AGENTS.md`](../AGENTS.md) §2 为权威来源，由 `ledger/invariants_test.go` 在 CI 中强制门禁。

所有进入 `ledger/`、`protocol/`、`evalvm/`、`crypto/`、`storage/`、`p2p/bft_*` 以及被 `applyBlock` / `applyTx` / `VerifyCandidateBlock*` 调用的代码，必须满足：

1. **零 I/O**：不得联网、不得读写文件（持久化在共识外层做）。外部世界只能以**签名交易**的形式进入链。
2. **零墙钟**：不得调用 `time.Now()`；时间只来自区块高度/区块头。
3. **零浮点**：`float32` / `float64` / `complex*` / `math/big.Float` 在共识路径全面禁用。
4. **确定性遍历**：不得依赖 map 迭代顺序；共识包内禁止直接 `for ... range <map>`，统一经 `crypto.SortedKeys*` 遍历。
5. **唯一状态入口**：账本状态只能由 `applyTx` / `applyBlock` 修改；核心状态字段不导出，全部导出 getter 返回深拷贝或只读值类型。
6. **共识状态全进状态根**：任何影响后续区块的状态（含 `ProposerPriority`、解绑队列、罚没记录、策略哈希等）必须进入状态根或可由区块重放唯一推出。
7. **不自研共识算法**：BFT 采用已发表并有形式化分析的算法（Tendermint 含 POL / HotStuff），逐条对照论文实现，不做"简化版"。
8. **HTTP 无托管签名**（适用于整个节点含 `node/` HTTP 层）：
   - 节点绝不代 HTTP 调用方签名用户交易，绝不经 HTTP 接收私钥或种子；
   - 所有用户交易均在客户端签名（如 `noegesis-wallet`）后经 `POST /api/tx/submit` 提交；
   - 状态变更 `POST` 端点禁止通配 CORS，拒绝任何非 `application/json` 的 `Content-Type`。

**经文档登记的非账本豁免（`p2p/bft_*`）**：纯共识包（`ledger/`、`protocol/`、`evalvm/`、`crypto/`、`storage/`）零豁免；仅 `p2p/bft_sign_state.go`（本地防双签 WAL `fsync`）与 `p2p/bft_consensus.go`（`encoding/gob`、按 `package+receiver+funcName` 精确限定的 PBTS/轮次超时/投票 gossip `time.*` 与单个 gossip 循环）享有 `SPEC-003 §4.5.1 #6` 窄豁免，均不可从 `applyBlock` 到达。

---

## 3. 诚实原则（项目资产，不是公关问题）

本项目对标比特币白皮书，**可信度是核心资产**。

规则（详见 [`AGENTS.md`](../AGENTS.md) §4）：
- 白皮书 / README / SPEC 中每一条能力宣称，必须在 §5 的**实现状态表**里有一行，状态列**仅允许 4 个规范值**（CI 由 `TestStatusTableAllowedValues` 强制拦截非法值）：`已实现+有测试`（`implemented+tested`）、`部分`（`partial`）、`桩`（`stub`）、`仅设计`（`design-only`）。
- 状态不是 `已实现+有测试` 的能力，对外文案必须带限定词；状态列晋升须经架构师验收，实现 PR 仅更新证据列。
- 版本号：在满足 §4 "主网门槛"之前，冻结在 `0.x`，minor 版本只在**机制层**里程碑完成时递增，不因 UI/文案/基础设施递增。

---

## 4. 路线图（按依赖排序，不按热度排序）

### Phase A — 共识卫生（先做，阻塞一切）
- [x] 悬赏移出节点链下改账本端点（Phase A1）。
- [x] `ExamProvider` 移出共识路径（Phase A2：`H_exam+1` 区块体嵌入 `BlockExamPayload`）。
- [x] 去除共识路径 `time.Now()` 并引入时间戳/最短时长/PBTS（Phase A3、A9）。
- [x] 加入 §2 共识不变量 AST 门禁并持续加固（Phase A4、P0 #6 `e872126`）。
- [x] 建立 §5 实现状态表并接入 4 值 CI 门禁（Phase A6、`e06e4b3`）。
- [x] 经济安全止血（§6）：E1 赢家全卷复算（Phase A7）、E2 双签罚没+解绑期（Phase A8）、E6 时间戳与阶段最短时长（Phase A3/A9）。
- [ ] 关闭 Phase A 验收剩余 P1/P2 项（provenance Merkle 证明、DAS 块号绑定、节点 HTTP 加固、PolicyHash/WeightRootV2/SPEC 补齐）。

### Phase B — 考卷预言机与代币经济（项目成败所在）
- 规范已起草：`spec/SPEC-004-EXAM-ORACLE.md`、`spec/SPEC-005-TOKENOMICS.md`。
- 核心修正：来源证明不进共识（仅证截止后上链）；防投毒改靠截尾配对比较 + 按字节销毁的数据费；随机种子改用验证者提交-揭示信标；落实 E3/E4/E5-a/E7 经济机制。

### Phase C — 可扩展验证
- 规范已起草：`spec/SPEC-006-OPTIMISTIC-VERIFICATION.md`。
- 四级交互式二分挑战、`WeightRootV2` 按行打开与网络侧 P2P DA 抽样。Desktop / Flagship 档在 Phase C 完整落地前**不得开放**。

### Phase D — 只开 Edge 档的公开测试网
- 仅开放 Tier 0（Edge 档），跑真实多纪元并设红队赏金。
- **硬前提**：**E5-a（纪元 0 基线锦标赛）未落地并写入创世之前，不得开放任何会产生真实经济价值的网络（包括带主网激励映射的公开测试网与主网）**，以彻底阻断从 8 bpb 均匀基线移植公开模型单期提取 3%–12%+ 储备的暴利（见 §6.1）。

### 明确降级 / 冻结的方向
- `site/`、`worker/`、Synapse Pulse SSE、品牌词重命名、营销文案：**冻结新功能**，只修 bug。
- P2MR 三叶账户、发布清单签名：保持现状，不再扩展。

### 主网门槛（全部满足才允许讨论 1.0）
1. §2 不变量门禁全绿且架构验收闭环；
2. 考卷中 proposer 零裁量（`SPEC-004` 落地）；
3. ΔL 统计显著性正式参数上线（`4096 B × ≥32 批`，`Z=3`）；
4. 交互式二分在链上跑通且有对抗测试（`SPEC-006`）；
5. **E5-a 纪元 0 基线锦标赛公开完成**，创世基线写入主网创世块（非 8 bpb 均匀模型）；
6. Edge 档公开测试网**连续 ≥ 12 个完整纪元**（按 7 天/纪元计 ≥ 84 天，或等价连续 ≥ 12 个真实 Layer 1 考卷纪元）无分叉、无误铸、无未解释停链；
7. 独立第三方安全审计。

---

## 5. 实现状态表（最近架构验收：`5aad707`，2026-12-12；证据持续同步）

> 表格保持速览篇幅；高密项的逐条提交记录、对抗测试名与历史验收细节归档于 [`docs/status/consensus-evidence.md`](status/consensus-evidence.md)。状态列仅允许 4 个规范值（`已实现+有测试` / `部分` / `桩` / `仅设计`），由 CI `TestStatusTableAllowedValues` 强制检查。

| 能力 | 状态 | 证据 / 备注（含已知缺口数与详情链接） |
|---|---|---|
| SPEC-001/002 确定性 VM | 已实现+有测试 | `evalvm/`，三平台 CI + golden vectors |
| 共识不变量 AST 门禁 | 部分 | `e872126`（P0 #6，待验收）：多 GOOS 闭包、禁 build 标签/导出 var/`go`/`sync.Map`/`crypto/rand`/直接 map range/接口 json 解 any、`p2p` 同包调用图扫描、不变量 #5 getter 深拷贝；详见 [consensus-evidence.md §1](status/consensus-evidence.md#1-共识不变量-ast-门禁状态部分待架构验收)。**验收 `1e032bc`**：上轮各类绕过基本关闭，`go:build`、导出函数变量、p2p 同包直接调用、`runtime`/`sync`/`go`/接口 json、map 遍历 5 种变体、6 个 getter 均拦住。仍可绕过：旧式 `// +build`；按文件名后缀区分的 GOOS/GOARCH（门禁只算本机架构下 3 个 GOOS）；泛型约束为 map 的 range；未导出函数变量 + 导出 setter 注入墙钟；`SortedKeysFunc` 非全序比较函数；p2p 经函数值调用 helper。实现的豁免比 AGENTS.md 文字更宽（`(*peerConn).send`、`sync.WaitGroup`、`bft_consensus.go` 只禁 9 个 time 函数名）。不变量 #5 仍有写别名：`ProduceBlock*` 返回已入链指针、`ApplyBlock` 保存调用方指针、`EnableBFT` 在高度 >0 仍可换集合、`node.Store` 导出。**架构裁决：静态门禁不再追求防蓄意绕过，以跨平台确定性重放为主防线**。**验收 `83cc94d`**：未动：`SortedKeysFunc` 仍在；跨平台确定性重放 CI 未建（`make ci` 只做交叉编译）；不变量 #5 写别名（`EnableBFT` 高度>0 可调、`node.Store` 导出）未修。**Round-7 P1 #11（CI 主防线 + Round-5 #8 门禁收窄，待复验）**：新增 `ledger/replay_golden_test.go` 与 `ledger/testdata/deterministic_replay_golden.json`（13 块完整 Wire v9 BFT 序列覆盖 H+2 委员会变更、质押/解绑、双签罚没、考卷载荷、揭示评测、棘轮铸币与 GC），CI 扩至 5 平台（`linux/amd64`、`linux/arm64`、`darwin/arm64`、`darwin/amd64`、`windows/amd64`）并新增 `compare-state-roots` 跨平台逐块状态根比对作业与 `nightly-stress-race` 每晚定时压测（`0 3 * * *` UTC）；AST 门禁收窄：删除 `crypto.SortedKeysFunc`（`slashedEquivocations` 改用 40B 规范键 + `crypto.SortedKeys`），禁 `// +build` 与 GOOS/GOARCH 文件名后缀，禁所有函数类型包级 `var`（含未导出），泛型 map 约束纳入 `range` 拦截，`p2p` 调用图覆盖函数值引用，`bft_consensus.go` 非白名单函数全面禁 `time.*`、`sync.WaitGroup` 收窄至 `startBFTVoteGossipLoop`（并在 PR #14 报批 `(*peerConn).send` 与 `startBFTVoteGossipLoop` 的 `AGENTS.md` 文字对齐）；**Round-5 #9 写别名修复（待复验）**：`ProduceBlock*`/`ProduceBFTBlock*`/`DevnetNode.ProduceBlocks` 返回深拷贝，`ApplyBlock` 先 `Clone()` 再入链，`EnableBFT` 仅允许高度 0 调用（高度 >0 报错），`DevnetNode.store` 改为不导出，补全 `TestP0_6_MutatingChainGetter` 覆盖 `EpochHistory`/`FullExam`/`CanaryExam`/`ProduceBlocks`/`ApplyBlock`/`EnableBFT`/`Store`。**验收 `a03748f`**：PR #7 统一 CI/Makefile、修 `! grep -q` 在 `set -e` 下静默放行、Action 钉 SHA，门禁未被削弱（通过）。跨平台确定性重放 CI 仍不存在：无逐块状态根比对、ledger 无状态根 golden，windows/amd64 只交叉编译不跑测试，darwin/amd64 发布却无 CI；`stress-race` 只在手动触发时运行。**验收 `1f52e59`**：跨平台重放 CI 已建：12 块覆盖转账/质押/证据罚没/验证者集合变更/评估/铸币，5 平台逐块 14 字段比对 golden，空产物/缺平台/重复平台都会失败，map 遍历序变异能抓到（通过）。**阻断**：比对 job 与 windows、darwin/amd64 不是必过检查，任一平台失败时比对被 skipped 仍可合并；白名单放行 `runtime.NumCPU`，以其改 StateRoot 可同时骗过门禁与重放；`select` 随机、`%p` 未拦。重放走内存 Clone 不经 wire 编解码，未覆盖 BFT 提交路径（故未抓到漏证据）；**Round-8 P1 #7（输入写别名，不变量 #5，待复验）**：在 `ledger.Chain.SubmitTx`、`NewChainWithCommittee`/`NewChain`、`produceBlockForRoundWithExamLocked`（`examPayload`/`tx`/`ev`）、`protocol.NewEpochEngine`、`SubmitCommitment`/`SubmitBootstrapCommitment`、`FinalizeFutureReality`、`SubmitReveal` 以及 `FinalizeRatchetAndMint` 棘轮赋值 `e.baseline`/`e.baselineManifest` 处全部改为入口深拷贝（并对外返回 `summary.Clone()`）；新增按行为验证（篡改调用方对象后状态根、块头、块体与棘轮基线逐字节不变）的守卫测试 `protocol/r8_p1_7_input_aliasing_test.go` 与 `ledger/r8_p1_7_input_write_aliasing_test.go`；**Round-8 P1 #8（CI 主防线补洞 + AST 门禁收紧，待复验）**：`.github/workflows/ci.yml` 将 5 平台重放拆为独立快速矩阵 job `replay`（不挂在完整 `-race` 套件后），`compare-state-roots` 改为 `needs: replay` + `if: always()`（任一平台缺报告即失败），并新增非阻塞 `mempool-benchmark` 告警 job；`ledger/invariants_test.go` 删除 `runtime` 白名单（零生产使用）、共识包禁 `select` 语句与 `chan` 类型（含字段/别名）、禁 `fmt.*` 格式化指针/`chan`/`func` 与 `%p` 动词（补 9 条新绕过对抗用例）。**验收 `23cc2a3`**：#51 fmt 白名单通过 r11 全部 14 例、r10 全部 21 条逃逸与 10 个变异体；合并前补 String/Error 内 panic 泄漏地址、sync 类型状态可打印两类逃逸。**验收 `f1b27a6`**：#51 可合并，panic / sync 规则按类型判定，审计另写 17 种逃逸全部被拦。**验收 `2b39aed`**：#65 可合并，fmt 门禁按 go/types 底层类型来源判定 sync / sync/atomic，审计 27 个派生、别名、嵌入、泛型、容器、跨包用例全部被拒 |
| HF → .noe 编译 | 已实现+有测试 | `miner/hf_import.go`（离线编译器，非共识路径）。**验收 `f1b27a6`**：#53 可合并，sidecar 统一为 `weight_root_v2`，三份官方 sidecar 通过门控。**验收 `2b39aed`**：#53 合回 main 后代码与文档均未改动，维持可合并。**Round-12 P2 #9（待复验）**：`sdk/python/hf_to_noe.py` 与 `noegesis_miner.py` 统一 `.meta.json` 侧车字段为 `weight_root_v2`（对齐 `site/brains/gen{0,1,2}.noe.meta.json`），`--i-have-redistribution-rights` 路径同步校验侧车绑定，`test_sdk.py` 覆盖 3 份官方侧车通过与侧车篡改/冲突拦截（客户端门控，不改共识）。**验收 `1f74b86`**：#53（`de1c4ce`）已合并为 `706fd16`，squash 与验收头一致；合回 main 只解文档冲突，代码未变 |
| 七阶段状态机 | 部分 | 已实现（待补全端到端对抗测试）：`ledger/chain.go`、`protocol/epoch.go` |
| canary 全节点复算 / 赢家全卷复算 | 部分 | 已实现（待补全独立对抗回归）：`protocol/epoch.go`（`RunCanaryScreening`、`FinalizeRatchetAndMint`） |
| 交互式二分挑战 | 桩 | 规范已出（`SPEC-006`）；当前仍为链上 O(T) 重跑（`ChallengeProvisionalWinner`） |
| Layer 1 考卷去中心化一致 | 部分 | Phase A2 + P0 #3 + `18291c2`（P0 #5，启动期无 `-reality-feeds` 拒绝启动 + 双 Compose 改 `devnet`）；**1 项根本缺口**：仍由 proposer 本地拉取并可交空卷否决纪元（待 Phase B `SPEC-004`）；详见 [consensus-evidence.md §4](status/consensus-evidence.md#4-layer-1-考卷去中心化一致状态部分)。**验收 `1e032bc`**：无 feed 启动即拒绝、compose 改 devnet 通过；运行期拉取失败走 nil 卷停滞纪元、链不停，二者一致 |
| Layer 2 形式化题 | 部分 | 未接共识、题目难度过低（`miner/formal_exam.go`） |
| Layer 3 悬赏 | 仅设计 | Phase A1 已移除节点链下改账本端点；`protocol/bounty.go` 保留作库，上链交易待 SPEC |
| DAS 防扣留 | 桩 | 本地自证（`storage/das.go` `DASModeLocalSelfCheck`）；`37acc38`（P1 #8，待验收）：`VerifyChunkProof` 已绑定 `GlobalChunkIndex` 与 `(Tensor.Index, ChunkIndex)`，`crypto.VerifyMerkleProof`/`VerifyMerkleProofAt` 已绑定 `proof.Index` 并补对抗测试（真实 P2P DAS 待 Phase C `SPEC-006`）。**验收 `1e032bc`**：块号绑定已修（块 0 证明应答块 68 被拒）；但 `VerifyMerkleProofAt` 的 `LeafCount` 由证明方提供，同一叶子可用 3 种 Index/LeafCount 组合通过（`crypto/merkle.go:140`），须改为 RFC 6962 审计路径且叶数取自承诺。**验收 `83cc94d`**：RFC 6962 审计路径的规范已在功能分支 `e429eae` 提出，代码未合入；`TestAuditR5_MerkleIndexNotUniqueWithoutTrustedLeafCount` 仍成立。**PR #5 (`2c2ab0b`，待复验)**：`crypto.VerifyMerkleProofAt` 已改为 RFC 6962 §2.1.1 审计路径并删除 `LeafCount==0` 兜底分支，叶数由校验方传入（块头 `TxCount` / manifest `len(ChunkHashes)` / P2MR 固定 3 / WOTS+ `2^H`），补 `TestP1_7_RFC6962AuditPathRejectsProverLeafCountAndIndexEquivalences`。**Round-6 P1 #6（待复验）**：WOTS+ 树高改取 P2MR 参数常量 `P2MRWOTSTreeHeight` / `policy.WOTSTreeHeight`（不再取证明方 `len(AuthPath.Siblings)`），补 `TestP1_6_WOTSTreeHeightFromPolicyConstantRejectsProverAuthPathLength`。**验收 `a03748f`**：`VerifyMerkleProofAt` 已改为 RFC 6962 审计路径并删 `LeafCount==0` 兜底：与按 RFC 9162 自写参考实现在 n=1..64 全部索引差分一致，证明变形全拒，交易与 P2MR 调用方均传承诺叶数（通过）。剩余：`evalvm/weight_root_v2.go:369` `reconstructMerkleRoot(numLeaves=0)` 仍由证明方推导形状；`storage/das.go` 未校验 `WeightRoot == Merkle(ChunkHashes)`，Phase C 网络 DAS 前须补；跨 n 别名是 RFC 6962 固有性质，安全依赖调用方传承诺 n。**Round-7 P2 #15（待复验）**：`storage/das.go` `VerifyChunkProof` 新增 `len(m.ChunkHashes) == len(m.TensorMeta)` 与 `m.WeightRoot == ComputeMerkleRoot(m.ChunkHashes)` 核验，补 `TestP2_15_VerifyChunkProofRejectsTamperedManifestWeightRootAndLengthMismatch`。**验收 `1f52e59`**：`storage/das.go` 已校验 WeightRoot==Merkle(ChunkHashes)，与 WeightRootV2 同构造并绑定叶数，重排/增删/零块全拒（通过）。Phase C 前须修：未抽样张量的 TensorMeta 不绑定 ChunkHashes，可缩小抽样空间。**Round-8 P2 #11（DAS `TensorMeta`/`ChunkHashes`/`ChunkMerkleRoot` 完整绑定，待复验）**：`BrainManifest` 新增 `TensorChunkRoots` 与 `Validate()`，在 `ProveChunk`/`VerifyChunkProof`/`RunDASAudit` 入口对全部张量（含未抽样张量）核验 `ComputeTensorLeaf(TensorMeta[i], TensorChunkRoots[i]) == ChunkHashes[i]` 且 `ChunkMerkleRoot == WeightRoot == Merkle(ChunkHashes)`，补 `storage/r8_p2_11_das_manifest_binding_test.go`（6 类未抽样张量缩小/篡改与 `ChunkMerkleRoot` 篡改对抗测试）。**验收 `8efcd69`（回归）**：`8580621` 在 Manifest 重建校验中新增 Q8_B32/Q4_B32 列对齐拒绝，而 `evalvm.Brain.Validate`、`PutBrain` 与 p2p 解码均不校验，VM 合法的 reveal 在 canary 阶段被按数据扣留全额罚没（未引用 Q8 张量 Cols=4 实测罚没全部 Bond）；属无规范的有效性规则变更，须回退或经 v11 规范在准入处统一。**验收 `ea5663c`**：`8580621` 回归由 #48 撤回（待合并）；v0.9 本地自检失败只说明节点自身 bug，须按内部不变量违规 fatal，不得罚没矿工 Bond。**验收 `23cc2a3`**：#56 已去掉罚没，但内部 fatal 只在提交路径兑现；提案校验视为无效块、块同步罚诚实对端，须三处统一 fatal；零张量脑可过 `Brain.Validate`/`PutBrain`，现仅靠编解码器兜底，须在协议层拒绝。**验收 `f1b27a6`**：#56 可合并（解文档冲突后），`ErrInternalDASInvariant` 在提案校验、出块、块同步、提交四条路径均 fatal 且不罚对端，零张量脑在 `Brain.Validate` 与 `PutBrain` 拒绝。**验收 `2b39aed`**：#56 代码维持可合并，合并提交中插入的文字须恢复，darwin CI 重跑全绿后合并。**验收 `1f74b86`**：#56（`b26a8ed`）可合并，说明已恢复，代码与原验收头一致；须在 #50 合并后的 main 上解冲突并复核。**验收 `5aad707`**：#56（`b626533`）代码通过，`commitWithQC` 解冲突正确；排在 #36 之后合回 main 并复核，届时按 #61 的阶段分类合并同步路径，并补两条测试（现有「0 罚分」断言在 #50 之后已空转，无验证者集的同步路径未覆盖） |
| 大模型提交/分发 | 仅设计 | 未实现：当前 `TxReveal` 塞入完整模型，P2P 帧上限 16 MiB（待 Phase C `SPEC-006`） |
| ΔL 统计显著性 | 部分 | SPEC-005 Step 1 + `152c7f9`（P1 #10，待验收）：`PolicyHash` 已加版本前缀 `1` 与 golden、纳入 `LambdaQ48`/`SlashBurnBps`/`MaxFreeEntrySlots`/冷却期/`PhaseDurations`/`ParamSetHash`、`SignificanceMinBatches>=1` 已在 `Validate` 强制、`ComputeEpochReward` 改读 `NichePolicy`；**1 项残余缺口**：devnet/testnet 仍用 `64B×16` 过渡参数（待 Phase B `SPEC-004`）；详见 [consensus-evidence.md §5](status/consensus-evidence.md#5-δl-统计显著性与-spec-005-参数状态部分)。**验收 `83cc94d`**：版本前缀、golden、`Validate` 强制 `SignificanceMinBatches>=1`、`ComputeEpochReward` 只读 policy 均通过。缺口：`SignificanceBatchBytes`/`SignificanceMinBatches`/`MaxFreeEntrySlots` 按 `uint32` 截断入哈希而 `Validate` 无上限，加 2^32 后哈希不变、执行不同（已复现）；`GenesisBootstrapThresholdNoets`、`PostGenesisFreeDifficultyStep`、`bootstrapDifficultyBits` 在执行路径读全局常量、不在 PolicyHash；`LambdaQ48==0` 时静默推导；改了 PolicyHash 未升协议版本。**Round-7 P1 #7（待复验）**：`SPEC-003 §3.8` 先行更新；`PolicyHash` 升至 `PolicyVersion=2` 且同步升 `CurrentProtocolVersion=10`/`DefaultMinPeerVersion=10`（更新 v2 golden 与 5 平台重放 golden）；`SignificanceBatchBytes`/`SignificanceMinBatches`/`MaxFreeEntrySlots` 改按 `be64` 序列化并在 `Validate()` 设上限（`16MiB`/`1e6`/`1024`）；`GenesisBootstrapThresholdNoets`/`PostGenesisFreeDifficultyStep`/`BootstrapDifficultyBits` 收进 `NichePolicy` 与 `PolicyHash`，删除 `Chain.SetGenesisBootstrapDifficultyBits`，执行路径仅读 `policy`；删除 `ComputeEpochReward` 的 `LambdaQ48==0` 兜底推导；补 `TestP1_7_PolicyHashIntU64BoundsBootstrapRuntimeNoLambdaFallbackAndSubWindowCheck` 与 `TestP1_7_BootstrapDifficultyDriftRejectedAtHandshake` |
| BFT | 部分 | Phase A5 Wire v8 + `5768855`/`88a5374`/`b09d857`/`66e8eff` + Round-5 P0 `d179115`/`af94623`/`e39bc28`/`5ffca5b`/`1931a02`（待架构复验）：`SPEC-003 §3.6 & §4.5` 先行补齐；WAL 持久化完整 `lockedValue`/`validValue`/`validPOL` 块本体（`TestAuditR5AllRestartAfterLockMustNotHalt`）；CometBFT 证据池入池验签/委员会/按 `(offender,height)` 去重/每块上限 `16/256KiB`/严格 `< EpochDuration` 窗口（`TestP0_2_CometBFTEvidencePoolAdversarial`）；`PeerState` 增量 vote gossip + 验签前去重 + 错签扣分（`TestP0_3_PeerStateSelectiveVoteGossipPreVerifyDedupAndBadSigPenalty`）；`H+2` 验证者集合切换 + 欧几里得除法居中（`TestP0_4_SelfStakeCannotHijackNextHeightProposerAndEuclideanCenter`）；详见 [consensus-evidence.md §2](status/consensus-evidence.md#2-bft状态部分待架构验收)。**验收 `1e032bc`**：上轮两项阻断已修（WAL 恢复 (h,r,step)、ProposerPriority 稳态与 CometBFT 逐值一致且入状态根，上轮 4 个复现测试全过）；`DefaultMinPeerVersion=8` 通过。新阻断：① WAL 只存锁定块哈希不存块本体（`p2p/bft_consensus.go:322`），带锁全体重启后无人能重提该块，永久停链（已复现）；② 证据交易零手续费且入池只查是否已罚没，非验证者伪造证据 50/50 入池（`ledger/mempool.go:414`）；③ 投票 gossip 每 200ms 向全部 peer 全量重发，验签前不去重，n=100 估算每节点约 10 万次验签/秒；④ 质押变更 H+1 生效（CometBFT 为 H+2），出块人可自加质押连任；⑤ 居中用 `Quo` 而非 CometBFT 的欧几里得除法；⑥ 证据窗口与解绑期差一；⑦ `SPEC-003 §4.5.1 #3` 仍写 prevHash 播种，与代码矛盾，WAL 重放与 gossip 未入规范。**验收 `83cc94d`**：WAL 存完整锁定块与 POL 已修（原复现及时钟 +30s 变体均通过，损坏 JSON 拒绝启动）；H+2 生效与欧几里得居中与 CometBFT 逐值一致，出块人自加质押无法影响下一高度；验签前去重只吞同块哈希的重复票，冲突票仍出证据。新阻断：`GetBlocks` 逐块调用 `BlocksSnapshot()[h]`，每块深拷贝整条链并持读锁（`p2p/peer.go:1433`），一次请求 O(128×链长)，可远程拖住共识，`aafd402` 只放宽了超时；同类写法在非测试代码共 12 处（含 `p2p/bft_consensus.go:1402/1509`、`node/server.go:1143`）。其他：PeerState 发送成功即标记对方已有，不看对方高度，落后节点追上后收不到该票（`p2p/bft_consensus.go:803`，活性回退）；WAL 块体与哈希不符时静默降级而非拒绝启动；去重前先深拷贝验证者集合（n=100 每次 58µs）；同块加入+退出时新验证者初始优先级用移除后的总权重，偏离 CometBFT；无 bootstrap 委员会或罚没到空集时出块权退回创世单密钥。**Round-6 P0 #1（待复验）**：新增 `Chain.BlockRange(from,to,maxBlocks)` 并复用 `BlockAt(h)`，`GetBlocks` 持读锁仅拷贝请求区间（≤128 块）且耗时与总链长无关；恢复 `TestP2PGetBlocksCappedAtMaxBlocksPerResponse` 为 `aafd402` 之前的 `400ms` 超时；新增 10× 链长扩展测试 `TestP0_1_GetBlocksFirstFrameLatencyIndependentOfChainLength`。**Round-7 P0 #1（待复验）**：`DevnetNode` 每提交一个块后发布不可变 `atomic.Pointer[nodeSnapshot]`，全部只读/推理 HTTP 端点与 `BuildSynapsePulse` 零 `n.mu` 锁读取；`chain_verified` 改为启动全链校验一次后由 `ApplyBlock` 增量保证（删除 `node/server.go`/`node/synapse.go` 全部每请求 `VerifyHeaders`）；`ledger.Chain` 维护提交期 `txID→height` 索引、`nodeSnapshot` 使用 256 桶 CoW 索引服务 `/api/tx?id=`（零全链扫描）；`BlockRange` 新增 `maxBlocks` 上限参数且 `provenance` 限 `MaxProvenanceBlockRange=256`；删除按名字拦截的 `TestP0_1_NoProductionBlocksSnapshotCalls`，改为行为测试 `TestP0_1_HTTPReadEndpointsNeverAcquireConsensusLock`、`TestP0_1_HTTPLatencyAndConsensusLockHoldIndependentOfChainLength`（10× 链长延迟与锁等待）与 `TestP0_1_IncrementalChainVerifiedAndTxIndexAcrossDiskReplay`。**Round-7 P1 #3（CometBFT `PeerRoundState` 投票 gossip，待复验）**：`SPEC-003 §4.1/§4.5.4/§4.5.6` 先行补齐 `MsgNewRoundStep (0x13)`；对端握手及每次 `(height, round, step)` 迁移时广播 `NewRoundStepMsg`；`BroadcastBFTVote`/`gossipActiveVotesToPeer` 发送前严格按 `pc.prsHeight == msg.Height` 过滤且仅在对端处于该高度时标记已发送（落后节点追上广播 `MsgNewRoundStep` 后立即补发之前漏掉的票）；`processBFTVote` 验签前去重提前到获取 `chainMu`/验证者集合之前，非重复票与 gossip tick 复用按高度缓存的不可变验证者集合（零每票深拷贝，`ledger.Chain` 新增 `HasValidators`/`ValidatorsHash`/`TipHash` 只读值方法）；补 `TestP1_3_LaggingPeerCatchesUpAndReceivesMissedVotes`、`TestP1_3_PreVerifyDedupBeforeValidatorSetAndZeroDeepCopy` 与 `TestP1_3_AdversarialInvalidAndRegressiveNewRoundStep`。**Round-7 P1 #4（WAL 严格校验拒启与单份去重，待复验）**：`SPEC-003 §4.5.3` 先行补齐；`OpenSignStateStore`/`SetSignStatePath` 启动期强制解码并校验 `LockedBlockHex`/`ValidBlockHex` 块体哈希与高度，解码失败或哈希/高度不符返回 `ErrSignStateCorrupt` 拒绝启动（不再静默降级）；`PersistLockAndValid` 在 `LockedBlockHash==ValidBlockHash` 时仅持久化单份 `LockedBlockHex`（省略 `ValidBlockHex`），加载时同步恢复 `lockedValue`/`validValue`，并在后续分叉时自动物化保留；补 `TestP1_4_WALRefusesStartupOnCorruptOrMismatchedBlockBody` 与 `TestP1_4_WALDeduplicatesSameBlockAndPreservesDistinctBlocks`。**Round-7 P1 #5（验证者集合非空与 CometBFT 初始优先级，待复验）**：`SPEC-003 §4.5.1 #3/#4` 先行补齐；`EnableDynamicStakedBFT` 改为返回 `error` 并要求高度 0 非空创世委员会（`node/node.go` 同步拦截无创世委员会的 `-dynamic-bft`/BFT 验证者启动）；`TxValidatorUnstake`、`SubmitEvidence`、`applyEquivocationEvidence` 与 `advanceValidatorsForNextHeight` 拒绝任何导致验证者集合为空的变更（含罚没最后一个验证者）并删除 `vNext==nil` 回退分支；`ValidatorSet.ProposerForRound`/`ProposerForHeight` 遇空集返回 `ErrEmptyValidatorSet`；`WithPrioritiesFrom` 按 CometBFT `UpdateWithChangeSet` 使用"已加入、尚未移除"总权重（`out.TotalPower + sum(removed.VotingPower)`）计算新验证者初始优先级；补 `ledger/p1_5_validator_set_safety_test.go`（5 项测试覆盖非空启动、禁空集罚没/解绑、空集报错、同块增删初始优先级与无 `vNext==nil` 回退）。**验收 `a03748f`**：GetBlocks 已改用 `BlockRange`，首帧耗时与链长无关（链长 ×10 实测 0.2x），400ms 超时已恢复，块克隆无别名。新阻断：`/api/status`、`/api/balance`、`BuildSynapsePulse`（SSE 每 2s 每连接一次）每次请求在共识锁 `n.mu` 下调 `Chain.VerifyHeaders()` 全链逐块验签（`node/server.go:329/612`、`node/synapse.go:46`），链长 1350 时单次持锁 1.56s、`/api/status` 30ms→1.70s，匿名客户端即可饿死 BFT 写锁；`handleTxStatus` 未知 txid 逐高度 `BlockAt`、provenance `BlockRange(1,hFinal)` 不封顶，同属 HTTP 在共识锁下做 O(链长) 工作。守卫测试只禁 `BlocksSnapshot` 名字，不禁行为。第六轮 P0 #2 与 P1 #3–#5 未合入。**验收 `1f52e59`**：门禁全绿（`make ci`、`-race -count=5`、e2e）。通过：PeerRoundState 后落后节点追上能补到票（第六轮复现转绿），TOCTOU 重复发送 249/300→0/1260，WAL 写序与 fsync 正确，提议者优先级与 CometBFT 参考 3000 次变更 0 偏差。**新阻断**：`commitWithQC`（`p2p/bft_consensus.go:2056`）手抄字段重建终块、漏掉 `Evidence`，`ApplyBlock` 报 evidence hash mismatch 后静默返回——动态 BFT 下第一次双签被自动举报即全网停链（架构亲测 ledger 层复现）。WAL 只校块头哈希，提议者签名/POL 签名/尾随字节损坏均被接受（单比特翻转 83/99 通过），恢复后持全票也无法提交。`MsgNewRoundStep`(0x13) 新增未升协议版本；无 LastCommit 与 VoteSetMaj23/Bits 修复路径。**Round-8 P0 #1（待复验）**：修复 `p2p/bft_consensus.go` `commitWithQC` 逐字段重建块遗漏 `Block.Evidence` 导致动态 BFT 首次双签停链的根因——改用 `cand.Clone()` + `qc.Clone()`；照 CometBFT 语义，已获 `+2/3` precommit 的块若 `ApplyBlock` 失败立即以 `ErrFatalConsensusCommit` 触发不可恢复停机（经 `OnFatalConsensusError`/`DevnetNode.FatalCh` 终止节点，不再静默 `return nil`）；新增 `TestR8_P0_1_DynamicBFTEquivocationContinuesAndSlashesWithin3Blocks`（4 验证者动态 BFT 双签不停链且 3 块内罚没）、`TestR8_P0_1_FatalStopOnCommittedBlockApplyFailure` 与 5 平台 CI 重放黄金测试 `TestR8_P0_1_P2PCommitPathAndWireReplayDeterminism`（覆盖真实 `commitWithQC` + `EncodeBlock`/`DecodeBlock` 含证据块与考卷载荷块）。**验收 `9d325f6`（P0 #1 未通过）**：`commitWithQC` 改 `cand.Clone()` 已修根因（回放旧手抄重建，回归测试即报 evidence hash mismatch）；但 +2/3 执行失败的 fatal 在真实分歧下不可达——本地判无效的块不进 `blocksByHash`，经 MsgBlock 同步到达时执行失败只罚 peer，节点静默停在原高度（审计复现：分歧节点 height=0、fatal=nil）；必测双签为手工构造证据直接注入，走实时投票路径时晚到票被当过期丢弃，检测 5/10 漏报；且 `Tx.ID` 不承诺 `SenderPubKey`，块哈希不覆盖全部块体字节，fatal 判定须待 Wire v11 块体承诺（规范 #35 修订）后实现。**验收 `8efcd69`**：P0 #1 后续未提交；`halted` 仍只写不读，`node.go` 仍丢弃 `Disk.AppendBlock` 错误。**验收 `ea5663c`**：提案入口缺块体门控，中继篡改提案签名范围外字段（ProposerSig/ProposerPubKey/Txs/Evidence/ExamPayload）可先占 (h,r) 去重槽使整轮失效；#50 的按哈希拉块未校验块体承诺，任意对端可触发诚实节点 fatal。裁决：无状态块体门控不过一律归对端过错，门控通过后执行失败才 fatal。Round-10 P0 #3 & Round-11 P1 #5（WAL 加固，待复验）**：`VerifyCandidateBlock`/`processProposalMsg`/`BuildSignedProposalMsg` 在提案入口拒绝非 `nil` `blk.QC`；`SignStateStore` 在持久化失败或 `ErrSignStateCorrupt` 时于 store 内部立即锁死 `fatalErr` 并全链路门控 `FatalError()`/`halted`；`resetHeightLocked` 恢复分支改经 `SignStateStore.RecoverVoteFromWAL` 复用缓存签名；同 `(h,r)` 提案按 CometBFT FilePV 严格比对 `LastSignBytes` 并彻底删除 legacy 重签回退（`validateWALSignState` 在有 `LastProposalBlockHex` 时强制要求签名字段存在）；删除未在生产调用的 `CheckAndPersistProposal`/`CheckAndPersistVote`；Windows 目录 `fsync` 拆分为显式 build-tag 文件（`wal_dirsync_nonwin.go`/`wal_dirsync_win.go`，仅放行 `syscall.ERROR_ACCESS_DENIED`），`ledger/invariants_test.go` 撤回 build-tag 跳过并按 `GOOS={linux,darwin,windows}` 分别扫描；原样收录 `p2p/audit_r10B_wal_test.go`（3/3）与 `p2p/audit_r11B_wal_test.go`（`TestAuditR11B_FatalLocksEverySigningEntrypoint`、`TestAuditR11B_SameHRProposalMatrix` 含 `legacy_no_sig_diff_vr` 全绿）。**验收 `23cc2a3`**：#38（FilePV 签名状态 / WAL 恢复）已按验收头 `e78fd28` 合并为 `23cc2a3`，中继投毒用例仍红，归块体门控 PR；main 上 `p2p/audit_r10D_repeathello_test.go:139-142` 持读锁时重入 `RejectedPeers()` 读锁，有写锁排队即死锁（审计复现自身缺陷，随 #37 合入），已由 #59（`0b5ef33`）修复。**验收 `f1b27a6`**：#50 退回——推送块头匹配、块体篡改的块即可清掉在途请求并强制重拉，诚实请求方仍会被诚实对端封禁；拉块轮换基于 map 遍历，并非轮询。#61 共享块体门控覆盖提案 / 拉块 / 同步 / WAL 四条路径，r11B 六个子项转绿；余：同步路径门控通过后执行失败仍罚对端未 fatal；v10 下中继仍可篡改不在 TxID 内的字段（ClaimedSteps 等），归 v11 S3-1。#60（WAL 恢复出错 fatal、arm64 扫描）可合并。**验收 `2b39aed`**：#50 退回——B1-1 已修（坏块体只罚发送方，攻击方收到重拉 0 次）；但补块轮询以自报 PeerID + 临时端口为键，攻击连接重连即清零超时 / 坏 peer 记录，可让诚实对端永不被问；51bb51f 每 200ms 重发上一高度全部轮次的 precommit，实测对单 peer 约 7.5 MiB/s。#61 退回——同步路径按哨兵错误分类（`ErrUnknownValidator` 等一词多义），QC 已验证的执行失败仍会罚诚实对端，与 `commitWithQC` 结论相反；裁决按阶段分类。v10 已知缺口：中继篡改 `ClaimedSteps` 的块体可过门控，挑战结算时使节点状态分叉并 LockOutFatal（中继可使节点停机），归 v11 S3-1 / R4。#64（WAL 磁盘损坏审计测试）可合并。**Round-10/11/12/13/14 P0 #1/#2（`#50` 待复验）**：统一全部致命哨兵（`ErrFatalConsensusCommit`/`ErrFatalWALPersist`/`ErrSignStateCorrupt`/节点盘错）至单一根哨兵 `p2p.ErrFatalConsensusStop`，并收敛为跨 `SignStateStore`/`PeerNode`/`DevnetNode` 共享的唯一 `*p2p.FatalLatch` 实例（先到先得、零分叉，`TestR14_P0_1_SingleAuthoritativeFatalLatch`）；新增纯确定性 `PrepareBlock`/`PrepareProducedBlockWithExam`/`PrepareBFTBlockWithExam`+`CommitPreparedBlock`，使 `commitWithQC`、`MsgBlock`、`ProduceBlocks` 与 `ProduceAndBroadcast` 均在同一 `chainMu`/`node.mu` 锁内先写盘（`DiskStore.AppendBlock` 强制 `persistedTip+1` 连续性校验）再推进内存高度，任何盘错或提交失败均在释放锁前 `LatchFatalStop` 置位 `halted`（含 `OnExamBundle` 落盘失败，不广播未落盘块）；缺失块拉取将单在途请求绑定到本地分配的 `pendingFetchTargetConnID`（非目标对端推送篡改块体仅罚发送方、不清在途、不触发新请求，修复 B1-1），v11 STS 认证前超时/降权与非回环坏对端均按远端 IPv4 / IPv6 `/64` 记账（重连不清零，不依赖自报 `PeerID` 或临时端口），轮询序改用本地 32B CSPRNG 秘钥键控哈希 `fetchPeerRank`（同组重连新连接继承组内最高超时轮次），全局降权改为 1,024 槽真 LRU 淘汰（`fetchTimeoutLRU`，不整表清空，`TestR14_P0_1_FetchTimeoutLRUAndGroupKeys`），全部对端标坏时固定退避 25 tick（5s）；`LastCommit` 仅存提交轮且投给已提交块的 precommit（`<= len(Validators)` 条，不随乱序晚到轮次膨胀），仅发给 `prsHeight == H` 或 `(H+1, StepPropose)` 的对端并改用按验证者索引的 bit array（`lastCommitSentBits`，无 4,096 溢出上限，`TestR14_P0_1_LastCommitBitArrayUnboundedAndPeerRoundStateGated`），冲突晚到票经本地检出后靠 `MsgEvidence` gossip 收敛（覆先隔离后连 `TestR13_P0_1_LastCommitGossipConvergesSplitConflictingVotes` 与先连后投 `TestAuditR14B1_SplitVotesWhileConnectedConverge` 两种顺序）；删除生产 `castVoteLocked` 双签注入钩子，由备份高度-3 WAL 的活体双生验证者经 `#38` `SignStateStore` 实签冲突票（`TestR10_P0_2_LiveVoteEquivocationSlashesWithin3Blocks`）；原样收录 `p2p/audit_r11I_fetch_test.go`（6/6）、`p2p/audit_r13B1_fetch_test.go`（3/3）、`p2p/audit_r14B1_fetch_test.go`（2/2）与 `p2p/audit_r14B1_lastcommit_test.go`（1/1）。**验收 `1f74b86`**：#50（`38cc700`）已合并为 `92714d1`，squash 与验收头一致——补块记录改按远端网段记、重连不清零，LastCommit 稳态重发由 2187 帧/秒降为 0，三层共用一个 FatalLatch；后续另开 PR：夜间 stress-race 预计超时，IPv6 换网段仍可长时间拖慢补块，同 IP 坏块体会连带跳过诚实邻居。#61（验收头 `ca98a7f`）无阻断——同步路径按阶段分类，真 QC 块 1558 个单字段变异未出现远程停机；变基到 main 后的新头须 CI 全绿并复核才能合并。main 既有缺口：v10 下中继可填充未承诺字段（`ExamPayload.Name` 等），落盘记录超过 `LoadBlocks` 上限，节点重启后读不回 `blocks.log`；裁决：共享门控按本地重编码后的整块大小设准入上限，落盘上限与线格式解耦（P2P 准入规则，不改共识格式），#61 后另开 PR。**Round-11/12/13/14 P0 #2（`#61` 提案与块体无状态入口门控及同步路径按阶段分流，待复验）**：`validateBlockBodyStateless` 先做廉价计数/大小/SHA-256 承诺比对（`TxCount`/`TxRoot`/`EvidenceHash`/`ExamRoot`/schedule）再验 ML-DSA-65 签名（实测 `ncrypto.VerifyCallCount()==0`），并在 `processProposalMsg` 写入 `proposalsByHR`/`blocksByHash` 之前与 `MsgBlock` 同步路径统一执行；删除按哨兵猜阶段的 `isSyncPeerFaultError`，改为严格三阶段分流：阶段 1（`Height`/`PrevHash` 与 `+2/3` QC 验证）及阶段 2（无状态块体门控）失败一律判对端过错（`+50` 扣分），阶段 1/2 均通过后阶段 3（`PrepareBlock`/写盘）的任何错误（即使错误链携带 `ErrUnknownValidator`/`ErrInvalidBlock` 等哨兵）一律走 `LatchFatalStop`/`ErrFatalConsensusStop` 且 0 扣分，与 `commitWithQC` 结论一致；**v10 已知缺口后果**：v10 下中继可篡改未承诺字段（如 `Reveal.ClaimedSteps`，挑战结算时读取致受害节点状态分叉，随后在诚实 QC 块上因 `ErrStateRootMismatch` 触发 `LockOutFatal` 使节点停机；以及 `ExamPayload.Name`、转账未用字段），v10 不改格式，由 `#35` S3-1 / R4 / `ExamRoot` 提交 `Name` 根治；收录 `p2p/audit_r11B_wal_test.go::TestAuditR11B_RelayMutatedProposalFieldsMustNotPoisonRound`（9/9）、`p2p/audit_r13B2_gate_test.go`（`CommittedButStatelessInvalidRejected` 全绿，3 条 v10 已知缺口 `t.Skip` 写明规范条款）、`p2p/audit_r14B2_sync_test.go`（2/2，仅删去已移除函数的日志调用）与 `p2p/r12_p0_1_proposal_block_gate_test.go`。**验收 `5aad707`**：#61（`6e84c02`）已合并为 `3fbe12c`——三个原提交变基后逐行相同，哨兵测试改为真正触发 `ErrInvalidBlock`，加回旧分流即变红。#72（`2e47026`）退回——`LockOutFatal` 同锁、CSPRNG 报错、stress-race 超时、跨高度降权只让一次均通过；余：同一高度内候选先按网段超时次数硬分层，只要一直有新网段在线，超时过一次的诚实端就轮不到（main 既有），且 IPv6 改按 /32 归组后两种情形比 main 更差（其一源于第 15 轮裁决未考虑硬分层，架构师责任）；裁决：询问名额在「超时最少的层」与「距上次被询问最久的组」之间交替，坏块名单逐键到期，坏块键恢复 /64。未承诺字段填充导致重启读不回 `blocks.log` 仍未修，#61 已合并，修复 PR 现在可开。**Round-15 P0 #2（未承诺字段填充重编码大小门控 + `LoadBlocks` 上限解耦，待验收）**：共享门控 `validateBlockBodyStateless` 与全部本地出块路径（`ProposeBFTBlockOverP2PForRound`/`ProduceAndBroadcast`/`DevnetNode.ProduceBlocks`）统一执行整块本地重编码门控 `p2p.CheckEncodedBlockSize`（`MaxEncodedBlockBytes = 15 MiB`，预留 `1 MiB` 信封与 256 验证者 QC 余量，保证转发 `<= MaxFrameBytes = 16 MiB`；实测满载诚实块 `1,556` 笔签名交易 + `16` 条证据 + 考卷 + `256` 验证者 QC 仅 `9,423,854 B ≈ 8.99 MiB`，余量 `6.01 MiB`），超限作可恢复对端过错、不 fatal、不落盘且可切诚实对端提交；`node.DiskStore.LoadBlocks` 单条上限解耦至 `MaxPersistedBlockRecordBytes = 32 MiB` 且不让 `AppendBlock` 单独拒写；收录 `node/audit_r15B2_name_padding_test.go`、`p2p/audit_r15B2_stage_test.go` 并新增 `p2p/r15_p0_2_block_size_gate_test.go`（两层均反向验证转红） |
| 状态根 | 部分 | 扁平哈希，无 Merkle 证明；epoch 内部状态未入根。**验收 `1f52e59`**：重放 golden 已提交且仅显式开关可重写；PolicyHash v2 进创世 StateRoot（Wire v10）。genesis brain 指针别名：改 node 侧对象即改链上 baseline 与 StateRoot。**验收 `2b39aed`**：#36 退回——counted 独立包封装成立，r12/r13 的 14 个变异 13 个编译不过；但出块路径 `CloneForProposal` 不计数地整段复制全部区块历史，mempool 两个堆和 `txIndexQueue` 仍是裸 slice，node 包可经 reflect 绕过，6 个新变异全部门禁放行；运行时门禁被无说明放宽。Trie32 计数改 atomic、N1 回归已修。**验收 `1f74b86`**：#36（`55a0fbe`）退回——O(1) Clone 隔离性、堆与队列封装、共识格式不变均通过；余：produce 的 mempool 放大测试只打印步数不断言，多扫一遍全池仍全绿；`DevnetNode.txIndexQueue` 仍是裸 slice。`ApplyBlock` 工作量门禁合并后另开 PR。**验收 `5aad707`**：#36（`8b02efd`）通过——produce 的 mempool 步数按精确值断言，两个逃逸变异均变红；`DevnetNode.txIndexQueue` 已封装；与 main 差分运行区块哈希和 StateRoot 完全相同；落盘失败不发布快照，重启后快照一致。解状态表冲突并复核后合并。后续小 PR：`ApplyBlock` 工作量断言，reflect 门禁按传递依赖恢复覆盖面（第 15 轮表述不准，架构师责任），`memPendingByID` / `memPendingSenderCounts` 收进 counted |
| mempool / p2p 抗 DoS | 部分 | `0c90430`/`44f41bb` + `e213931` + Round-5 P0 #5 `0a9f4ac`（待架构复验）：`rejectedTxLRU` 改为按完整 `MsgTx` 线上字节 `wtxid = DomainHash("noegesis/v0/wtxid", payload)` 做键，命中缓存静默丢弃不扣分（`TestP0_5_WtxidRejectCacheBlocksPubkeyPoisoningAndProtectsHonestRelayer`）；增量 `mempoolIndex`、累计余额过滤、nonce 缺口降级、禁自驱逐、queued RBF 保 TTL、`MsgTx` 限速、`ErrInvalidPublicKey` 扣分；详见 [consensus-evidence.md §3](status/consensus-evidence.md#3-mempool--p2p-抗-dos状态部分待架构验收)。**验收 `1e032bc`**：上轮 5 项阻断全部修复（僵尸交易、自驱逐、满池提交 93µs、queued RBF 不续 TTL、限速与扣分）。新回归：交易 ID 不含 `SenderPubKey`（`ledger/tx.go:295`），拒绝缓存以 ID 为键，攻击者换公钥转发即可永久屏蔽真交易并让诚实转发者被扣分封禁（已复现）。根治照 Bitcoin wtxid：拒绝缓存按完整线上字节哈希做键，命中不扣分。**验收 `83cc94d`**：wtxid 拒绝缓存通过（换公钥投毒后真交易入池、诚实转发者 0 扣分）；满池 4096 提交 p50 89µs、p99 133µs，无 O(N) 退化，`15d7d4a` 未放宽门限（但非 race 下 5ms 门限仍偏松）。PEX 根因未修：不按 peer ID 去重（`remoteID` 只写不读），互拨后 `PeerCount=3`（应为 1），断言仍为 `>=2`，`1793fe6` 再次只改测试。**Round-5 #11 PEX 去重修复（待复验）**：`Connect`/`MsgPeers` 拨号前在 `peersMu` 下原子检查并预占 `dialingAddrs`，`MsgHello` 按 `remoteID` 实施双向一致的确定性互拨裁决（小 `PeerID` 保留出站、大 `PeerID` 保留入站）并拒自连；`TestPEXThreeNodeAutoMeshDiscovery` 与 `TestAttackAndFlowBFTBootstrapCommitMempoolToMint` 断言恢复为严格 `== 2`，新增并发互拨对抗测试 `TestP1_11_PEXSimultaneousMutualDialDeduplicatesByPeerID`。**验收 `1f52e59`**：PEX 断言已恢复 ==2。**新阻断（PR #17 引入）**：按未认证的自报 `HelloMsg.PeerID` 去重，冒名即可踢掉或抢占诚实连接（eclipse 原语）。`SubmitTx` 直接保存调用方 `*Tx`，封块后调用方改字段即改动已封块体（不变量 #5）。地址表单源可填满（未做 addrman 分桶）。**Round-8 P1 #8（mempool O(log N) 索引最小堆 + 确定性工作量断言，待复验）**：`ledger/mempool.go` 新增 `pendingTailHeap`/`queuedHeap` 索引二叉最小堆并移除 `SubmitTx` 热路径上的线性发送者扫描与切片平移；删除墙钟 `1ms/5ms` 门禁文件，改以 `TestR8_P1_8_FullPoolSubmitTxDeterministicWorkBounds` 在 `N=512` 与 `N=4096`（全独立发送者与 `64×64`）下断言每次 `SubmitTx` 恰好 `1` 次 ML-DSA 验签、已有条目 `Tx.ID()` 重算 `0` 次、淘汰触及条目 `<= 4·log2(N)`（实测 `N=512: 30`、`N=4096: 39`，`1.30x` 非线性增长），墙钟延迟移至 `BenchmarkFullPool4096SubmitTx` 非阻塞 CI 告警作业；**Round-8 P0 #4 第一阶段 & Round-9 P0 #3（待复验）**：彻底移除认证前按未认证自报 `HelloMsg.PeerID` 断开/驱逐/拒绝连接的日蚀原语，将已握手连接上的重复 `MsgHello` 判为协议违规立即断连扣分，并限定 `incompatiblePeers` 仅记录本节点主动拨号地址 `dialedAddr`（隔离入站冒报 `ListenAddr`）；收录 `p2p/audit_r11D_r9dcopy_test.go`（原样收录 r9D 四条复现）与 `p2p/audit_r10D_repeathello_test.go` 全部通过，`sim/attack_scenarios_test.go` 将 `PeerCount()<=4` 移至 `waitUntil` 之后独立断言（双向 STS 认证去重由 SPEC PR #35 定义后落地）。**验收 `23cc2a3`**：#36 退回——`r8_p0_3` 测试仍有两条墙钟门禁；确定性门禁只量分配字节与堆内计数，审计在 SubmitTx / 快照发布 / 出块注入不分配内存的线性遍历，门禁全绿。裁决：计数须落在真实执行点（带计数迭代器 + AST 禁直接遍历）。#43 addrman 退回——peers.dat 以 JSON 序列化，16 MiB 上限装不下满表 81920 条，满表后永远无法保存。**验收 `f1b27a6`**：#36 退回——墙钟门禁已删，但计数门禁可被索引循环、别名等 11 种写法绕过，`forEachByID` 在生产代码中无调用；裁决改为类型封装，由编译器禁止直接遍历。#43 可合并（二进制 peers.dat 满表往返、IsRoutable 偏差已补）；第 12 轮对 `ADDRMAN_TEST_WINDOW` 的描述有误（架构师责任），碰撞处理按 Bitcoin `ResolveCollisions_` 另开 PR 对齐。`TestPEXThreeNodeAutoMeshDiscovery` 约 1.3% 偶发红（同时互拨无去重），待 v11 认证身份后按节点 ID 去重。**验收 `2b39aed`**：#43、#57 代码维持可合并，但合回 main 时在合并提交里改写了自己原有的说明，须逐字恢复后合并。**验收 `1f74b86`**：#43（`6704e78`）、#57（`4fbbc51`）可合并，状态表说明与升级说明已恢复，代码与原验收头一致；须在 #50 合并后的 main 上解冲突并复核。**验收 `5aad707`**：#57（`495dcc3`）已合并为 `9349725`，代码与原验收头一致。#43（`e50013f`）退回——解冲突正确，但新加的 `e50013f` 让致命停机与 `Close()` 共用一个 Once：先停机后 Close 不断开对端、不写 `peers.dat`，Close 途中触发停机则永久死锁；裁决：停机信号另用独立的 Once 并附回归测试，其余内容已通过、不再重审 |
| 引导委员会入创世 | 已实现+有测试 | `7ce0abe`：委员会排序定长编码进 `GenesisHash`（`SPEC-003 §3.8`），加载重算比对。**验收 `23cc2a3`**：规范 #35 的引导权重仍与 SPEC-003 §3.6「到期解锁」矛盾；裁决：两条解绑队列分写，引导权重设独立上限 `MaxBootstrapVotingPower`，SPEC-005 §5.2 写明 sunset 退出路径。**验收 `f1b27a6`**：规范 #35 退回——sunset 只要求 NOE 质押 ≥100 NOE 即一次性烧掉引导权重，可被单一质押者夺权或因 1/3 离线永久停链；genesis_hash 不提交 epoch 长度等参数，参数漂移检测不到。裁决：交接条件 + 线性递减 + 参数入 PolicyHash；genesis.json 整体进 genesis_hash。**验收 `2b39aed`**：规范 #35 R10 通过（GenesisDocHash 全量提交，独立复算一致，19 种参数漂移均改变 genesis_hash）；R9 退回——签名窗口取自不进 BlockHash 的 QC，状态根会分叉（改为 H+1 携带 LastCommit 并提交 LastCommitHash）；递减途中 >1/3 离线仍会永久停链（每步须检查活性余量）；1/3 上限只查合格集合，刻意少签的大户可绕过（分母改为全部已绑定 NOE 质押）。**验收 `1f74b86`**：规范 #35（`c8da4a9`）退回，LastCommitHash、块头布局、GenesisDocHash、规范化、1/3 集中度已定稿；余：testnet 签名窗口长于一个纪元，递减途中掉线仍永久停链（裁决：窗口不得超过一个纪元）；`ApplyBlock` 内窗口更新与日落评估先后未定，状态根会分叉（裁决：窗口更新为第一步）；第 14 轮活性余量公式把引导权重全部当作在线，有误（架构师责任），改为只计窗口合格的引导权重。main 既有漏洞：testnet / mainnet 无委员会创世的出块私钥可由公开字段推出，伪造块会被接受。#66（`3171e6a`）修复有效但夹带第 10 轮已退回的创世格式改动，退回拆分，现已关闭，由 #70 承接（待验收）；架构师书面批准仅含「公网拒绝无委员会创世、不保留公开派生私钥」的最小安全 PR 先于 #35 合并（启动准入，不改哈希与文件格式）。**验收 `5aad707`**：#70（`2eb94e6`）已合并为 `d7e9a53`，上一轮所记「无委员会创世的出块私钥可由公开字段推出」的漏洞已修：testnet / mainnet 在构造、加载、CLI、启动各入口拒绝无委员会创世，旧 data-dir 续跑同样拒绝，公网节点不再保留可推导私钥；有委员会的创世哈希与文件逐字节不变。规范 #35（`8e27745`）退回，仅余一处：新加的 256 验证者上限未定义按哪个集合计数，同块内先退后进会分叉，且先到先得可被约 24,800 NOE 占满；裁决：照 Cosmos `MaxValidators` 按 `ActivePower` 降序、地址升序取前 256 名，质押交易不因满员被拒，创世委员会同样限 256。其余全部定稿 |
| 赢家 Loss 验真 | 已实现+有测试 | Phase A7（E1）：`protocol/epoch.go` `FinalizeRatchetAndMint` 对所有赢家全量复算，作假者 100% 罚没 |
| 验证者罚没 / 解绑期 | 部分 | Phase A8（E2）+ Wire v8 + `5768855` + Round-5 P0 #2 `e39bc28`（待架构复验）：同 `(GenesisHash,H,R,Type)` 双签 100% 罚没（90% 销毁/10% 赏举报者，禁自举报），本地 WAL `fsync`；`CheckTxMempoolEligibility` 入池验签与 `ValidatorSetAtHeight[h]`、`(offender,height)` 去重、每块上限 `16/256KiB`、证据有效期严格 `< EpochDuration`（修差一）；**1 项残余缺口**：`ValidatorSetAtHeight` 未按解绑期裁剪。**验收 `83cc94d`**：入池与 `applyTx` 均验委员会成员+公钥、同块去重、每块上限在收块时执行、窗口与解绑边界无差一（解锁高度当块仍可罚）。新阻断：零余额女巫以零费、未来 nonce 提交真实证据，进 queued 队列永不执行却占住 `(offender,height)` 去重键（`ledger/mempool.go:240`），诚实举报与自动举报均被拒，queued TTL 64 块大于证据窗口，可无限续占。根因是证据走了账户 nonce 内存池；裁决照 CometBFT 改为区块独立 `Evidence` 字段与独立证据池（随 Wire v9 一并切换）。**Round-6 P0 #2 + Round-7 P0 #2（待复验）**：先改 `SPEC-003 §3.6/§4.1/§5.3`；已删除 `TxEquivocationEvidence`，新增独立 `Block.Evidence`、`BlockHeader.EvidenceHash`、独立已验证 `EvidencePool`（按 `(offender,height)` 去重、无 sender/nonce/fee、持续驻留直至入块或过期）及 `MsgEvidence (0x12)` gossip，罚没 90% 销毁 / 10% 归出块人（出块人即冒犯者时 100% 销毁）；`MsgEvidence` 仅对客观无效（`ErrInvalidEvidence`/`ErrUnknownValidator`）扣分且验签前严格按完整证据哈希去重（防伪造投毒）；补零余额女巫抗阻断、跨块持久化与精确哈希去重对抗测试（`ledger/a8_slashing_test.go`、`p2p/p0_3_wire_v8_equivocation_test.go`）。**Round-7 P2 #15（待复验）**：`advanceValidatorsForNextHeight` 按证据/解绑窗口（`EpochDuration`）裁剪 `validatorSetAtHeight`（基数严格 `<= EpochDuration`，使用 `ncrypto.SortedKeys` 满足不变量 #4）；`VerifyHeaders` 对裁剪窗口外的历史块改验 `ValidatorsHash`/`NextValidatorsHash` 链式衔接与 `QC` 绑定，`node/snapshot.go` 维护有界 `provenanceValSets`（上限 `MaxProvenanceBlockRange=256`）保障 provenance 证明不受裁剪影响；补 `TestP2_15_ValidatorSetAtHeightPrunedToEvidenceWindow`。**验收 `1f52e59`**：证据池按 `09b29f5` 落地：块级 `EvidenceHash` 7 种篡改全拒，(offender,height) 去重入状态根，10%/90% 整数精确，验证者集合裁剪对重放确定。**阻断**：证据有效性依赖当前质押（`ErrNothingToSlash`），一个最低质押验证者可塞满 256 槽池并使诚实证据被丢或延迟约一个证据窗口；`SubmitEvidence` 先做 2×ML-DSA 验签再做高度/成员检查，未来高度垃圾证据不罚分。创世委员会永不移出且无质押不可罚；默认静态 BFT 模式证据可入池但永不入块，罚没形同虚设 |
| 评估费 / 防免费席位抢占 | 仅设计 | 未实现：§6 E4（待 Phase B `SPEC-005`） |
| 免费席位作弊冷却 | 部分 | 已实现（架构事后批准，2026-12-09），`1559724`：作弊地址 8 纪元禁用零押金席位并入状态根；仅为辅助摩擦，主防线仍是 E4/E5 |
| Epoch 0 基线锦标赛（E5-a） | 仅设计 | 未实现：`SPEC-005 §1.1` 已批设计；未落地前禁止开放任何真币/主网价值网络 |
| 纪元时钟受共识约束 | 已实现+有测试 | Phase A3 + A9（E6）+ PBTS（`797cc82` 认可）：区块头单调时间戳、阶段最短时长、`p2p/bft_consensus.go` PBTS 窗口检查与 POL 豁免 |
| 考卷出块者零裁量 / 投毒有界 | 仅设计 | `SPEC-004` + `d17461d`（P1 #10，待验收）：`SPEC-003 §3.7` 已补齐 5 条校验规则与版本化 `ParamSetHash` golden；Phase B 账本代码仍冻结。**验收 `83cc94d`**：`SPEC-003 §3.7` 5 条规则齐全，无 Phase B 越界代码 |
| 逐文档评估 `EvaluateDocuments` | 部分 | `SPEC-004 §10 Step 5` + `79ac1c8`（P1 #10，待验收）：新鲜状态与 ScoreMask、按原始字节偏移切 4096B 批（与 `EvaluateRawBytes` 对齐）、`ByteCount` 仅计计分字节、`TraceRoot` 叶子绑定 `be32(idx)\|\|docRoot` 且根绑定 `be32(len)` 并更新 golden 与测试。**验收 `83cc94d`**：跨 4096 边界的多字节字符与 `EvaluateRawBytes` 对齐、无浮点、TraceRoot 绑定序号与叶数。缺口：末尾短批取 ceil 保留而 `EvaluateRawBytes` 取 floor 丢弃，二者不一致；`StepByteLens` 不入 TraceRoot，同 token 不同字节归属得同根不同 loss（已复现），欺诈证明隐患。**Round-7 P1 #8（待复验）**：`SPEC-004 §6.1` 已明文统一末尾短批保留规则（`ceil(totalRawBytes/BatchBytes)`）与 `StepByteLens` 绑定；`EvaluateRawBytes`（原生与 BPE 路径）与 `EvaluateDocuments` 共用 `aggregateRawByteBatches` 保留末尾短批并输出 `BatchByteCounts`；新增 `HashStepByteLens`（`nil` 与全 `1` 等价）绑定进单文档 `DocEvalResult.TraceRoot` 与多文档 `TraceRoot` 叶子 `be32(i)\|\|docRoot_i\|\|stepLensHash_i`；更新 `evalvm/testdata/spec004_eval_docs_golden_vectors.json` 并补 `TestP1_8_UnifiedTrailingBatchAndStepByteLensTraceRootBinding`。**验收 `1f52e59`**：与 `EvaluateRawBytes` 随机偏置差分 58 篇全等，尾批规则写入 SPEC-004 §6.1，StepByteLens 以定长编码入 TraceRoot（通过）。Phase C 前须修：跨批多字节 token 产生 0 字节批（§6.2 除零）；StepByteLens 求和无溢出检查，构造输入可 panic。**Round-8 P2 #11（待复验）**：`evalvm/documents.go` 新增 `MaxDocBytes=64KiB`/`MaxRawExamBytes=16MiB` 与 `StepByteLens` 溢出防截断校验，并在 `aggregateRawByteBatches`/`evaluateSingleDocument` 压紧剔除 `ByteCount==0` 空桶并连续重编 `BatchIndex`（消除跨批多字节 token 与全掩码桶导致的 SPEC-004 §6.2 除零）；`SPEC-004 §6.1` 补齐原生 256 字节模式首字节不预测规则、上限与非空批不变量；补 `evalvm/r8_p2_11_documents_adversarial_test.go` |
| `ParamSetHash` | 部分 | `protocol/exam_oracle_params.go` + `d17461d`/`152c7f9`（P1 #10，待验收）：已补齐子窗口/L2 版本/采样精度 Q62/引导门槛、版本前缀 `1` 与 golden 十六进制，并已接入 `NichePolicy.PolicyHash()`（`ExamRoot` 接入待 Phase B）。**验收 `83cc94d`**：字段齐全（29 字段敏感性测试）、golden、已被 `NichePolicy` 引用；`InterimDevnetDesktopPolicy` 子窗口 1200+240 块与 `FutureDelayBlocks=2` 自相矛盾，`Validate` 未交叉检查。**Round-7 P1 #7（待复验）**：`NichePolicy` 嵌入 `ExamOracleParams`，新增 `InterimExamOracleParams()`（`DataWindowBlocks=1 + BeaconRevealBlocks=1 == FutureDelayBlocks=2`，`64B×16` 过渡批参数）；`NichePolicy.Validate()` 与 `NewChainWithCommittee` 强制交叉校验 `DataWindowBlocks + BeaconRevealBlocks == PhaseDurations.FutureDelayBlocks`、`GenesisBootstrapThresholdNoets` 一致性、`ExamParamSetHash == ExamOracleParams.ParamSetHash()` 及 `schedule.ToPhaseDurations() == policy.PhaseDurations`。**验收 `1f52e59`**：PolicyHash v2 反射逐字段变异全部改变哈希，int 字段定宽 be64，LambdaQ48=0 被 Validate 拒、执行只读 policy（通过）。流程：Wire v10 规范与代码同提交、PR 开 6 分钟即合并，未经架构验收（事后验收内容通过） |
| HTTP 无托管签名（不变量 #8） | 已实现+有测试 | `b246d45`/`7531013`/`554a2dc`（`797cc82` 认可）：零代签端点与私钥、全局 CSRF/CORS/JSON 中间件、Dockerfile 默认绑 loopback；详见 [consensus-evidence.md §6](status/consensus-evidence.md#6-http-无托管签名不变量-8状态已实现有测试) |
| provenance 客户端可验证（P0 #6） | 部分 | `554a2dc` + `c5c6b89` + `fc8df5f`（P1 #7，待验收）：已删节点签名并标 `unverified_node_response`，已补 `qcDTO.Round`、`commit`/`reveal` 块头与 `TxRoot` Merkle 路径、`validator_set_chain_proof`（创世到 `H_final` 逐块头+QC+验证者集合变更证明）及 `cmd/noegesis-verify-proof` 离线全链核验与对抗测试（`SPEC-003 §5.3`）。**验收 `1e032bc`**：QC round、TxRoot 路径与块头已补。离线工具仍可被伪造（4 个复现）：验证者集合链式证明可省略（`cmd/noegesis-verify-proof/main.go:835`）；不区分静态/动态委员会；块头不承诺验证者集合，可漏报 Unstake/证据实现长程攻击；按证明方选的 Merkle index 去重，同一质押可计两次。根治照 CometBFT 轻客户端：块头承诺 `ValidatorsHash`/`NextValidatorsHash`。**验收 `83cc94d`**：代码未动，伪造未出示链式证明的赢家仍被接受（复现仍失败）；另 3 个伪造复现转为被拒，原因是 H+2 改变了出块人排程，并非修复。`e429eae`（未合入）的 Wire v9 规范方向正确，但轻客户端须改为 CometBFT 顺序验证（证明方给出完整 V_h，按上一可信头的 `NextValidatorsHash` 校验），不得重放质押交易自建集合。**Round-6 P1 #6（待复验）**：先改 `SPEC-003 §5.3`；轻客户端已改为 CometBFT 顺序验证（每步提供完整 `V_h`，校验 `Hash(V_h)==上一可信头 NextValidatorsHash` 与 `ValidatorsHash`，再用 `V_h` 验 `QC_h`，已删除 `validator_change_txs` 重放与出块人排程依赖）；`ValidatorSet.Hash()` 改含 `(Address,PubKey,VotingPower)` 且不含 `ProposerPriority`；块头纳入 `EvidenceHash`（316/321/348/353B，Python `export_hf_card.py` 已同步）；4 类伪造与覆盖测试均断言具体错误信息（`cmd/noegesis-verify-proof/main_test.go`）。**Round-7 P1 #6（待复验）**：`SPEC-003 §5.3` 先行补齐；`node/snapshot.go` 与 `cmd/noegesis-verify-proof` 在 `V_h` 未变高度省略 `validators` 字段并沿用上一步（证明体积降至 `O(#changes × |V|)`），显式空 `"validators": []` 与空委员会文件一律拒绝；仅传 `-bft-committee` 时强制要求同时传 `-genesis-file` 或 `-genesis-hash` 锚定 `GenesisHash`；校验 `pf.Epoch` 与 `commit`/`reveal` 交易及所在块头纪元一致；强制 `-min-peer >= 9`（`sign-release`、`node.Config`、`SetProtocolIdentity`）；补 `TestP1_6_Round7CompactValSetOmissionEmptySetGenesisAnchorAndEpochBinding` 与 `TestP1_6_MinPeerFloorEnforcedAtWireV9`。**验收 `a03748f`**：Wire v9 块头承诺 `TxCount`/`ValidatorsHash`/`NextValidatorsHash`，收块时校验；上轮 4 种伪造及 10 种新伪造（截断链证明、换创世、非成员签名延伸块、非 BFT 零哈希带 QC 等）均以正确原因被拒（断言错误信息），轻客户端集合与账本逐高度一致（通过）。仍须按第六轮裁决改为 CometBFT 顺序验证（`09b29f5` 规范已写，未合入）；当前 `ValidatorSet.Hash()` 只含地址与权重、不含公钥，与新规范不一致；仅给 `-bft-committee` 时 genesis_hash 由证明方提供；`pf.Epoch` 未校验。**验收 `1f52e59`**：v9 顺序轻客户端通过：上轮及新增 17 种伪造（省略已变集合、换公钥、等权替换、QC 混后续集合签名、恰好 2/3 等）均以正确原因被拒，公钥已入 `ValidatorSet.Hash`，`pf.Epoch`、numLeaves=0、`-min-peer` 下限已落实。**阻断**：①只给 `-genesis-hash` 不认证委员会，真实 genesis_hash + 攻击者单人委员会伪造链被判 ok；②导出端 hFinal>256 时静默省略链证明而校验端强制要求，主网任何一代都无法验证。`QuorumPower` 在总权重>2^63 时溢出（创世文件无上限） |
| 节点 HTTP 加固 | 部分 | `0345126`（P1 #9，已实现并补测试，待架构验收）：`-validator-seed` 拒收原始 64-hex 种子（仅允许演示 label）、密钥文件强制 `0600`/`0400`、`http.Server` 设 `ReadHeaderTimeout=10s`/`WriteTimeout=30s`/`IdleTimeout=60s`、SSE 加每 IP（IPv6 `/64`）并发上限 4 与每帧 5s 写超时。**验收 `1e032bc`**：`-validator-seed` 拒收 64-hex、0600 检查、ReadHeaderTimeout/WriteTimeout、SSE 每 IP 上限与逐帧写截止通过；缺 `ReadTimeout`，请求体 slowloris 36s 后连接仍挂（已复现）；权限检查先 stat 后读有竞态，应 open 后 fstat。**验收 `83cc94d`**：未动：仍无 `ReadTimeout`（请求体 slowloris 复现仍失败），密钥文件仍先 stat 后读。**Round-5 #10（待复验）**：`newNodeHTTPServer` 补齐 `ReadTimeout=15s` 且 `node.Handler()` 中间件对 POST/PUT/PATCH/DELETE 设置 `ResponseController.SetReadDeadline(DefaultBodyReadTimeout=15s)`，补齐真实 TCP Slowloris 请求体超时测试（`TestP1_9_HTTPServerConfiguresTimeouts`、`TestP1_10_SlowlorisBodyReadTimeoutTerminatesStalledPOST`）；`ValidatorKeyFromFile` 改为先 `os.Open` 再 `f.Stat()`（`fstat`）校验常规文件 + `0600` 权限 + `syscall.Stat_t.Uid == os.Geteuid()` 属主并仅从同一打开句柄读取（`node/keyfile_unix.go`）。**验收 `a03748f`**：仍无 `ReadTimeout`（请求体 slowloris 复现仍失败），密钥文件仍先 stat 后读；HTTP 在共识锁下全链验签见 BFT 行。**验收 `1f52e59`**：GET/SSE 已不拿 `n.mu`、只读快照，链长 ×10 各端点持平，快照 -race 下 178 万次不变量检查 0 违例；四项超时齐全，密钥 open 后 fstat。**阻断**：快照按全量状态重建——匿名 POST `/api/tx/submit`（含被拒交易）在 `n.mu` 写锁下重建，20 万账户时单次 103ms、刷提交时出块 1.15s；txID 索引写时复制按历史交易总量线性（100 万笔每块 49ms）；重放已上链交易会把其状态改写为 rejected。新"10× 行为测试"只放大空块，测不到状态规模 |
| WeightRootV2（SPEC-006 §6.1） | 部分 | `da18bd2`/`b5d8799` + `c9d8231`（P1 #10–#11，待验收）：Go/Python/JS 三语言统一空根 `noegesis/v0/merkle-empty`、拒收 `numTensors==0` 与 `.noe` v2 尾部字节、`SPEC-006 §6.1`/`§6.1.1` 与 `SPEC-001 §3` 已更新、`sim` 解析炸弹已覆 v2 并断言具体错误、golden 已补逐块叶子哈希与 `.noe` v2 字节 SHA-256；**1 项残余缺口**：行开证明无链上调用方（待 Phase C）。**验收 `83cc94d`**：尾部字节、0 张量三语言均拒绝；但 Program 内尾随字节 Go/JS 拒绝、Python 接受（`sdk/python/noegesis_miner.py:209` 未解析 program），违反 `SPEC-006` MUST (e)；非 UTF-8 name 与 `NameLen<=1024` 三语言不一致。**Round-7 P1 #6（待复验）**：删除 `evalvm/weight_root_v2.go` 的 `numLeaves==0` 兜底分支，`VerifyChunkOpening`/`VerifyRowOpening` 要求校验方传入 `numTensors>0` 并直接调用 `crypto.VerifyMerkleProofAt` 执行 RFC 6962 审计路径核验（`storage/das.go` 同步传入 `len(m.ChunkHashes)`），补 `numTensors==0` 与错误 `numTensors` 对抗测试。**Round-7 P1 #10（待复验）**：`SPEC-006 §6.1.1` 明文统一三语言拒收清单；`miner/codec.go` 补 `utf8.Valid` 校验（编解码同步限 `<=1024` 与合法 UTF-8）；`sdk/python/noegesis_miner.py` 新增 `decode_program` 完整解析字节码并强制 `NameLen<=1024`、合法 UTF-8、`ProgLen`/`NumTensors` 边界与 `Program` 零尾随字节；`site/vm.js` 改用 `TextDecoder("utf-8",{fatal:true})` 并补 `NameLen<=1024`/`MaxProgramBytes`/`MaxBrainTensors`/uint32 乘法防溢出校验；补三语言对齐测试（`miner/codec_golden_test.go` `TestP1_10_NOEV2StrictValidationParity` 与 `sdk/python/test_weight_root_v2.py` 9 组非法向量 + 1024B 边界）。**验收 `1f52e59`**：numLeaves=0 分支已删、改调 `VerifyMerkleProofAt`（通过） |
| 考卷加权采样（SPEC-004 附录 A） | 部分 | `d17461d`（P1 #10，待验收）：已重写为 Turner 2010 Q62 `log2` + 128 位交叉乘排序 + `SHA256(Seed\|\|ContentHash)` 平局键，删去绝对化措辞，并补 100 万文档卡方权重测试（`chi2=1.4000`，`df=3`）。**验收 `83cc94d`**：Q62 `log2` 实测最大误差 1 ULP、单调；但实现只在 `_test.go`，无库代码；`w>=2^60` 时 128 位交叉乘溢出且参数未约束 `MaxDocBytes` 上限；spec 仍写 "ungrindable"（Seed 最后揭示者仍有 1 bit 偏置）；卡方测试只检验首抽边际概率（25 万次 4 选 1，p≈0.7），不能作为无偏证据。**Round-7 P1 #9（待复验）**：采样实现已移至 `protocol/exam_sampling.go` 纯函数库（`NegLog2Q62`/`CompareWeightedKeys`/`RankWeightedDocs`/`SelectWeightedDocs`，不接入账本、Phase B 保持冻结）；`ExamOracleParams.Validate()` 与采样函数强制 `MaxDocBytes < 2^60`（`MaxExamDocBytesBound`）；`SPEC-004` 附录 A 删除 `"ungrindable"` 并明确说明最后揭示者 1 bit 扣留偏置；更新首抽边际检验描述并新增全排列无放回多抽分布检验 `TestSpec004AppendixAMultiSelectWithoutReplacementDistribution`（24 种 4-排列 `df=23` 与 12 种 `k=2` 有序对 `df=11`）。**验收 `1f52e59`**：已移入 `protocol/exam_sampling.go` 纯函数，未接账本；MaxDocBytes<2^60 边界有测；"ungrindable" 已删并写明末位揭示者 1 bit 偏置；独立无放回多选 χ² p≈0.69（通过）。首抽 χ² 测试未走生产函数 |

---

## 6. 代币经济模型审计（现行代码实况与 `8dbbad1` 遗留问题跟踪）

### 6.1 现行参数与无封顶指数提取供给推演（按 `protocol/params.go`、`protocol/monetary.go` 现行公式）

| 参数 | 现行代码值 | 稳定符号定位 |
|---|---|---|
| 总量上限 $U_0$ | `21,000,000 NOE`（1 NOE = $10^8$ noets） | `protocol/monetary.go` (`MaxSupplyNOE`) |
| 发行公式（SPEC-005 §2.3，无单期封顶） | $R = U_t \cdot (1 - \beta^n)$，其中 $\beta = 1 - \alpha \cdot w_c$、$\alpha = 1/256$、$n = r / r_{\text{unit}}$、$r = \ln(L_{\text{base}} / L_{\text{new}})$ | `protocol/monetary.go` (`ComputeEpochReward`) |
| 最小铸币门槛 $r_{\min}$ / 标准单位步长 $r_{\text{unit}}$ | `RMinQ16 = 328`（约降 0.50%）/ `RUnitQ16 = 3361`（约降 5.00%，$\ln(1/0.95) \approx 0.051285$） | `protocol/params.go` (`RMinQ16`, `RUnitQ16`) |
| 档位权重 $w_c$ | Edge `25%`（`2500 bps`）/ Desktop `35%`（`3500 bps`）/ Flagship `40%`（`4000 bps`） | `protocol/monetary.go` (`LambdaQ48*`) |
| 提交押金 / 挑战押金 | `100 NOE` / `50 NOE`（固定名义值，尚待 E4 缩放） | `protocol/params.go` (`BondFloorNoets`)、`monetary.go` |
| 罚没分配 / 手续费分配 | 罚没 50% 销毁 + 50% 挑战者（双签为 90% 销毁 + 10% 举报者）；手续费 50% 销毁 + 50% 出块者 | `protocol/monetary.go`、`ledger/tx.go` |
| 验证者最低质押 / 免费席位 | `100 NOE`；每纪元最多 8 免费席位，基础 PoW 12 bit | `ledger/tx.go`、`protocol/genesis.go` |
| 纪元长度 | 主网 10,080 块（按 60s/块约 7 天）；测试网/开发网 10 块 | `ledger/block.go` (`DefaultMainnetSchedule`) |

**无单期封顶下的单纪元释放与"移植暴利"实算表**（$U_0 = 21{,}000{,}000\ \text{NOE}$，$\alpha = 1/256$，$r_{\text{unit}} = 3361/65536$）：

| 场景（$L_{\text{base}} \to L_{\text{new}}$） | $r = \ln(L_0/L_1)$ | $n = r/r_{\text{unit}}$ | Edge（25%）铸币（占总量） | Desktop（35%）铸币（占总量） | Flagship（40%）铸币（占总量） |
|---|---:|---:|---:|---:|---:|
| 1 标准步（$n=1$，损失降 5%） | `0.0513` | `1.00` | `20,511 NOE`（`0.10%`） | `28,716 NOE`（`0.14%`） | `32,818 NOE`（`0.16%`） |
| devnet 实测（`8.000 → 3.965 bpb`） | `0.7019` | `13.69` | `278,959 NOE`（`1.33%`） | `389,577 NOE`（`1.86%`） | `444,681 NOE`（`2.12%`） |
| 开源小模型移植（`8.000 → 2.000 bpb`） | `1.3863` | `27.03` | `547,364 NOE`（`2.61%`） | `762,440 NOE`（`3.63%`） | `869,159 NOE`（`4.14%`） |
| 强 Edge 模型移植（`8.000 → 1.500 bpb`） | `1.6740` | `32.64` | `659,152 NOE`（`3.14%`） | `917,158 NOE`（`4.37%`） | `1,044,969 NOE`（`4.98%`） |
| 极端压缩（`8.000 → 0.500 bpb`） | `2.7726` | `54.06` | `1,080,460 NOE`（`5.15%`） | `1,497,198 NOE`（`7.13%`） | `1,702,345 NOE`（`8.11%`） |
| 极限比值（$L_{\text{base}}/L_{\text{new}} = 1000$） | `6.9078` | `134.69` | `2,589,502 NOE`（`12.33%`） | `3,534,204 NOE`（`16.83%`） | `3,988,350 NOE`（`18.99%`） |
| 成熟期真实进步（`1.684 → 1.650 bpb`） | `0.0204` | `0.40` | `8,159 NOE`（`0.04%`） | `11,423 NOE`（`0.05%`） | `13,056 NOE`（`0.06%`） |

> **关键风险结论**：取消单期封顶（E9）消除了"拆分藏私"套利，但也把**从 8 bpb 均匀创世基线移植公开模型**的冷启动暴利从旧规则的 `20,508 NOE`（`0.10%`）放大到 **`659,152 NOE`（Edge `3.14%`）至 `917,158 NOE`（Desktop `4.37%`）**，且走免费席位时零押金成本。因此 **E5-a（纪元 0 基线锦标赛）是唯一根本缓解，且已写入 §4 主网与公开激励网硬门槛**。

### 6.2 经济审计问题清单（基线 `8dbbad1` 发现 + 当前状态）

- **E1 [P0] 押金与奖励差了两个数量级，带押金的赢家可以谎报 Loss** — **当前状态：已止血（Phase A7，`protocol/epoch.go` `FinalizeRatchetAndMint`）**
  - 原风险：在无封顶公式下，若仅复算 1% canary，作弊者用 100 NOE 押金即可企图骗取数十万 NOE（较原 `20,508 NOE` 风险更大）。
  - 现状：交互式二分上线前，**所有带押金与无押金赢家一律全量复算**，作假者 100% 罚没并递补诚实亚军。Phase C 乐观验证上线后须同步落实随奖励缩放的押金公式（`SPEC-006`）。
- **E2 [P0] 验证者质押不承担任何风险** — **当前状态：核心已解决，1 项残余缺口（Phase A8 + `5768855`）**
  - 现状：已实现 `TxEquivocationEvidence`（100% 罚没质押与解绑中资金，90% 销毁/10% 赏举报者，禁自举报）、解绑期队列、`priv_validator_state.json` 防双签 WAL 及冲突票自动生成证据广播。残余缺口：`ValidatorSetAtHeight` 尚未按解绑期裁剪。
- **E3 [P0] "铸币 → 质押 → 出块权 → 控制考卷 → 再铸币"的中心化正反馈** — **当前状态：未解决（Phase B `SPEC-004` + `SPEC-005`）**
  - 根本解是 Phase B 的出块者对考卷零裁量，辅助措施为单验证者投票权上限与创世委员会退出计划。
- **E4 [P0] 评估成本由全网承担，提交者几乎零成本** — **当前状态：未解决（Phase B `SPEC-005`）**
  - 1559724 已加 8 纪元作弊免费席位冷却作为辅助摩擦，但根治仍需不退还的按 Gas 评估费与按最低哈希排序的免费席位分配。
- **E5 [P1] 发行曲线高度前置，奖励的是"移植"而不是"进步"** — **当前状态：E5-b 已实现，E5-a 未实现（Phase B `SPEC-005 §1.1`）**
  - E5-b 对数相对改进公式已落地；E5-a 纪元 0 基线锦标赛尚未实现（已列为 §4 主网/公开激励网硬门槛）。
- **E6 [P1] 纪元时钟不受共识约束** — **当前状态：已解决（Phase A3 + A9 + PBTS，架构验收 `797cc82` 认可）**
  - 区块头时间戳严格单调、四阶段共识最短时长门槛及验证者侧 CometBFT PBTS 窗口检查均已落地并通过对抗测试。
- **E7 [P1] 验证者没有可持续收入** — **当前状态：未解决（Phase B `SPEC-005`）**
  - 依赖 E4 评估费机制。
- **E9 [P1] 单期封顶会鼓励藏私、分期释放** — **当前状态：已解决（`SPEC-005 §2.3` + `protocol/monetary.go` `ComputeEpochReward`）**
  - 已改为路径无关的指数式提取 $R = U \cdot (1 - \beta^n)$ 并取消单期封顶。
- **E8 [P2] 其他（开源矿池分账、未开放档位透明表述）** — **当前状态：未实现（长期观察）**

### 6.3 已拍板的决策（2026-12-08，规范见 `spec/SPEC-005-TOKENOMICS.md`）

| 编号 | 决策 |
|---|---|
| E5-a | 创世基线 = 上线时最强的公开 Edge 模型，通过"纪元 0 基线锦标赛"公开选出；锦标赛零奖励，提名需可复现编译 |
| E5-b | 奖励按**对数相对改进** $r = \ln(L_{\text{base}} / L_{\text{new}})$ 计算（严格可加，拆开提交不多拿） |
| E7 | 验证者收入 = 评估费 + 手续费，**不从铸币中切分**；评估费不退还，进入按质押分配的验证者池 |
| 显著性 | 铸币要求批均值法下置信下界 ≥ 0（$Z=3$，至少 32 批 × 4 KiB） |
| E9 | 铸币公式改为对储备的指数式提取，奖励与拆分方式无关，取消单期封顶 |
| 数据分成 | 每次成功铸币的 5% 按计分字节分给考卷数据贡献者，被截尾的批不参与分成（`SPEC-004 §7.2`）；验证者仍不分铸币 |

### 6.4 代币经济设计原则（以后的改动都要对照）
1. **作恶的期望收益必须为负**：任何押金都要和它所担保的最大收益同一量级，不能用固定名义值。
2. **谁消耗算力谁付费**：评估成本不能外部化给全网。
3. **铸币只奖励协议上线之后产生的进步**：创世基线必须是当时最强的公开模型。
4. **铸币权和共识权之间要有防火墙**：在出块者对考卷零裁量之前，不能宣称去中心化。
5. **时间来自共识**：所有和"时间"有关的经济参数（纪元、窗口、解绑期）都必须由共识校验。

---

## 7. 给研发（Antigravity）的工作约定

PR 流程、先 SPEC 后实现、对抗性测试与诚实措辞规则以 [`AGENTS.md`](../AGENTS.md) §3–§4 为唯一权威来源（不再在本节重复定义）。补充原则：遇到与本文架构方向冲突的需求时，**停下来回到架构评审**，不要自行“兼容实现”。
