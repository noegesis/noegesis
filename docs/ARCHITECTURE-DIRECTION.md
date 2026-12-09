# Noegesis 架构方向与守则（Architecture North Star）

> 维护者：架构负责人（Claude）。研发执行：Google Antigravity。
> 本文是**方向文件**，不是功能清单。任何与本文冲突的 PR，先改本文再改代码。
> 基线快照：`8dbbad1`（2026-12-08，v0.9.0）。

---

## 0. 一句话定位

**Noegesis 的唯一护城河是「智能证明（PoI）」这一个机制：不可作弊的考卷 + 可复验的确定性打分 + 开源棘轮的铸币经济。**

BFT 共识、抗量子账户、P2P、Explorer、SSE、发布签名——全部是**商品化基础设施**，做到"正确、够用、照抄成熟设计"即可，不是创新点，不配占用主要研发周期。

判断任何一项工作值不值得做，只问一句：**它是否让"考卷更不可作弊 / 打分更可复验 / 棘轮更激励相容"？** 不是，就排到后面。

---

## 1. 现状诊断（基于 `8dbbad1` 的代码审计）

### 1.1 已经站住的部分（要保护）

| 能力 | 证据 | 评价 |
|---|---|---|
| 纯整数确定性 VM（SPEC-001/002） | `evalvm/`，跨核数/ISA golden vector，CI 三平台 | ✅ 项目最硬的资产 |
| HF → `.noe` 编译 | `miner/hf_import.go`，Qwen2.5-0.5B / SmolLM2 实跑 | ✅ 证明"吸收开源生态"可行 |
| 七阶段状态机由区块高度驱动 | `ledger/chain.go:241-340, 535-640` | ✅ 框架正确 |
| 全节点复算 canary、复算赢家全卷 | `protocol/epoch.go:571, 863` | ✅ 不信任矿工自报 |
| 交易验签 + nonce 防重放 | `ledger/chain.go:680-690` | ✅ |
| QC 验签/去重/门限 | `ledger/bft.go:221-253` | ✅ |
| 工程健康 | go1.27.2：`go vet` 0 警告；`go test ./...` 全绿（~19s）；`-race -short` 无 data race | ✅ 测试绿 ≠ 机制成立，见 §1.2–1.4 |

### 1.2 宣称与实现的差距（白皮书/README 超前于代码）

| 白皮书宣称 | 实际 | 证据 |
|---|---|---|
| O(log T) 交互式二分欺诈挑战 | **桩**：链上 O(T) 全量重跑，再对本地数组二分；`TxChallenge` 无检查点载荷 | `epoch.go:719-780`, `chain.go:722` |
| Layer 1 多源现实考卷，去中心化一致 | **由 proposer 单点决定**：分歧时直接采纳 proposer 的 bundle；artifact 无来源证明 | `p2p/bft_consensus.go:451-470` |
| Layer 2 形式化真理题 | **未接共识**，仅展示/CLI；题目是一两位数算术，不构成智能门槛 | `miner/formal_exam.go:140-235` |
| Layer 3 市场悬赏 | **绕过区块直接改本地账本** → 状态分叉 | `node/node.go:443`, `node/server.go:119` |
| Merkle DAS 防扣留 | **本地自证**：刚 PutBrain 再自己抽样 | `protocol/epoch.go:555, 606` |
| 数十 GB 模型分发 | 矿工提交路径把整个 Brain 塞进 `TxReveal`，帧上限 **16 MiB** | `p2p/wire.go:21`, `ledger/tx.go:143` |

### 1.3 共识层硬伤（P0，必须先修）

1. **共识路径里有外部 HTTP**：`applyBlock` 在 `H_exam` 调 `ExamProvider`（`ledger/chain.go:660`），后者可能联网抓 Atom feed（`node/node.go:342+`）。
2. **共识路径里有墙钟**：cutoff 兜底用 `time.Now()`（`node/node.go:337` 附近）。
3. **状态改动绕过区块**：悬赏 HTTP API 直接改 `chain.Ledger`。
4. **BFT 锁无解除路径**：单阶段投票 + `votedHeight` 锁，view change 不携带锁证明（无 Tendermint POL），proposer 崩溃/作恶可致该高度永久卡死。

### 1.4 机制层的根本问题（决定项目成败）

**A. 考卷预言机问题被"proposer 说了算"掩盖了。**
proposer 同时可能是矿工。他在 `H_commit` 后**已知自己锁定的模型**，可以向考卷里塞入"时间戳晚于 cutoff、但专门让自己模型压缩率高"的文本。这是**定向投毒**，比白皮书 §7.1 讨论的"往公网灌水"成本低几个数量级。只要这条路径存在，PoI 的"不可作弊"就不成立。

**B. ΔL 没有统计显著性。**
现网考卷 1536 字节（`node/node.go:310`），突破门槛固定 0.02 nat/byte（`protocol/monetary.go:51`）。粗估：逐字节配对损失差的标准差在 ~1 nat 量级时，1536 字节的标准误 ≈ 0.026 nat/byte，**与门槛同量级**——等于用抛硬币决定铸币。门槛必须由考卷长度和配对方差推出，而不是常数。

**C. 验证成本决定了档位能否存在。**
纯整数 CPU 评估 Qwen2.5-0.5B ≈ 49 tok/s。一份 1 MiB 考卷 ≈ 25 万 token ≈ 85 分钟（0.5B）；7B 约一天；旗舰档在"全节点复算"模式下不可能。**真实的乐观执行 + 交互式二分**不是锦上添花，而是 Desktop/Flagship 档存在的前提。

**D. 赢家画像要想清楚。**
后置现实考卷本质奖励的是"**知识新鲜度 × 压缩能力**"。最优策略是"截止前一刻用最新爬取数据持续训练"+"第一时间移植 HF 新模型"。这与"永续进化"的叙事一致，但要接受：早期铸币大部分会流向**移植者和数据管道**，而不是架构创新者。是否需要在考卷中提高 Layer 2（推理）的权重来平衡，是经济设计问题，要显式决策，不要默认。

---

## 2. 不可违反的共识不变量（硬规则）

所有进入 `ledger/`、`protocol/`、`evalvm/`、以及被 `applyBlock` / `VerifyCandidateBlock` 调用的代码，必须满足：

1. **零 I/O**：不得联网、不得读写文件（持久化在共识外层做）。外部世界只能以**签名交易**的形式进入链。
2. **零墙钟**：不得调用 `time.Now()`；时间只来自区块高度/区块头。
3. **零浮点**：保持现有 AST 零浮点门禁，并扩展到 `ledger/`、`protocol/`。
4. **确定性遍历**：不得依赖 map 迭代顺序；任何遍历先排序。
5. **唯一状态入口**：账本状态只能由 `applyTx` / `applyBlock` 修改。HTTP API 只能构造并广播交易，不得直接改状态。
6. **共识状态全进状态根**：epoch 内部状态（候选、阶段、挑战）要么进入状态根，要么证明可由区块重放唯一推出。
7. **不自研共识算法**：BFT 采用已发表并有形式化分析的算法（Tendermint 含 POL / HotStuff），逐条对照论文实现，不做"简化版"。

建议用测试固化 1–4：例如 `go vet` 自定义分析器或 import 白名单测试，禁止上述包在共识目录出现 `net/http`、`os`、`time.Now`、`float32/64`。

---

## 3. 诚实原则（项目资产，不是公关问题）

本项目对标比特币白皮书，**可信度是核心资产**。当前存在"版本号与宣称超前于实现"的问题（一天内 v0.1→v0.9；"100% 物理不可透题""已实现 O(log T) 二分"等措辞对应的是桩代码）。

规则：
- 白皮书 / README / SPEC 中每一条能力宣称，必须在 §5 的**实现状态表**里有一行，状态只能是 `已实现+有测试` / `部分` / `桩` / `仅设计`。
- 状态不是 `已实现+有测试` 的能力，对外文案必须带限定词。
- 版本号：在满足 §4 "主网门槛"之前，冻结在 `0.x`，minor 版本只在**机制层**里程碑完成时递增，不因 UI/文案/基础设施递增。

---

## 4. 路线图（按依赖排序，不按热度排序）

### Phase A — 共识卫生（先做，阻塞一切）
- [x] 悬赏改为链上交易类型（`TxBountyCreate/Settle`），或暂时从节点移除。（Phase A1：已从节点移除链下改账本端点，`protocol/bounty.go` 保留作库）
- [x] `ExamProvider` 移出共识路径：共识只校验"区块中已包含的考卷数据"，抓取/组装放到提议前的外层。（Phase A2：`H_exam+1` 区块体嵌入 `BlockExamPayload`，上限 `256 KiB`，`ledger/` 与 `protocol/` 零回调零 I/O）
- [x] 去除共识路径中的 `time.Now()`。（Phase A3：已将考卷 cutoff 锚定到 `Block[H_commit].Header.TimestampUnix` 并加入区块头单调+步长上限校验）
- [x] 加入 §2 的不变量门禁测试。（Phase A4：`ledger/invariants_test.go` 静态扫描 `ledger/`、`protocol/`、`evalvm/` 全部非测试源码，零白名单拒绝 `net*`/`os*`/`io/ioutil`/`time.Now`/`float32`/`float64`/浮点字面量/随机源）
- [x] 建立 §5 实现状态表，修正白皮书 §9 中对桩能力的表述。（Phase A6：已同步 `README.md`、`WHITEPAPER.md` 中英 §9 与 §5 实现状态表，移除“物理不可背诵”等无论证绝对表述）
- [x] 经济安全止血（§6）：`[x]` E1 所有赢家一律全量复算（Phase A7）；`[x]` E2 双签罚没加解绑期（Phase A8）；`[x]` E6 校验时间戳（Phase A3）与阶段最短时长（Phase A9）。

### Phase B — 考卷预言机重新设计（项目成败所在）
**规范已起草：`spec/SPEC-004-EXAM-ORACLE.md`（2026-12-08）。** 相对下列原始方向，有三处修正：
- 来源证明不进共识。共识只能证明内容在截止**之后才上链**，不能证明内容在截止之后才**写成**；白皮书公理二要照此改写。
- 防投毒不靠身份上限（可以开小号绕过），改靠**截尾配对比较**加上**按字节收取、全部销毁的数据费**。
- 随机种子改为验证者先承诺后揭示的信标，不再用未来区块哈希，因为出块者可以免费挑选（研磨）区块哈希。

原始方向：
- **数据即交易**：在 `(H_commit, H_exam)` 窗口内，任何人可提交付费的"考卷素材承诺"（内容哈希 + 来源元数据 + 押金），内容本体走 DA。
- **proposer 零裁量**：`H_exam` 的考卷 = 由 `blockhash(H_exam)` 对素材池**随机抽样**得出，proposer 不能挑选。
- **单贡献者上限**：每地址/每来源占比封顶，定向投毒的影响有界且有成本。
- **来源证明**：优先使用自带可验证时间与签名的来源（如带签名的 git commit、可校验的发布记录），无法证明的来源降权。
- **Layer 2 提升为真正的智能题**：题目难度要随基线自适应提高；接入共识前先证明"小程序无法秒解"。
- **显著性规则**：铸币条件改为"配对逐字节 ΔL 的置信下界 ≥ ΔL_min"，考卷长度由目标置信度反推。
- **SPEC-005 代币经济**（§6 的 E3/E4/E5/E7）：评估费、免费席位分配、创世基线、相对改进奖励或自适应 ΔL_ref、验证者收入来源、单个验证者投票权上限。

### Phase C — 可扩展验证
**规范已起草：`spec/SPEC-006-OPTIMISTIC-VERIFICATION.md`（2026-12-08）。** 要点：
- 采用四级逐层分割挑战（token 步 → 指令 → 叶子 → 单个元素），每轮切 16 段，最多约 11 轮。链上最终只需复算一个输出元素，复算成本与模型大小无关。
- `WeightRootV2` 支持按行打开权重；揭示交易只带清单，权重本身走 p2p 分块传输；增加强制数据可用性（DA）抽检。
- 用三重机制破解"没人愿意花钱检查"的问题：排在后面的候选者有挑战赢家的动机、押金随奖励缩放、随机审计。截尾计分让小范围作假没有收益，所以抽检 8 批就能高概率发现有意义的作假。
- Edge 档暂时保留全量复算；Desktop / Flagship 档必须采用乐观验证才能开放。
- [ ] 真正的交互式二分：链上多轮 `TxBisect`（中点检查点承诺）+ 超时判负 + 单步重放裁决。验证者默认**不**复算全卷。
- [ ] 大模型分块提交：`TxReveal` 只带 `ArchHash/WeightRoot/manifest`，权重走分块 DA；真正的网络侧 DAS 抽样（由非提交者节点通过 p2p 拉取被抽中的分片）。

### Phase D — 只开 Edge 档的公开测试网
- 只开放 Tier 0（≤2 GiB），跑真实多纪元，设置红队赏金。
- Desktop / Flagship 档在 Phase C 的验证成本被实测证明可承受之前**不开放**。

### 明确降级 / 冻结的方向
- Explorer、Synapse Pulse SSE、Cloudflare Worker、术语重命名、营销页：**冻结新功能**，只修 bug。
- P2MR 三叶账户、发布清单签名：保持现状，不再扩展。

### 主网门槛（全部满足才允许讨论 1.0）
1. §2 不变量门禁全绿；2. 考卷中 proposer 零裁量；3. ΔL 显著性规则上线；4. 交互式二分在链上跑通且有对抗测试；5. Edge 档公开测试网连续 ≥N 个纪元无分叉、无误铸；6. 第三方安全审计。

---

## 5. 实现状态表（每次 PR 更新；最近一次架构验收：`797cc82`，2026-12-09）

| 能力 | 状态 | 证据 / 备注 |
|---|---|---|
| SPEC-001/002 确定性 VM | 已实现+有测试 | `evalvm/`，golden vectors |
| 共识不变量 AST 门禁 | 部分 | P0 #5：`ledger/invariants_test.go` 升级为 `go list -deps -json` 传递闭包扫描（覆盖 `ledger/`、`protocol/`、`evalvm/` 及全部传递可达本地包 `crypto/`、`storage/`）+ 默认拒绝的标准库导入白名单（零外部依赖）；禁止共识包及 `p2p/` 出现 `.s`/`.c`/`cgo` 与 `import "C"`；禁止 `json.Unmarshal`/`(*json.Decoder).Decode` 方法值与空接口解码；不变量 #4 拦截 map 遍历内未立即排序的任意切片 `append` 与字符串 `+`/`+=` 拼接（并顺手修复 `ledger/chain.go` 与 `storage/store.go` 3 处）；`p2p/bft_consensus.go` 的 `time` 豁免收窄到显式函数白名单；不变量 #5 删掉函数名黑名单，改为不导出 `protocol.Ledger`、`protocol.EpochEngine` 与 `ledger.Chain` 全部可变共识状态字段（仅提供只读 getter，由 Go 编译器强制保证）；附全部 9 类审计绕过对抗回归测试。**验收 `797cc82`**：传递闭包白名单、禁 `.s`/cgo、状态字段不导出已落地，原 9 类按原写法关闭 8 类。仍可绕过：build 标签（闭包只按宿主 GOOS/默认标签计算）；共识包导出的函数变量被 `node/` 注入 `time.Now`；`p2p` 非 `bft_` 同包 helper 调墙钟（按函数豁免失效）；白名单整包放行 `runtime`/`sync`/`crypto`（含 `crypto/rand`）及 `json` 接口调用；`go` 语句与 `sync.Map` 的调度序；map 遍历 5 种变体。不变量 #5 仍可经 getter 返回的可写别名在 `node/` 改状态（`Validators()`、`Tip().Header`、`ActiveEpochBaseline().Weights`、`EpochHistorySnapshot()`） |
| HF → .noe 编译 | 已实现+有测试 | `miner/hf_import.go` |
| 七阶段状态机 | 已实现 | `ledger/chain.go`, `protocol/epoch.go` |
| canary 全节点复算 / 赢家全卷复算 | 已实现 | `epoch.go:571, 863` |
| 交互式二分挑战 | 桩（规范已出：SPEC-006） | 链上 O(T) 重跑 |
| Layer 1 考卷去中心化一致 | 部分 | Phase A2 已将考卷字节移入 `H_exam+1` 区块体、移除共识 I/O 与 `ExamProvider`；P0 #3 已删除 `CanonicalRealityCorpus` 作为出卷来源（`testnet`/`mainnet` 未配 `-reality-feeds` 时节点拒绝以 proposer 身份出卷，返回 `ErrRealityFeedsRequired`；配置了 feed 但后置素材不足时进入零铸币停滞纪元并退还押金）。**已知缺口（Phase B `SPEC-004` 根治）**：仍由 proposer 本地拉取与判定，单个 proposer 仍可用空考卷（nil `ExamPayload`）否决整个纪元铸币，且素材时间戳与来源真实性未入共识。**验收 `797cc82`**：`CanonicalRealityCorpus` 已从非测试路径移除；但 testnet/mainnet 上未配 feed 的 proposer 在 `H_exam+1` 直接放弃提案（`node/node.go:687` → `p2p/bft_consensus.go:1022`），全部未配则永久停链，仓库自带的两个 testnet compose 正是如此；配了 feed 但拉取失败时却走 nil 卷继续出块，两条路径不对称 |
| Layer 2 形式化题 | 部分 | 未接共识、难度过低 |
| Layer 3 悬赏 | 仅设计 | Phase A1 已移除节点链下改账本端点；`protocol/bounty.go` 保留作库，上链交易待 SPEC |
| DAS 防扣留 | 桩 | 本地自证（84b5d95 改为按需 4 KiB 块证明，仍只对本地 store 抽样）；`storage/das.go:100 VerifyChunkProof` 不绑定被请求的块号，拿块 0 可应答块 5；验收 `797cc82` 复现仍未修（块 0 的证明可应答块 68，`node/server.go:498` 对外暴露） |
| 大模型提交/分发 | 未实现 | 16 MiB 帧上限 |
| ΔL 统计显著性 | 部分 | SPEC-005 Step 1：`evalvm` 4096 B 分批输出 + `protocol/monetary.go` 128 位批均值检验与路径无关对数相对奖励（含跨平台 golden vectors）；`protocol.PolicyForNetwork` 已统一单一策略来源，`NichePolicy.PolicyHash()` 已进入 `GenesisHash`、`genesis.json` 与 `MsgHello` 握手比对（`SPEC-003 §3.8 & §4.2`）。**缺口**：`devnet`/`testnet` 过渡期仍跑 `InterimDevnetDesktopPolicy`（`B=64, n_b≥16`），`SignificanceMinBatches=0` 仍可关闭门禁；计分集仍为未截尾全卷、按 token 步分批（SPEC-004 §6 未接入）；L 域拆分误差超出 §2.4 的 100 noets 界（相对误差约 1e-6）；`ComputeEpochReward` 仍读全局 `RMinQ16/RUnitQ16`、λ 按 TierID 写死，`WeightBps`/`AlphaDenom` 入哈希但无人读取（PolicyHash 承诺的参数 ≠ 实际执行的参数）；λ、`MaxFreeEntrySlots`、`SlashBurnBps`、冷却期、阶段时长、`ParamSetHash` 未入 PolicyHash；无 golden；改 HelloMsg/StateRoot 未升协议版本 |
| BFT | 部分 | Phase A5（P0 #1）：补齐 `SPEC-003 §4.5` 全部 6 项条件（`ProposalMsg.POLPrevotes` 传输、`Block.QC` 不入 `BlockHash` 且 `QC.Round` 与 `Header.Round` 分离、确定性加权轮询 `ProposerForRound`、`ValidatorSetAtHeight[h]` 映射、投票与提议全字段载荷绑定 `GenesisHash`、`bft_sign_state.go`/`bft_consensus.go` 不变量豁免范围），升级 Wire `v8`（`CurrentProtocolVersion = 8`，移除 `MsgVote`/`MsgViewChange`，新增 `MsgPrevote`/`MsgPrecommit`），按 Tendermint 2018（`arXiv:1807.04938v3` Algorithm 1）实现两阶段锁定/POL 解锁、`f+1` 跳过轮次与落盘锁状态 WAL，通过安全、锁后崩溃恢复、POL 解锁、伪造 POL 拒绝全部对抗测试。**验收 `797cc82`**：Alg.1 锁定/有效值/跳轮、POL 传输与校验（4 种伪造 POL 均被拒）、QC 不入 BlockHash、全字段签名载荷、PBTS 均通过。阻断：① 重启不从 WAL 恢复轮次（`p2p/bft_consensus.go:213`），而 WAL 拒绝低于已签轮次的签名（`bft_sign_state.go:174`），全体重启即永久停链（已复现）；② 第 0 轮 proposer 取 `hash(height, prevHash)`（`ledger/bft.go:131`），不是 CometBFT 跨高度持久化的 ProposerPriority，上一任 proposer 可 grind 连任并审查证据交易（已复现）；③ `DefaultMinPeerVersion=1`，v7 节点仍能握手；④ 收到冲突票静默丢弃，不自动生成证据 |
| 状态根 | 部分 | 扁平哈希，无 Merkle 证明；epoch 内部状态未入根 |
| mempool / p2p 抗 DoS | 部分 | 0c90430/44f41bb + P0 #4：原子 ApplyBlock（克隆+交换）、Hello 前门禁、GetBlocks 128 块上限、wire 模糊测试；`ledger/mempool.go` 按 go-ethereum `txpool` 语义拆分为可执行 `pending`（4096）与未来 nonce `queued`（1024，按块高 TTL `64` 块过期），强制最低手续费（`1000` noets，零押金冷启动豁免）、满池按 128 位整数 `fee/byte` 驱逐、同 nonce RBF 须 ≥10% 加价、区块强制笔数（`2048`）与字节（`8 MiB ≤ MaxFrameBytes/2`）上限，通过 64 地址未来 nonce 堵塞对抗测试；`p2p/peer.go` 交易仅在入池成功后标 `seenTx`、仅对客观无效（错签/畸形）扣分不因状态竞争封诚实节点、`GetBlocks` 先检范围再按请求区间推送考卷包、每 IP 限流/封禁按 IPv6 `/64` 聚合。**验收 `797cc82`**：pending/queued 分离、最低费、RBF 加价、IPv6 /64、GetBlocks 先查范围均通过。阻断：① 入池只查单笔余额，出块时驱逐中间 nonce 后，后续 nonce 不降级到 queued，成为不付费的永久僵尸（8 账户制造 16 笔，已复现）；② 满池驱逐不排除提交者本人，会制造自身 nonce 缺口；③ `syncMempoolView` 每次提交都对全池重算 `tx.ID()`，满池单次提交约 51ms 且持 `chainMu`，queued 链式 RBF 不付费即可独占锁；④ queued 交易 RBF 会重置 TTL；⑤ 被拒交易不缓存、`MsgTx` 不限速，同一笔可无限重放触发验签；`ErrInvalidPublicKey` 不扣分 |
| 引导委员会入创世 | 已实现+有测试 | 7ce0abe：委员会排序定长编码进 `GenesisHash`（`SPEC-003 §3.8`），加载时重算比对；仓库未钉死官方 `GenesisHash`，靠握手发现分叉 |
| 赢家 Loss 验真 | 已实现+有测试 | Phase A7（E1）：`protocol/epoch.go` Stage 7 对所有带押金与无押金赢家一律全量复算，作假者 100% 罚没并递补诚实亚军 |
| 验证者罚没 / 解绑期 | 部分 | Phase A8（E2）+ P0 #1/2：`ledger/bft.go` 投票与提议签名均绑定 `GenesisHash`；`TxEquivocationEvidence`（`0x08`）按 Wire `v8` Tendermint 规则认定"同一 `(GenesisHash, Height, Round, VoteType)`、不同 `BlockHash`"（合法跨轮 POL 解锁不罚没），校验 `ev.Height` 当时委员会与公钥、禁自举报，100% 罚没质押与解绑中资金（90% 销毁 / 10% 赏举报者）；`p2p/bft_sign_state.go` 落盘 `fsync` 防双签与锁状态 WAL（WAL 缺失拒绝启动，须显式 `init-validator-state` 且跳过当前进行中高度；`DataDir` 为空禁止签名）。**残余缺口**：`ValidatorSetAtHeight` 尚未按解绑期裁剪 |
| 评估费 / 防免费席位抢占 | 未实现 | §6 E4 |
| 免费席位作弊冷却 | 已实现（架构事后批准，2026-12-09） | 1559724：作弊地址 8 纪元禁用零押金席位，`FreeSlotBanUntilEpoch` 入状态根；仅为辅助摩擦（可换地址），主防线仍是 E4/E5 未实现项；流程违规：实现者自行写入 SPEC-005 |
| Epoch 0 基线锦标赛（E5-a） | 未实现 | SPEC-005 §1.1 已批设计；WHITEPAPER/README 的 Epoch 0 表不得写 "Proof" / "windfall eliminated" |
| 纪元时钟受共识约束 | 已实现+有测试 | Phase A3 + A9（E6）+ P0 #1：区块头时间戳严格单调递增（已删除多余的 `7200s` 单块步长上限以支持 >2h 停机恢复）、`H_commit` 截止锚点、四阶段共识最短时长门槛、`EpochSchedule.Validate` 校验，以及验证者侧严格 CometBFT PBTS 窗口检查（`proposalTime ∈ [now−PRECISION−MSGDELAY, now+PRECISION]`，仅在 `p2p/bft_consensus.go` 对 `ValidRound == -1` 的新提议生效，POL 重提议 `ValidRound >= 0` 豁免 PBTS，不进 `applyBlock`）（`SPEC-003 §3.5 & §4.5`）；实测通过锁定后旧时间戳 POL 恢复、3h 停机恢复、连续推进时间戳无法提前进入 `H_exam` 三项对抗测试（架构验收 `797cc82` 认可；活性依赖 BFT 行的阻断项） |
| 考卷出块者零裁量 / 投毒有界 | 仅设计 | SPEC-004；`TxExamData`/信标交易格式已入 `SPEC-003 §3.7` 但缺 5 条校验规则（每发送者上限、最低费、每块字节上限、每纪元单次承诺、PowTicket 绑定 ContentHash），无代码 |
| 逐文档评估 `EvaluateDocuments` | 部分 | SPEC-004 §10 Step 5：新鲜状态、ScoreMask、T10 并行一致已有测试；**按 token 步而非原始字节分批**（BPE 大脑无法配对比较），文档 TraceRoot 未绑定叶子数 |
| `ParamSetHash` | 部分 | `protocol/exam_oracle_params.go` 覆盖 §9 全部参数；漏子窗口/L2 生成器版本/采样常量/引导门槛，无 golden 值，无调用方 |
| HTTP 无托管签名（不变量 #8） | 已实现+有测试 | b246d45 + P0 #5（`7531013`）+ P0 #6：全局中间件（跨域 POST 403、非 JSON 415、无通配 CORS、DNS rebinding 防护）；**零 devnet 例外**（已删全部 8 个节点代签/操控路由与 `n.Accounts` 私钥，所有交易统一 `noegesis-wallet` 客户端签名经 `POST /api/tx/submit` 广播；`Dockerfile` 默认仅绑 `127.0.0.1`）；`/api/brain/provenance` 不再用共识/节点密钥签名，改为返回链上 `BlockHeader`/承诺揭示交易/BFT `QC` 供客户端自验（`SPEC-003 §5.3`），SDK 已删 `node_attested_*` 标签，已回退 `site/` provenance 面板与 SSE `source_meta`（保留创世钉扎豁免）（架构验收 `797cc82` 认可：23 条路由无收种子/代签端点，CORS 与 Content-Type 由统一中间件实施，Dockerfile 默认绑 loopback） |
| provenance 客户端可验证（P0 #6） | 部分 | 554a2dc：节点签名、SDK `node_attested_*` 标签、site 面板与 `source_meta` 已移除。但 QC DTO 缺 `round`，走 POL 时客户端无法重建签名载荷；commit/reveal 未附 TxRoot Merkle 路径和所在块头，节点可伪造；验证者集合变更无证明；SDK 自标 `qc_unverified` |
| 节点 HTTP 加固 | 未实现 | `-validator-seed` 仍接受真实种子（`node/bft_runner.go:32`）；密钥文件不查 0600；`cmd/noegesis-node/main.go:745` 用裸 `http.ListenAndServe`，无 ReadHeaderTimeout/WriteTimeout；SSE 只有全局上限 64，无每 IP 上限和写超时 |
| WeightRootV2（SPEC-006 §6.1） | 部分 | da18bd2/b5d8799：Go/Python/JS 三语言 golden 一致、行开证明对抗测试齐，已进入承诺/揭示与 `BaselineWeightRoot`；**空 Merkle 根 Go 用 `merkle-empty`、SPEC-003/Python/JS 用 `merkle-null`（b5d8799 回归）**；`.noe` v2 解码接受尾部多余字节；`.noe` v2 容器格式未入规范；`sim/adversarial_test.go` 解析炸弹仍写 v1，未覆盖 v2；行开证明尚无链上调用方。**阶段纪律**：Phase A 未关即实现 Phase C，未经批准 |
| 考卷加权采样（SPEC-004 附录 A） | 驳回待修 | Q16 量化随池规模放大权重偏差，约 2⁻¹⁶ 概率 key=0；平局按可研磨的 ContentHash 打破；改为 Q62 log2 + 128 位交叉乘比较 + 种子相关平局键 |

---

## 6. 代币经济模型审计（2026-12-08，基线 `8dbbad1`）

### 6.1 现行参数（代码实况）

| 参数 | 值 | 位置 |
|---|---|---|
| 总量上限 | 21,000,000 NOE，1 NOE = 10^8 noets | `protocol/monetary.go:14-20` |
| 每纪元释放上限 | 剩余储备 / 256 × 档位权重 | `monetary.go:69-107` |
| 突破门槛 ΔL_min / 满额参考 ΔL_ref | 0.02 / 0.50 nat/byte（固定绝对值） | `monetary.go:51-52` |
| 提交押金 / 挑战押金 | 100 / 50 NOE（固定名义值） | `monetary.go:54-55` |
| 罚没分配 | 50% 销毁，50% 给挑战者 | `monetary.go:29` |
| 手续费 | 50% 销毁，50% 给出块者 | `ledger/tx.go:48`, `chain.go:250` |
| 验证者最低质押 | 100 NOE，按质押加权投票 | `ledger/tx.go:44` |
| 免费席位 | 每纪元 8 席，基础 PoW 12 bit | `protocol/genesis.go`, `ledger/tx.go:40` |
| 纪元长度 | 10,080 块（**假设** 60 秒/块 = 7 天） | `ledger/block.go:36-44` |

供给推演：当前只有 Edge 档在运行（权重 25%），**首纪元最多释放约 20,508 NOE**，按 7 天纪元算，释放一半总量的半衰期约 13.6 年；三档都开放时，首纪元约 82,031 NOE，半衰期约 3.4 年。

### 6.2 问题清单（按严重度）

**E1 [P0] 押金与奖励差了两个数量级，带押金的赢家可以谎报 Loss**
- 只有零押金的赢家会被全量复算（`protocol/epoch.go:857-872`）；带押金的赢家按自报的 `ClaimedFullLoss` 计算 ΔL 并铸币，揭示阶段只校验了约 1% 的 canary 子卷。
- 账面上：谎报成功可获得最多约 20,508 NOE，失败只损失 100 NOE 押金；挑战者的收益是 50 NOE，却要付出全卷重算的成本。**只要被挑战的概率低于约 0.5%，作弊的期望收益就是正的。**
- 根治方向：
  - 交互式二分上线之前，**所有赢家一律全量复算**。
  - 二分上线后，押金必须随奖励缩放：押金 ≥ β × 自报 ΔL 对应的奖励；挑战者按罚没额分成，并且分成要覆盖重算成本。

**E2 [P0] 验证者质押不承担任何风险**
- 双签（equivocation）没有罚没；`TxValidatorUnstake` 立即解锁（`ledger/chain.go:830-849`），没有解绑期。
- 后果：作恶后立刻退出就没有任何损失，PoS 的安全预算实际为 0。
- 根治方向：引入双签证据交易并罚没；设置解绑期，至少覆盖一个完整纪元（包括挑战窗口）。

**E3 [P0] "铸币 → 质押 → 出块权 → 控制考卷 → 再铸币"的中心化正反馈**
- 早期第一个赢家几乎持有全部流通量，可以单独超过 2/3 的质押权重。
- 当前考卷由出块者决定（§1.4-A），控制了出块就能定向投毒考卷，持续赢下铸币。创世验证者由运营者自己指定（`BootstrapValidators`），在第一枚 NOE 出现之前，共识实际掌握在创始方手里。
- 根治方向：
  - 根本解是 Phase B 的"出块者对考卷零裁量"，只要这一点没做到，其他措施都只是缓解。
  - 辅助措施：限制单个验证者的投票权上限；公开创世验证者名单以及退出计划。

**E4 [P0] 评估成本由全网承担，提交者几乎零成本**
- 每个揭示的候选都要被所有节点复算 canary。诚实但没有胜出的提交者押金全额退还；判定为垃圾的阈值是"比基线差 0.05 nat 以上"，所以**直接复制基线提交可以零成本消耗全网算力**。
- 8 个免费席位按先到先得分配，12 bit PoW 只需几毫秒，开局就可以被抢光，真正的零币研究者反而进不来。
- 根治方向：
  - 引入**不退还的评估费**，按 Gas 计价，支付给执行评估的验证者。这同时解决了 E7 的验证者收入问题。
  - 免费席位的 PoW 难度要和评估成本挂钩，并改为"纪元内按最低哈希排序"分配，不再先到先得。

**E5 [P1] 发行曲线高度前置，奖励的是"移植"而不是"进步"**
- 创世基线是均匀分布 8 bpb（≈5.5 nat/byte）。第一个把 HuggingFace 模型移植过来的人能拿到约 4 nat/byte 的 ΔL，直接领满额；而成熟期一次真实进步（例如 1.684→1.65 bpb，ΔL≈0.024 nat/byte）只能领约 5% 的额度。
- 结果：最大的一笔铸币归最先移植开源模型的人，通常是熟悉工具链的团队或内部人。**名义上零预挖，实际上接近预挖。**
- 根治方向（需要决策）：
  - 创世基线直接设为"上线时最强的公开 Edge 模型"，由公开流程编译，哈希写进创世块，去掉移植带来的意外红利。
  - 奖励改为按**相对改进**计算（ΔL / L_baseline），或者用类似比特币难度调整的方式，让 ΔL_ref 随近 K 期赢家的 ΔL 自适应调整。ΔL_min 的显著性门槛保持不变，见 §1.4-B。

**E6 [P1] 纪元时钟不受共识约束**
- 出块间隔由本地参数 `-bft-interval` 决定，区块时间戳不做任何校验。纪元按块数计算，验证者可以加速出块：每单位真实时间的发行量变多，"截止之后的现实窗口"被压缩到接近 0，第一层考卷随之失效。
- 根治方向：校验时间戳（单调递增、不超过父块时间加上限），并且阶段推进同时满足**块数和最短时长**两个条件，比如 H_exam 必须在 H_commit 区块时间之后至少 24 小时。

**E7 [P1] 验证者没有可持续收入**
- 验证者只拿 50% 手续费，没有出块奖励，却要承担繁重的评估工作。早期手续费接近 0，理性参与的只剩矿工和内部人，这又加重了 E3。
- 根治方向：主要靠 E4 的评估费；是否从每次铸币里切一小部分给验证者（例如 10%），需要决策，因为这和"只有智能证明才能铸币"的叙事有张力。

**E9 [P1] 单期封顶会鼓励藏私、分期释放（2026-12-08 发现，已修入 SPEC-005 §2.3）**
- 原规则 `min(1, r/r_ref)` 把单期奖励封顶为 1 份额度。一个相当于 6 份额度的突破一次交出只能领 1 份；拆成 6 期每期交一点，能领约 6 份。白皮书说的"非凹奖励防藏私"只在单次改进小于封顶线时成立。
- 修复：改为对储备做指数式提取 `R = U·(1 − β^n)`。这样怎么拆分领到的总额都一样，一次交出成为弱占优策略。n = 1 时与原规则完全一致，并且不需要再设封顶。

**E8 [P2] 其他**
- 每个档位每纪元只有一个赢家，回报方差大，必然出现"矿池"。这可以接受，但应提前设计开源合作分账的链上原语，而不是让中心化矿池自发形成。
- "60% 铸币权留给小算力赛道"的说法目前没有兑现，因为只有 Edge 档在运行。未开放档位的额度留在储备里，不会消失，这点没问题，但对外表述要如实。

### 6.3 已拍板的决策（2026-12-08，规范见 `spec/SPEC-005-TOKENOMICS.md`）

| 编号 | 决策 |
|---|---|
| E5-a | 创世基线 = 上线时最强的公开 Edge 模型，通过"纪元 0 基线锦标赛"公开选出；锦标赛零奖励，提名需可复现编译 |
| E5-b | 奖励按**对数相对改进** r = ln(L_base / L_new) 计算。它严格可加，拆开提交不会多拿；直接用 ΔL/L 会奖励拆分提交，所以弃用 |
| E7 | 验证者收入 = 评估费 + 手续费，**不从铸币中切分**；评估费不退还，进入按质押分配的验证者池 |
| 显著性 | 铸币要求批均值法下置信下界 ≥ 0（Z=3，至少 32 批 × 4 KiB） |
| E9 | 铸币公式改为对储备的指数式提取，奖励与拆分方式无关，取消单期封顶 |
| 数据分成 | 每次成功铸币的 5% 按计分字节分给考卷数据贡献者，被截尾的批不参与分成（SPEC-004 §7.2）；验证者仍不分铸币 |

### 6.4 代币经济设计原则（以后的改动都要对照）
1. **作恶的期望收益必须为负**：任何押金都要和它所担保的最大收益同一量级，不能用固定名义值。
2. **谁消耗算力谁付费**：评估成本不能外部化给全网。
3. **铸币只奖励协议上线之后产生的进步**：创世基线必须是当时最强的公开模型。
4. **铸币权和共识权之间要有防火墙**：在出块者对考卷零裁量之前，不能宣称去中心化。
5. **时间来自共识**：所有和"时间"有关的经济参数（纪元、窗口、解绑期）都必须由共识校验。

---

## 7. 给研发（Antigravity）的工作约定

1. **一个 PR 一件事**，PR 描述里写清：改了哪个不变量相关代码、对应 §5 哪一行、状态如何变化。
2. 动 `ledger/ protocol/ evalvm/ p2p/bft_*` 的改动，必须附带**对抗性测试**（作恶者视角），不只是 happy path。
3. 不得在没有 SPEC 的情况下新增链上交易类型或改变线协议；先提 SPEC 变更。
4. 提交信息与文档避免绝对化措辞（"100%""物理上不可能""uncheatable"），除非有形式化证明。
5. 遇到与本文冲突的需求，停下来回到架构评审，不要自行"兼容实现"。
