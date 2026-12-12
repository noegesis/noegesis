(() => {
  "use strict";

  const CONTENT = {
    zh: {
      nav_play: "体验 AI",
      nav_start: "如何参与",
      nav_exp: "进化记录",
      nav_faq: "常见问题",
      nav_mech: "技术资料",
      hero_kind: "开源 AI 网络",
      hero_title: "让每个人都能改进 AI",
      hero_subtitle: "大家用同一套题比较 AI，区块链记录成绩。获胜的模型公开分享，任何人都能在它的基础上继续改进。",
      cta_play: "立即体验",
      cta_join: "我能做什么",
      hero_note: "手机或电脑都能试，无需注册和安装。",
      s_play_num: "01  /  亲自试试",
      s_play_title: "同一句话，谁猜得更准？",
      s_play_lead: "三个模型边读边猜接下来会出现什么。选个例句，或换成你自己的话。",
      play_label: "输入一句话",
      play_run: "比一比",
      play_presets_lbl: "换个例子",
      sun: "日出",
      music: "音乐",
      numbers: "数数",
      play_honest_note: "文字只在你的设备上处理。模型更熟悉英文，目前还不能聊天。",
      score_help: "猜得越准，记录这句话需要的空间就越小。以随机猜的空间为 100%，横条越短越好。",
      model_details: "查看模型详情、验证或下载",
      join_num: "02  /  一起参与",
      join_title: "你想从哪里开始？",
      tri1_tag: "不用写代码",
      tri1_title: "分享你的发现",
      tri1_desc: "哪句话让你意外？把不含隐私的例句和结果带到社区，和大家一起找原因。",
      tri1_btn: "去 GitHub 讨论 ↗",
      tri2_tag: "手机就能做",
      tri2_title: "检查模型文件",
      tri2_desc: "看看你拿到的模型和公开版本是否一致。选一代模型，点「一键验真」就能检查。",
      tri2_btn: "去验证模型 →",
      tri3_tag: "适合开发者",
      tri3_title: "改进下一代 AI",
      tri3_desc: "下载开源模型，在电脑上训练新版本，先在本地测试它能否超过上一代。",
      tri3_btn: "查看开发指南 →",
      s8_title: "第一次来，可能想问",
      basic_q0: "这里的 AI 能和我聊天吗？",
      basic_a0: "目前不能。它们学的是根据前面的文字预测下一个字节。你可以把这当作一场接龙比赛，看看哪一代更懂这句话的规律。",
      basic_q1: "我输入的句子会被拿去训练吗？",
      basic_a1: "不会。比较在浏览器里完成，输入的内容不会上传。想让社区看到你的发现，需要你自己去讨论区分享。",
      basic_q2: "为什么有时旧模型表现更好？",
      basic_a2: "一句话只能测出模型在这句话上的表现。正式比较会让新旧模型做同一套题，用整套题的成绩来判断有没有进步。",
      basic_q3: "参与需要买币吗？",
      basic_a3: "体验模型、验证文件和参与社区讨论都不需要钱包或代币。项目目前处于测试阶段，在这里试用不会获得代币。",
      learn_title: "深入了解",
      nav_sec: "安全与验签",
      cta_wp: "阅读白皮书 ↗",
      contribute: "贡献代码 ↗",
      gen_cli_head: "先在电脑上运行本地节点（需要 Git 和 Go 1.27+）",
      node_open: "启动后在浏览器打开 http://127.0.0.1:8090/ 。旧版 v0.9.0 已停止支持。",
      train_guide: "训练与参赛指南 →",
      network_guide: "测试网接入说明 ↗",
      learn_genesis: "如何在电脑上运行节点、训练模型？",
      learn_mechanism: "模型如何评分，为什么要公开？",
      learn_economics: "每轮比赛如何进行，奖励如何计算？",
      learn_prototype: "查看历代模型的测试记录",
      "learn_advanced-faq": "技术问答与待解决的问题",
      more_links: "项目链接与协议规范",
      hero_meta: "测试网",
      pm_verify: "模型文件指纹",
      pm_bpb: "平均每字节所需比特（越低越好）",
      pm_heat_lbl: "逐字节预测结果（绿色表示更准，红色表示偏差更大）",
      gloss_summary: "术语速查 · bpb、开源棘轮、节点与免费席位",
      glossary: [
        { k: "bpb（每字节比特数）", v: "衡量 AI 预测下一个字节有多准。随机乱猜是 8.000 bpb，越低代表越聪明。注意：每期考卷不同，只能在「同一张考卷」上比较新旧冠军！" },
        { k: "ΔL（净熵减）与 μnat", v: "同一张考卷上「旧冠军得分 − 新冠军得分」的净进步量（1 bpb ≈ 693,147 μnat）。只有 ΔL 达标才会铸造 NOE。" },
        { k: "开源棘轮（Open-Source Ratchet）", v: "像单向棘轮一样只进不退：谁赢了奖励，就必须把完整模型永久开源，下一轮所有人免费站在新冠军肩膀上继续改进。" },
        { k: "节点（Node / 神经元）", v: "运行在电脑上的客户端软件（noegesis-node），负责同步账本、验证模型真伪和本地推理。" },
        { k: "验证者（Validator / 皮层）", v: "负责出块和 2/3+ BFT 共识签名的节点。新用户需先通过挖矿获得 ≥100 NOE 后本地签名质押加入。" },
        { k: "实时事件流（SSE / 突触脉冲）", v: "替代老式区块链轮询 RPC 的实时推送通道，让网页秒级看到测试网最新高度、考卷和进化记录。" },
        { k: "Q16.16 纯整数 & gas/byte", v: "验收时禁用浮点数，用固定小数位整数运算，目标是让符合规范的纯整数实现算出一致分数（已在 CI 的 5 个 OS/arch 目标上通过黄金向量验证）；gas/byte 是单字节计算成本上限。" },
        { k: "0-NOE 免费槽（SPEC-003）", v: "每个纪元重置并永久保留 8 个免费参赛席位，零持币新手用几毫秒 CPU 微 PoW 门票即可代替 100 NOE 押金参赛。" }
      ],
      play_audit_btn: "一键验真",
      play_dl: "下载当前 .noe ↓",
      pm_ratio: "无损压缩倍数",
      pm_top_lbl: "Top-5 下一个字节预测分布（Q16.16 纯整数输出）",

      genesis_steps: [
        {
          tag: "STEP 01 · BLOCK #0",
          title: "零预挖创世与基座 M₀",
          body: "创世块流通量为 0 NOE，仅锚定公开时间戳与极简均匀分布基座 M₀（ByteM0-Uniform，8.000 bpb），任何人本地零下载即可复现起跑线。"
        },
        {
          tag: "STEP 02 · FIRST NOE",
          title: "创世微 PoW 门票替代押金",
          body: "每纪元永久保留 8 席 CPU 微 PoW 免费门票（SPEC-003），零持币矿工（进化者 / Evolver）无需买币即可挑战 M₀ 并铸造第一批 NOE。"
        },
        {
          tag: "STEP 03 · JOIN NOW",
          title: "启动节点、持久化钱包并接入",
          body: "先用 devnet 在自己的电脑上测试。请妥善保管数据目录中的钱包文件。公开网络接入条件请查看测试网说明。"
        }
      ],
      bisect_drawer: "展开交互演推：乐观二分欺诈挑战模拟器（O(log₂ T) 单步裁决）",
      sec_drawer: "展开查看：四大对抗攻击面防御 & 六大诚实未解前沿难题",
      eras: [
        { tag: "Era 01 · 原子稀缺", title: "商品货币（黄金）", body: "锚定地质稀缺性，抗伪造但清算迟缓，本身是静止资本，不产生任何知识复利。" },
        { tag: "Era 02 · 主权信用", title: "现代法币", body: "锚定税收与法律强制，清算高效，但结构性面临任意超发稀释与中心化政治捕获。" },
        { tag: "Era 03 · 热力学增熵", title: "比特币（PoW）", body: "锚定可验证的哈希做功，首次实现去信任货币；但算力支出在物理上纯属废热耗散。" },
        { tag: "Era 04 · 信息负熵", title: "Noegesis（PoI）", body: "锚定可验证的信息熵减：每一枚 NOE 都对应人类对世界压缩率与真理认知的不可逆跃升。", highlight: true }
      ],
      svg_ratchet_cap: "图 1：开源棘轮（实线）vs 闭源巨头围墙（虚线）。无突破纪元严格零增发；每次达标突破（含新架构更替）永久抬升全人类免费公共基线。",

      s2_num: "SECTION 02 · 五大第一性原理公理",
      s2_title: "五大第一性原理公理",
      s2_lead: "每一条公理都对应一条不可妥协的物理、信息论或密码学约束，不依赖任何中心化委员会或善意假设。",
      axioms: [
        {
          idx: "AXIOM 01",
          title: "压缩即智能（Compression Is Intelligence）",
          body: "在真正未知的未来数据上降低交叉熵 Loss，在信息论上等价于实现更高无损压缩率，并直接最小化模型分布与真实世界之间的 KL 散度。",
          formula: "L(M; D) = -(1/N) · Σ ln P_M(x_i | x_<i) = H(P*) + D_KL(P* || P_M)"
        },
        {
          idx: "AXIOM 02",
          title: "时间之箭防背题（The Arrow of Time）",
          body: "进化者必须在 H_commit 前锁死候选大脑；考卷完全由 H_commit 之后才诞生的公开现实流，以及未来区块哈希 blockhash(H_commit + k) 现场生成的形式化数学/代码验证题组成，从物理因果上杜绝背题。",
          formula: "seed_t = SHA256(blockhash(H_commit + k) || epoch_t),  k > 0"
        },
        {
          idx: "AXIOM 03",
          title: "训练自由、纯整数确定性验收（Deterministic Truth）",
          body: "链下训练不限算法与硬件（BF16/FP8/进化搜索/神经符号）；全网验收运行在纯整数定点张量沙箱（SPEC-001）下，零浮点、固定规约顺序，已在 CI 的 5 个 OS/arch 目标（linux/amd64、linux/arm64、darwin/arm64、darwin/amd64、windows/amd64）上验证 Loss_int64 一致。",
          formula: "qmul(a, b) = sat32((int64(a) * int64(b)) >> 16)   →   Loss_int64 ∈ ℤ (micro-nats)"
        },
        {
          idx: "AXIOM 04",
          title: "开源棘轮（The Open-Source Ratchet）",
          body: "Commit-Reveal 绑定进化者地址、架构哈希与权重默克尔根防抢跑；仅当超越基线 ΔL ≥ ΔL_min 时铸币；领奖对价是胜出大脑永久开源并立即成为下一纪元的新起跑线 M_t。",
          formula: "C_i = SHA256(\"noegesis/v0/commit\" || addr_i || tier || epoch || arch_hash || weight_root || nonce)"
        },
        {
          idx: "AXIOM 05",
          title: "快慢解耦（Decoupled Ledger & Evolution）",
          body: "快层采用原生抗量子极简账本（FIPS 204 ML-DSA-65 + SHA-256）负责排序、时间戳与微支付；慢层（7–14 天一纪元）负责金丝雀快筛、确定性评估、乐观二分挑战与铸币发行。",
          formula: "Fast Layer: ML-DSA-65 + SHA-256 (seconds)  ⊥  Slow Layer: PoI Epoch Ratchet (7–14 days)"
        }
      ],

      s3_num: "SECTION 03 · 跨越百年的进化能力",
      s3_title: "确保「永远可以进化」的三项基因",
      s3_lead: "今天的 Transformer 终将过时。Noegesis 从协议底层拒绝把任何单一时代的模型结构或算力规模写死。",
      genes: [
        {
          title: "01 · 架构本身也可进化",
          body: "SPEC-001 绝不写死注意力或特定层，而是定义带 Gas 与内存硬上限的纯整数计算沙箱。进化者提交「架构程序 + 权重」的完整可执行大脑，更优新范式自然淘汰旧架构，无需硬分叉。"
        },
        {
          title: "02 · 多尺度算力生态位",
          body: "按推理算力预算划分端侧、桌面级与旗舰档三条帕累托前沿赛道并行发奖，防止兆瓦级巨头通吃，持续孵化人人本地可跑的主权超级智能。"
        },
        {
          title: "03 · 三层可演化考卷",
          body: "世界压缩流 + 未来哈希播种的形式化真理题（数学证明/代码验证）+ 人类与 Agent 用 NOE 发布的市场悬赏流，引导公共智能向真实科学、工程与前沿问题持续进化。"
        }
      ],
      th_tier: "生态位档位",
      th_hw: "目标硬件",
      th_role: "生态使命",
      th_share: "奖励权重 w_c",
      tiers: [
        ["Tier 0 — 端侧极速档 (Edge)", "手机 / 笔记本 / 本地 Agent", "主权个人智能、极致压缩与架构效率突破", "25%"],
        ["Tier 1 — 桌面级档 (Desktop)", "消费级工作站 / 单卡节点", "普惠开发者与自主 Agent 开源主力基座", "35%"],
        ["Tier 2 — 旗舰档 (Flagship)", "开放科研集群", "冲击世界建模与科学发现的绝对能力前沿", "40%"]
      ],

      s4_num: "SECTION 04 · 纪元共识流程",
      s4_title: "七阶段纪元状态机（点击各阶段演推）",
      s4_lead: "每个算力生态位在每期纪元内严格按以下七步确定性推进，将防背题、防抄袭、防垃圾与低成本裁决耦合为一个闭环。",
      stages: [
        {
          num: "01", short: "盲承诺", name: "Stage 1 · 盲承诺（Commit）", window: "[H_start, H_commit]",
          desc: "矿工将离线训练好的可执行大脑计算 arch_hash 与 weight_merkle_root，连同个人地址和随机盐打包哈希，用 ML-DSA-65 签名上链并锁仓押金 B_i ≥ B_min。",
          inp: "ML-DSA-65 签名承诺 C_i + NOE 押金",
          inv: "截止前零权重泄露，彻底切断当期抢跑可能",
          def: "防御：当期抄作业、内存池抢跑"
        },
        {
          num: "02", short: "未来现实", name: "Stage 2 · 未来现实（Future Reality）", window: "(H_commit, H_exam]",
          desc: "截止高度之后，真实世界产生新的开源代码 PR、论文与公开数据；同时在 H_commit + k 取未来区块哈希作为熵源，程序化生成形式化数学与代码验证题，拼装并锁定 ExamRoot 与 CanaryRoot。",
          inp: "后置现实语料流 + blockhash(H_commit + k)",
          inv: "考卷物理诞生时间严格晚于所有模型锁死时间",
          def: "防御：背题、过拟合、考官提前泄题"
        },
        {
          num: "03", short: "揭示", name: "Stage 3 · 揭示（Reveal）", window: "(H_exam, H_reveal]",
          desc: "已承诺矿工公开完整架构字节码、量化权重与随机盐，并声明自算的 CanaryLoss、FullLoss 与执行轨迹根 TraceRoot。哈希不匹配即非法；占坑不揭示者扣除押金。",
          inp: "Program + Weights + Nonce + 声明指标",
          inv: "SHA256(CommitPayload) == C_i 严格一致",
          def: "防御：事后调包、无成本占坑骚扰"
        },
        {
          num: "04", short: "金丝雀", name: "Stage 4 · 金丝雀快筛（Canary Screening）", window: "(H_reveal, H_canary]",
          desc: "全网先在仅占考卷 ~1% 算力的金丝雀子卷上快速检验。凡字节码违规、超 Gas/内存、性能劣于基线超容忍阈值或虚报金丝雀 Loss 者，立即淘汰并罚没押金。",
          inp: "约 1% 规模的确定性金丝雀子卷",
          inv: "垃圾模型无须消耗全量算力即被当场罚没",
          def: "防御：垃圾模型洪泛女巫 DoS（负期望收益）"
        },
        {
          num: "05", short: "确定性评估", name: "Stage 5 · 确定性评估（Deterministic Eval）", window: "(H_canary, H_eval]",
          desc: "通过金丝雀快筛的候选者按全量考卷 Loss_int64 排序。最优者若满足 ΔL ≥ ΔL_min，提交步级检查点根 TraceRoot 成为暂定胜者；否则进入无突破零增发路径。",
          inp: "SPEC-001 纯整数虚拟机全量考卷执行",
          inv: "纯整数确定性 Loss_int64（已在 CI 的 5 个 OS/arch 目标上验证一致）",
          def: "防御：浮点漂移共识分叉"
        },
        {
          num: "06", short: "二分挑战", name: "Stage 6 · 乐观二分欺诈挑战（Bisection Challenge）", window: "(H_eval, H_final]",
          desc: "任何验证者可质押挑战押金质疑暂定胜者。双方在 T 个推理步上交互二分，仅需 ⌈log₂ T⌉ 轮定位唯一分歧单步，由账本确定性重放该单步裁决。骗子全额罚没（50% 销毁 + 50% 奖挑战者）。",
          inp: "步级状态哈希 h_0..h_{T-1} 与单步状态快照",
          inv: "O(1) 链上裁决验证任意长推理链的诚实性",
          def: "防御：虚报低 Loss 骗奖、验证算力爆炸"
        },
        {
          num: "07", short: "棘轮铸币", name: "Stage 7 · 棘轮更新与铸币（Ratchet & Mint）", window: "H_final",
          desc: "有效胜者通过挑战期后：胜出大脑永久成为全网新基线 M_t，按非凹弹性公式向胜者铸造 NOE 并退还押金。若本期无实质突破，铸币严格为 0，基线维持 M_{t-1}。",
          inp: "终局无争议胜者 M* 或停滞纪元信号",
          inv: "开源换铸币、无突破零增发、智能只升不降",
          def: "防御：闭源垄断、无效通胀"
        }
      ],
      bisect_title: "乐观二分欺诈挑战模拟器（O(log₂ T) 单步裁决）",
      bisect_desc: "假设完整考卷共 T = 1024 推理步，作弊矿工在其中某一步伪造了状态与 Loss。点击推进二分，观察诚实挑战者如何在最多 10 轮内精准抓获唯一分歧单步。",
      bisect_next: "推进 1 轮二分",
      bisect_reset: "重置 / 随机作假步",

      s5_num: "SECTION 05 · 货币政策与博弈实证",
      s5_title: "弹性铸币与反藏私通缩实验室",
      s5_lead: "拖动下方滑块，直接验证白皮书第 5 节的纯整数铸币公式、无突破零增发、垃圾罚没销毁与反藏私拆分性质。",
      lab_tier: "计算生态位档位 (w_c)",
      lab_reserve: "剩余未铸造储备 U_t (NOE)",
      lab_base: "当前基线 Loss_int64 (μnat)",
      lab_cand: "候选大脑 Loss_int64 (μnat)",
      pre_bt: "场景：有效突破",
      pre_st: "场景：无突破零增发",
      pre_sp: "场景：垃圾提交罚没",
      out_delta: "净熵减 ΔL (μnat)",
      out_env: "本档期铸币封顶",
      out_mint: "本纪元铸币与基线裁决",
      out_sandbag_k: "反藏私拆分检验（若将 ΔL 故意拆成 2 期提交）",

      s6_num: "SECTION 06 · 对抗博弈论",
      s6_title: "四大攻击面与博弈防御",
      s6_lead: "假设所有参与者都是极致理性、甚至充满恶意的经济博弈者，协议靠密码学与激励结构让作弊成为严格负收益策略。",
      attacks: [
        { tag: "Attack 01", title: "背题、数据污染与考官合谋", body: "因果锁死在 H_commit 之后：未来公开信息流 + blockhash(H_commit + k) 现场生成形式化验证题，消除单一中心化出题人。" },
        { tag: "Attack 02", title: "抢跑抄作业与微调搭便车", body: "盲承诺绑定 addr || arch_hash || weight_root || nonce。监听揭示流抄权重无法匹配截止前承诺（零收益）；抄基线加噪声过不了 ΔL_min 且触发罚没。" },
        { tag: "Attack 03", title: "垃圾提交女巫 DoS 与虚报成绩", body: "强制质押 NOE 押金 + 1% 金丝雀快筛直接没收垃圾提交（50% 永久销毁）；全量结果由 O(log T) 乐观二分欺诈证明兜底，1 个诚实节点即可击穿骗局。" },
        { tag: "Attack 04", title: "藏私挤牙膏、巨头垄断与闭源卡特尔", body: "线性封顶非凹公式 + 储备递减令拆分无利可图；多尺度档位保住 60% 算力受限赛道；任何叛逃者一朝突破即抬高全球免费基线，清零闭源护城河。" }
      ],

      s7_num: "SECTION 07 · 学术诚实边界",
      s7_title: "当前未解前沿问题（绝不掩饰难点）",
      s7_lead: "正如真正的科学工程所要求的那样，v0.1 明确列出尚未彻底攻克的六大硬骨头，作为从 Phase 0 走向主网的公开研究议程。",
      frontiers: [
        { tag: "Open 01", title: "无信任预言机的现实语料流规范化", body: "第二层形式化题已完全无预言机；但第一层真实世界流如何抗女巫灌水、抗审查且让全网节点拼出逐字节一致的 ExamRoot，仍是最难问题。" },
        { tag: "Open 02", title: "交叉熵与具身/长程智能间的古德哈特定律", body: "词元压缩率虽强相关世界模型，但长程规划与工具使用需靠第二层形式化验证与第三层市场悬赏合理配权，避免代理指标过拟合。" },
        { tag: "Open 03", title: "纯整数确定性 VM 与前沿加速卡的速度差", body: "纯整数 SPEC-001 避免了 VM 计分中的浮点舍入分歧（已在 CI 的 5 个 OS/arch 目标上交叉验证），但需协同设计固定规约树的 INT8/INT16 原语，使其在现代 GPU/NPU 上接近原生吞吐。" },
        { tag: "Open 04", title: "大体积开源大脑的去中心化数据可用性", body: "揭示阶段分发数十 GB 级权重需要可验证纠删码存储与带宽激励，避免重新依赖中心化云盘或 CDN。" },
        { tag: "Open 05", title: "跨架构公平的确定性 Gas 定价", body: "在稠密矩阵乘、稀疏 MoE、循环状态与随机访存之间建立忠实反映物理能耗的 Gas 价目表，避免暗中偏袒某一种神经网络范式。" },
        { tag: "Open 06", title: "不可阻挡开源超级智能的双用途安全边界", body: "永久开源消除了巨头垄断，却带来高危双用途能力扩散难题；如何在不重设中心化审查开关的前提下设计考卷过滤与安全悬赏仍是文明级课题。" }
      ],

      faq: [
        {
          qTag: "Q1",
          q: "「没有万卡集群，这些思考都无法验证、只是空想？AI 第一要素难道不是你有多少卡？」",
          a: [
            "在「单一公司闭源从零硬卷旗舰模型」的旧范式里，这句判断是对的；但拿它来否定 Noegesis，犯了两个根本性的范畴错误。",
            "第一，混淆了「协议设计者」与「矿工」：中本聪发比特币白皮书、跑创世节点时只有一台普通电脑 CPU，既没有水电站也没有矿机厂。协议的本质不是自己囤卡，而是发明一套客观验收与开源铸币规则，让全球闲置算力、实验室与 Agent 为了自身利益接入进来。",
            "第二，混淆了「训出绝对巨兽」与「验证协议及架构优劣」：Chinchilla、MoE、Mamba、FlashAttention 几乎所有行业突破，都是在小预算上先证明同等算力下 Loss 更低，再交由大集群放大。Noegesis 原生划分 Edge（端侧）/ Desktop（桌面）/ Flagship（旗舰）赛道，消费级硬件从第一天就能逐 bit 验证算法突破与博弈闭环。",
            "恰恰因为卡太贵、越来越集中于少数闭源巨头，才更需要开源棘轮把「全球最聪明的脑子」与「全球分散算力」解耦再接通：小算力先在端侧/桌面档跑出更优架构并开源，大算力集群直接拿走开源架构放大冲刺旗舰档。"
          ]
        },
        {
          qTag: "Q2",
          q: "「第一天 NOE 还没有市场价格，怎么解决冷启动？」",
          a: [
            "与比特币 2009 年 CPU 创世同构：早期纪元从轻量级的 Edge 与 Desktop 预算起步，普通笔记本、单卡工作站与开源开发者几乎以极低电费成本即可在初期拿下巨大的信息熵减（ΔL ≫ ΔL_min）。",
            "随着开源基线具备真实实用价值，叠加第三层市场悬赏引入真实科研与工程需求，大算力集群自然会涌入 Flagship 赛道，无需中心化机构提前砸钱补贴买卡。"
          ]
        },
        {
          qTag: "Q3",
          q: "「有卡的人为什么要来挖 NOE，而不是直接出租算力或做闭源 API？」",
          a: [
            "全球存在海量闲置、谷电、高校与主权算力，相较于价格战见底的算力租赁，协议铸币权提供非对称上行激励。",
            "更重要的是，闭源创业必须先烧数亿美元从零追赶前沿；而在 Noegesis 上，任何矿工都可以免费站在开源全局基线 M_{t-1} 的肩膀上，只需为边际突破 ΔL 支付算力成本。"
          ]
        },
        {
          qTag: "Q4",
          q: "「算力最大的巨头最终会不会通吃所有纪元？」",
          a: [
            "三道结构性防线防止永久垄断：（1）60% 的铸币权被锁定在严格受 Gas 与内存限制的 Edge（25%）与 Desktop（35%）档位，蛮力堆参数无法作弊；（2）架构效率是算力的乘数，更优范式常以十倍效率击败纯堆卡；（3）开源棘轮强制胜者完整公开模型与代码，使其私有领先在下一纪元起跑线瞬间归零。"
          ]
        },
        {
          qTag: "Q5",
          q: "「HuggingFace 上开源模型这么多，如何让 Noegesis 永远成为第一的公共超级智能？」",
          a: [
            "Noegesis 不是去单挑 HuggingFace，而是把整个 HuggingFace 吸收为自己的免费地板，再靠永续铸币棘轮把它甩在身后。",
            "第一，自动吞噬：每当任何大厂在 HuggingFace 开源更强的模型，全球矿工都会在数小时内争相按 SPEC-002（分块 INT8/INT4 确定性张量规范）将其量化编译、蒸馏优化为 .noe 大脑提交领奖，一个纪元内全局基线 M_t 就严格 ≥ 全 HF 最强开源模型。",
            "第二，不断代永续接力：HF 是静态权重仓库，依赖大厂是否愿意继续开源；Noegesis 用原生 NOE 铸币权把开源变成永不停歇的悬赏接力赛，哪怕大厂明天全部转向闭源，全球研究者与 AI Agent 仍会持续向上棘轮推进。",
            "第三，唯一防刷榜主线：区别于刷榜泛滥的静态榜单，Noegesis 像 Linux 内核主线一样，在未来现实流 + 形式化真理 + 市场悬赏的筛选下，为每个算力生态位收敛出唯一帕累托最优的公共超级智能。"
          ]
        },
        {
          qTag: "Q6",
          q: "「是不是有一道墙，墙前面是题目，墙后面是 Challenge，而且两边都是形式化的？」",
          a: [
            "这个直觉极其精准：墙就是 H_commit（时间之箭 + 盲承诺），确保模型先锁死、考题后诞生，物理上杜绝背题。",
            "墙前面（考题与打分）：打分尺子采用确定性纯整数规则（SPEC-001/002 Loss_int64，已跨五平台 CI 黄金向量校验）；考题本身则是「形式化 + 真实世界」互补——第二层（由后置随机信标现场生成的数学/代码验证题）和第三层（市场悬赏验收器）为确定性机器题，第一层（截止后上链的公开论文与开源代码）提供开放世界真实熵源，防止模型退化为纯做题家。",
            "墙后面（Challenge 裁决）：采用确定性单步重放裁决（Phase C SPEC-006 目标设计），不依赖人工裁判。任何质疑都在 T 步 SHA-256 检查点上执行 O(⌈log₂ T⌉) 轮二分定位，只重放唯一分歧单步即可定案。"
          ]
        },
        {
          qTag: "Q7",
          q: "「大模型存储怎么解决？最终模型从谁那儿下？如果 BT 无人做种怎么办？」",
          a: [
            "链上绝不存几十 GB 权重，只存 32 字节防伪指纹（WeightRoot / BrainHash）。节点也不归档历史垃圾模型，只保留各赛道当前最新 1 个冠军，配合跨代张量去重（CAS）与纪元末垃圾回收（Epoch GC）将实时存储压到极小。",
            "第一跳强制公开：赢家矿工想拿 NOE，必须把权重分片公开并通过随机抽样 Merkle DAS 审计——扣留哪怕 1 个被抽中的分片，立即触发 SLASHED_DATA_WITHHOLDING 罚没保证金且零铸币。",
            "零信任下载与防死种：古董旧模型无人做种无所谓（新节点只需同步当前冠军 M_t）；而当前冠军是所有矿工竞争下一轮铸币权的唯一免费起跑线，也是推理节点的核心生产资料。你可从 BT/IPFS、矿工节点、HuggingFace 镜像或 R2/S3 任意源下载并用链上 32 字节哈希验真，还可叠加协议级保活微赏金，绝不靠「免费 BT 用爱发电」。"
          ]
        },
        {
          qTag: "Q8",
          q: "「肯定是存模型、算模型的人牛逼，而不是拿着哈希的人牛逼？」",
          a: [
            "完全正确——算力和权重才是物理引擎，32 字节哈希自己跑不了推理。但哈希握着物理硬件造不出来的两样东西：全网共识的「唯一正统命名权（谁是今天的官方 M_t）」以及原生铸币水龙头（NOE）。",
            "哈希就像红绿灯和清算所：马力都在车手里，但所有车都在清算所结算。巨头当然可以闭源单干，但只要任意对手匹配哈希开源拿奖，所有闭源护城河就会被瞬间拉平——哈希不是算力的对手，而是把全球自利算力吸纳成开放超级智能的激励磁铁。"
          ]
        },
        {
          qTag: "Q9",
          q: "「这套机制的核心在于防透题——如何限制并防御透题与污染？」",
          a: [
            "Noegesis 不依赖「考官签保密协议」，而是按 SPEC-004 区分两层防线：第一层公开数据流只能证明截止后上链，无法在物理上证明首次创作时间，设计目标（Phase B，未实现）是通过 100% 销毁 DataFee 与双侧 10% 截尾配对比较在经济上压制污染（v0.9 原型第一层仍由出块者组装）；第二层形式化题由后置随机信标现场生成。",
            "第二层（形式化数学/逻辑/代码验收题）按后置随机信标现场程序化生成（Phase B SPEC-004 升级为带罚没的验证者 commit-reveal 信标，替代原型中的未来区块哈希），在诚实多数假设下交卷前难以提前预测具体题目。",
            "第一层（真实世界公开流）证明数据在 H_commit 之后上链；第三层（市场悬赏）同样在全网交卷锁死后再揭示隐藏测试集。真正需防御的是交卷后的「反向现实灌水」，Phase B 设计目标（未实现）是由销毁 DataFee + 双侧截尾配对比较 + 第二层形式化不退化共同制约（详见 Section 07 Open 01）。"
          ]
        },
        {
          qTag: "Q10",
          q: "「零预挖且没有 NOE 的用户怎么参与？第一枚 NOE 从哪来？」",
          a: [
            "Noegesis 创世块严格零预挖（TotalGenesis = 0 NOE，0% 团队/基金会份额）。矿工无需先买币：每纪元保留上限 8 席的永久「递增难度免费微 PoW 槽」（GenesisTicket，见 SPEC-003），零余额用户只需用 CPU 算出一个防女巫前导零凭证即可免费提交盲承诺并直接铸出自己的第一笔 NOE。",
            "流通量跨过 1,000 NOE 后，持币矿工走零算力消耗、无上限的 NOE 押金通道；而 8 席免费槽永久保留（基础难度 +2 bit、同纪元每占 1 席难度翻倍 +1 bit，且零押金胜出者在 Stage 7 强制全量确定性验真，已通过 7 类作恶者红队测试），既防垃圾洪泛、零 L1 担保方复杂度，又确保任何 0 NOE 研究者永远不被挡在门外。"
          ]
        }
      ],

      proto_curve_cap: "实测开源棘轮曲线（与观测台同源 /synapse/pulse，纵轴为累计同卷等效进度）：Gen #0 创世均匀分布 8.000 bpb → Gen #1（Ep 6 同卷 8.000→4.607，-3.393 bpb）→ Gen #2（Ep 12 同卷 5.017→4.801，-0.217 bpb，累计等效 4.390 eq. bpb，324 KiB，全纯整数逐 bit 验收）。",
      proto_cli_head: "零外部依赖 Go 1.27 + Python 3 五行复现命令（v0.9.0）",
      protos: [
        {
          tag: "SPEC-001 & 002",
          title: "纯整数张量 VM 与零分词器 HF 桥接",
          body: "AST 强制零浮点；完整实现 Q8_B32/Q4_B32、RoPE、KV-Ring 注意力、MoE 路由、SSM 与无预言机 Layer 2 形式化考卷，支持直接编译真实 HuggingFace Llama/Qwen Safetensors 与 tokenizer.json 按原始字节计分。"
        },
        {
          tag: "BFT, P2P & DAS",
          title: "抗量子 BFT、TCP 增量同步与 Merkle DAS",
          body: "原生 ML-DSA-65 2/3+ BFT 最终性；TCP 内容寻址增量分片同步实测省 88.6% 带宽；内置跨代张量去重、Epoch 末 GC 与随机抽样防扣留审计（扣留单块即刻罚没）。"
        },
        {
          tag: "RSI & LAYER 3 BOUNTY",
          title: "自主多代 RSI Agent 与 NOE 市场悬赏",
          body: "rsi_agent.py 实跑多代自主架构变异、本地验证门禁与跨代铸币；Studio 集成第三层 NOE 托管市场悬赏（支持隐藏测试集延迟揭题与脱离交叉熵的纯整数 ExactMatch 功能验收）。"
        }
      ]
    },

    en: {
      nav_play: "Try AI",
      nav_start: "Get involved",
      nav_exp: "Model history",
      nav_faq: "FAQ",
      nav_mech: "Resources",
      hero_kind: "Open-source AI network",
      hero_title: "An AI everyone can improve",
      hero_subtitle: "Anyone can enter a model. Each round uses the same test for every entry. The blockchain records the scores and everyone can build on the winning model.",
      cta_play: "Try a sentence",
      cta_join: "Get involved",
      hero_note: "Use your phone or computer. No sign-up or installation.",
      s_play_num: "01  /  Try it yourself",
      s_play_title: "Which AI predicts your sentence best?",
      s_play_lead: "Three models read the same sentence and predict what comes next. Try an example or type your own.",
      play_label: "Your sentence",
      play_run: "Compare",
      play_presets_lbl: "Examples",
      sun: "Sunrise",
      music: "Music",
      numbers: "Counting",
      play_honest_note: "Text stays on this device. These early models work best in English and cannot chat.",
      score_help: "Shorter bars mean better predictions. They estimate the space needed to encode this text, relative to random guessing at 100%.",
      model_details: "Inspect, verify or download a model",
      join_num: "02  /  Get involved",
      join_title: "How would you like to help?",
      tri1_tag: "No coding",
      tri1_title: "Share what you noticed",
      tri1_desc: "Did something surprise you? Share a non-private example and your result in the community.",
      tri1_btn: "Join the discussion ↗",
      tri2_tag: "On your phone",
      tri2_title: "Check a model",
      tri2_desc: "Select a generation and tap “Verify model” to check your copy against the published fingerprints.",
      tri2_btn: "Choose a model →",
      tri3_tag: "For developers",
      tri3_title: "Improve the next model",
      tri3_desc: "Download an open model, train your own version and test it locally against the previous generation.",
      tri3_btn: "Developer guide →",
      s8_title: "Frequently asked questions",
      basic_q0: "Can I chat with these models?",
      basic_a0: "These models predict the next byte of text. Think of it as a word completion exercise. They cannot hold a conversation.",
      basic_q1: "Will my text train a model?",
      basic_a1: "No. Your browser runs the comparison locally. Nothing you type here is uploaded. You decide whether to share an example in the community.",
      basic_q2: "Why can an older model win?",
      basic_a2: "Your example measures one sentence. A full evaluation compares the models on the same set of questions to see whether the new model improves overall.",
      basic_q3: "Do I need to buy tokens?",
      basic_a3: "You need no wallet or tokens to try models, verify files or join the discussion. This is a test network. The browser demo pays no rewards.",
      learn_title: "Technical resources",
      nav_sec: "Security",
      cta_wp: "Whitepaper ↗",
      contribute: "Contribute code ↗",
      gen_cli_head: "Run a local node with Git and Go 1.27+",
      node_open: "Open http://127.0.0.1:8090/ after startup. The archived v0.9.0 release is unsupported.",
      train_guide: "Training guide →",
      network_guide: "Testnet guide ↗",
      learn_genesis: "Run a node and train a model",
      learn_mechanism: "How scoring and open models work",
      learn_economics: "Explore competition rounds and rewards",
      learn_prototype: "Explore historical test results",
      "learn_advanced-faq": "Technical questions and limitations",
      more_links: "Project links and specifications",
      hero_meta: "Testnet",
      pm_verify: "Model fingerprints",
      pm_bpb: "Bits per byte (lower is better)",
      pm_heat_lbl: "Predictions by byte (green is better, red is worse)",
      gloss_summary: "Glossary · bpb, ratchet, nodes and free slots",
      glossary: [
        { k: "bpb (bits per byte)", v: "How accurately a model predicts the next byte. Uniform guessing = 8.000 bpb; lower is smarter. Because each epoch uses a brand-new exam, raw bpb is only comparable on the SAME epoch exam." },
        { k: "ΔL (net gain) & μnat", v: "Same-exam improvement: Old Champion score minus New Champion score (1 bpb ≈ 693,147 μnat). NOE mints only when ΔL clears ΔL_min." },
        { k: "Open-Source Ratchet", v: "A one-way ratchet: winners must publish full weights in exchange for NOE, permanently lifting the free public starting line for the next epoch." },
        { k: "Node (Neuron)", v: "The local software (noegesis-node) that syncs blocks, verifies models deterministically in pure-integer SPEC-001/002, and serves local inference." },
        { k: "Validator (Cortex)", v: "A BFT consensus node signing 2/3+ blocks. New participants acquire >=100 NOE via mining, then sign TxValidatorStake locally via noegesis-wallet." },
        { k: "Live Event Stream (SSE / Synapse)", v: "Server-Sent Events pushing live chain state, Layer 1 & Layer 2 exams to browsers—replacing legacy pull-only JSON-RPC polling." },
        { k: "Q16.16 Pure-Int & gas/byte", v: "Zero floating-point math during verification so conforming pure-integer implementations compute identical scores (verified in CI across 5 OS/arch targets); gas/byte caps compute cost per byte." },
        { k: "0-NOE Free Slots (SPEC-003)", v: "8 free slots reset every epoch so zero-balance miners can submit via tiny CPU micro-PoW tickets instead of a 100 NOE bond." }
      ],
      play_audit_btn: "Verify model",
      play_dl: "Download .noe ↓",
      pm_ratio: "Lossless Compression",
      pm_top_lbl: "Top-5 Next-Byte Predictions (Q16.16 Pure-Integer Logits)",

      genesis_steps: [
        {
          tag: "STEP 01 · BLOCK #0",
          title: "Zero-Premine Genesis & M₀ Floor",
          body: "Block #0 starts with 0 circulating NOE, anchoring only a public timestamp and the trivial uniform baseline M₀ (ByteM0-Uniform, 8.000 bpb) reproducible locally by anyone."
        },
        {
          tag: "STEP 02 · FIRST NOE",
          title: "Genesis Micro-PoW Ticket",
          body: "Each epoch permanently reserves 8 CPU micro-PoW free slots (SPEC-003). Zero-balance miners (Evolvers) need no tokens to challenge M₀ and mint the universe's first NOE."
        },
        {
          tag: "STEP 03 · JOIN NOW",
          title: "Run a Node, Persist Wallet & Verify",
          body: "Start on your own computer with devnet. Keep the wallet in your data directory safe. Check the testnet guide before connecting to a public network."
        }
      ],
      bisect_drawer: "Open Interactive Simulator: Optimistic Bisection Challenge (O(log₂ T) Arbitration)",
      sec_drawer: "Expand: Four Adversarial Attack Defenses & Six Honest Open Frontier Problems",
      eras: [
        { tag: "Era 01 · Atomic Scarcity", title: "Commodity Money (Gold)", body: "Anchored in geological scarcity. Hard to counterfeit, slow to settle, inert as capital—compounds zero knowledge." },
        { tag: "Era 02 · Sovereign Credit", title: "Fiat Currency", body: "Anchored in taxation and legal coercion. Fast to clear, structurally exposed to discretionary debasement and capture." },
        { tag: "Era 03 · Entropy Generation", title: "Bitcoin (PoW)", body: "Anchored in verifiable SHA-256 thermodynamic work. Trustless and neutral, yet security expenditure dissipates purely as heat." },
        { tag: "Era 04 · Negentropy", title: "Noegesis (PoI)", body: "Anchored in verifiable information-entropy reduction: every minted NOE corresponds to an irreversible leap in open universal intelligence.", highlight: true }
      ],
      svg_ratchet_cap: "Figure 1: The Open-Source Ratchet (solid) vs. Closed Corporate Silos (dashed). Stagnant epochs mint zero NOE; each qualified breakthrough—including new architectures—permanently raises the free public floor.",

      s2_num: "SECTION 02 · Five First-Principle Axioms",
      s2_title: "Five First-Principle Axioms",
      s2_lead: "Each axiom enforces a physical, information-theoretic, or cryptographic invariant—requiring zero trusted committees.",
      axioms: [
        {
          idx: "AXIOM 01",
          title: "Compression Is Intelligence",
          body: "Reducing cross-entropy loss on genuinely unseen future data is mathematically equivalent to tighter lossless compression and directly minimizes KL divergence from the true world distribution.",
          formula: "L(M; D) = -(1/N) · Σ ln P_M(x_i | x_<i) = H(P*) + D_KL(P* || P_M)"
        },
        {
          idx: "AXIOM 02",
          title: "The Arrow of Time",
          body: "Candidate brains freeze before H_commit. Exams combine post-cutoff public data streams with formal math/code verifiers seeded after H_commit (upgrading from future blockhash in v0.9 to a slashed validator commit-reveal beacon in Phase B SPEC-004), bounding pre-commit memorization economically rather than claiming physical impossibility.",
          formula: "seed_t = SHA256(blockhash(H_commit + k) || epoch_t),  k > 0"
        },
        {
          idx: "AXIOM 03",
          title: "Unconstrained Training, Pure-Integer Verification",
          body: "Off-chain training is unconstrained (BF16/FP8/evolution/neuro-symbolic). Consensus verification runs in pure-integer SPEC-001 with fixed reduction order, verified in CI to produce identical Loss_int64 across 5 OS/arch targets (linux/amd64, linux/arm64, darwin/arm64, darwin/amd64, windows/amd64).",
          formula: "qmul(a, b) = sat32((int64(a) * int64(b)) >> 16)   →   Loss_int64 ∈ ℤ (micro-nats)"
        },
        {
          idx: "AXIOM 04",
          title: "The Open-Source Ratchet",
          body: "Commit-Reveal binds Evolver address, architecture hash, and weight Merkle root to stop front-running. Minting requires ΔL ≥ ΔL_min in exchange for irrevocable public release, immediately ratcheting M_{t-1} → M_t.",
          formula: "C_i = SHA256(\"noegesis/v0/commit\" || addr_i || tier || epoch || arch_hash || weight_root || nonce)"
        },
        {
          idx: "AXIOM 05",
          title: "Decoupled Ledger & Evolution",
          body: "A fast post-quantum ledger (FIPS 204 ML-DSA-65 + SHA-256) handles ordering, timestamps, and micropayments; a slow 7–14 day epoch layer handles canary screening, deterministic evaluation, bisection challenges, and issuance.",
          formula: "Fast Layer: ML-DSA-65 + SHA-256 (seconds)  ⊥  Slow Layer: PoI Epoch Ratchet (7–14 days)"
        }
      ],

      s3_num: "SECTION 03 · Built to Outlive Today's Paradigms",
      s3_title: "Three Genes of Perpetual Evolution",
      s3_lead: "Today's Transformers will eventually look like vacuum tubes. Noegesis avoids architectural fossilization by design.",
      genes: [
        {
          title: "01 · Evolvable Architectures",
          body: "SPEC-001 never hard-codes Transformers. Evolvers submit complete executable brains (architecture bytecode + quantized weights) under hard gas and memory limits—superior future architectures win naturally without hard forks."
        },
        {
          title: "02 · Multi-Scale Compute Niches",
          body: "Parallel Pareto-frontier tracks for Edge, Desktop, and Flagship inference budgets prevent megascale monopoly and continuously cultivate sovereign local intelligence."
        },
        {
          title: "03 · Three-Layer Evolving Exams",
          body: "World compression streams + future-seeded formal math/code verifiers + NOE-funded market bounties align public superintelligence with real scientific and engineering frontiers."
        }
      ],
      th_tier: "Niche Tier",
      th_hw: "Target Hardware",
      th_role: "Ecosystem Role",
      th_share: "Reward Share w_c",
      tiers: [
        ["Tier 0 — Edge", "Phones, laptops, local agents", "Sovereign personal intelligence & algorithmic efficiency breakthroughs", "25%"],
        ["Tier 1 — Desktop", "Consumer workstations / single accelerators", "Broadly accessible developer & autonomous agent backbone", "35%"],
        ["Tier 2 — Flagship", "Open research clusters", "Pushing the absolute frontier of world modeling & scientific discovery", "40%"]
      ],

      s4_num: "SECTION 04 · Epoch Consensus Flow",
      s4_title: "Seven-Stage Epoch State Machine (Interactive)",
      s4_lead: "Select any stage below to inspect its block-height window, consensus invariants, and adversarial defenses.",
      stages: [
        {
          num: "01", short: "Commit", name: "Stage 1 · Blind Commit", window: "[H_start, H_commit]",
          desc: "Miners hash their offline-trained brain's arch_hash, weight_merkle_root, address, and nonce, sign with ML-DSA-65, and lock bond B_i ≥ B_min. Nothing about weights or architecture is disclosed.",
          inp: "ML-DSA-65 signed C_i + NOE bond",
          inv: "Weights remain hidden behind SHA-256 blind commitments prior to cutoff, mitigating mempool front-running",
          def: "Defends against: plagiarism & mempool front-running"
        },
        {
          num: "02", short: "Reality", name: "Stage 2 · Future Reality", window: "(H_commit, H_exam]",
          desc: "Post-cutoff real-world public code, papers, and corpora emerge; at H_commit + k, blockhash seeds formal verification tasks. Canonical ExamRoot and CanaryRoot finalize at H_exam.",
          inp: "Post-cutoff public streams + blockhash(H_commit + k)",
          inv: "Exam exists causally after every candidate brain is frozen",
          def: "Defends against: memorization, contamination & oracle leaks"
        },
        {
          num: "03", short: "Reveal", name: "Stage 3 · Reveal", window: "(H_exam, H_reveal]",
          desc: "Committed miners publish architecture bytecode, quantized weights, nonce, and claimed (CanaryLoss, FullLoss, TraceRoot). Hash mismatch is rejected; non-reveal forfeits a griefing penalty.",
          inp: "Program + Weights + Nonce + Claimed metrics",
          inv: "SHA256(CommitPayload) == C_i exact byte match",
          def: "Defends against: post-hoc swapping & free commitment griefing"
        },
        {
          num: "04", short: "Canary", name: "Stage 4 · Canary Screening", window: "(H_reveal, H_canary]",
          desc: "Fast screening on a ~1% deterministic canary slice immediately rejects invalid bytecode, gas/memory violations, garbage models worse than baseline margin, or falsified canary claims—slashing their bond.",
          inp: "~1% deterministic canary slice",
          inv: "Garbage submissions die cheaply with strict negative EV",
          def: "Defends against: Sybil spam evaluation DoS"
        },
        {
          num: "05", short: "Eval", name: "Stage 5 · Deterministic Evaluation", window: "(H_canary, H_eval]",
          desc: "Survivors rank by full-exam Loss_int64. The top model beating M_{t-1} by at least ΔL_min posts its step-checkpoint TraceRoot as provisional winner; otherwise the epoch enters zero-mint stagnation.",
          inp: "SPEC-001 pure-integer VM over full ExamRoot",
          inv: "Deterministic pure-integer Loss_int64 verified on 5 CI OS/arch targets",
          def: "Defends against: floating-point consensus forks"
        },
        {
          num: "06", short: "Challenge", name: "Stage 6 · Optimistic Bisection Challenge", window: "(H_eval, H_final]",
          desc: "Any bonded verifier can dispute a provisional winner. Interactive binary search over T execution steps pinpoints the exact first divergent step in ⌈log₂ T⌉ rounds; the ledger replays that single step. Cheaters lose 100% bond (50% burned, 50% to challenger).",
          inp: "Step checkpoints h_0..h_{T-1} & single-step state snapshot",
          inv: "O(1) on-chain compute arbitrates arbitrarily long inference traces",
          def: "Defends against: dishonest loss claims & verification bloat"
        },
        {
          num: "07", short: "Ratchet", name: "Stage 7 · Ratchet & Mint", window: "H_final",
          desc: "If an unrefuted winner satisfies ΔL ≥ ΔL_min: M_t ← M* becomes the permanent open baseline, NOE is minted via the non-concave formula, and bond returns. With no breakthrough: strictly zero issuance.",
          inp: "Unrefuted winner M* or stagnation signal",
          inv: "Open release as minting price; zero breakthrough → zero mint",
          def: "Defends against: closed enclosure & unearned inflation"
        }
      ],
      bisect_title: "Optimistic Bisection Fraud Challenge Simulator (O(log₂ T) Single-Step Arbitration)",
      bisect_desc: "Suppose a full exam runs T = 1024 token steps and a dishonest miner fakes a state/loss at one hidden step. Step through the binary search to see an honest challenger isolate the exact fraudulent step in at most 10 rounds.",
      bisect_next: "Advance 1 Bisection Round",
      bisect_reset: "Reset / Randomize Fault Step",

      s5_num: "SECTION 05 · Monetary Policy & Anti-Sandbagging Lab",
      s5_title: "Elastic Issuance & Natural Deflation Lab",
      s5_lead: "Adjust the sliders below to verify Section 5's exact integer issuance equation, zero-mint stagnation, spam bond burning, and anti-sandbagging properties.",
      lab_tier: "Compute Niche Tier (w_c)",
      lab_reserve: "Unminted Reserve U_t (NOE)",
      lab_base: "Incumbent Baseline Loss_int64 (μnat)",
      lab_cand: "Candidate Brain Loss_int64 (μnat)",
      pre_bt: "Preset: Breakthrough",
      pre_st: "Preset: Stagnation (0 Mint)",
      pre_sp: "Preset: Spam Slashing",
      out_delta: "Net Entropy Drop ΔL (μnat)",
      out_env: "Tier Epoch Cap",
      out_mint: "Epoch Issuance & Ratchet Verdict",
      out_sandbag_k: "Anti-Sandbagging Check (Splitting ΔL Across 2 Epochs)",

      s6_num: "SECTION 06 · Adversarial Game Theory",
      s6_title: "Four Attack Surfaces & Defenses",
      s6_lead: "Assuming every actor is ruthlessly rational or adversarial, cryptographic commitments and economic incentives render cheating strictly negative-EV.",
      attacks: [
        { tag: "Attack 01", title: "Memorization, Poisoning & Exam Collusion", body: "Phase B (SPEC-004) removes single-proposer discretion via on-chain TxExamData, a slashed commit-reveal beacon, and 10% trimmed paired comparison (the v0.9 prototype still relies on a trusted H_exam proposer for Layer 1)." },
        { tag: "Attack 02", title: "Front-Running, Plagiarism & Trivial Tweaks", body: "Blind commits bind addr || arch_hash || weight_root || nonce. Copying revealed weights fails pre-cutoff commit verification (0 reward); copying M_{t-1} fails ΔL_min." },
        { tag: "Attack 03", title: "Sybil Spam DoS & Dishonest Loss Claims", body: "Mandatory NOE bonds + 1% Canary pre-screening slash garbage early (50% burned); O(log T) bisection challenges allow any single honest verifier to prove fraud and claim 50% bounty." },
        { tag: "Attack 04", title: "Sandbagging, Hardware Monopoly & Closed Cartels", body: "Linear-to-cap non-concave issuance plus shrinking U_t removes splitting bonuses; 60% of rewards go to compute-bounded niches; one open defector resets every closed rival's moat." }
      ],

      s7_num: "SECTION 07 · Intellectual Honesty",
      s7_title: "Six Unsolved Frontier Problems",
      s7_lead: "Noegesis v0.1 does not pretend every foundational challenge is solved. These six open problems define the engineering and research agenda from Phase 0 to mainnet.",
      frontiers: [
        { tag: "Open 01", title: "Oracle-Free Canonical World-Stream Assembly", body: "Layer 2 formal verifiers are completely oracle-free, but assembling post-cutoff public reality streams in a Sybil-resistant, censorship-resistant, byte-reproducible way remains the hardest oracle problem." },
        { tag: "Open 02", title: "Goodhart's Law Between Loss and Agentic Capability", body: "Next-token compression correlates deeply with world models, yet long-horizon planning and tool use require carefully calibrated Layer 2 formal truth and Layer 3 market bounties." },
        { tag: "Open 03", title: "Integer-VM Throughput vs. Native Accelerators", body: "Pure-integer SPEC-001 removes floating-point rounding divergence from VM scoring (cross-verified in CI across 5 OS/arch targets); co-designing deterministic fixed-tree INT8/INT16 kernels that run at near-native GPU/NPU speed is a primary engineering milestone." },
        { tag: "Open 04", title: "Decentralized Data Availability for Large Brains", body: "Reliably distributing multi-gigabyte open models during Reveal without central cloud hosts requires verifiable erasure-coded storage and bandwidth incentives." },
        { tag: "Open 05", title: "Architecture-Neutral Deterministic Gas Pricing", body: "Pricing dense matmul, sparse MoE routing, recurrence, and memory access so gas faithfully reflects physical cost without subtly favoring one neural paradigm." },
        { tag: "Open 06", title: "Dual-Use Safety of Unstoppable Open Intelligence", body: "Eliminating corporate monopoly introduces irreversible proliferation risks in bio/cyber dual-use domains; designing safety filters without recreating a centralized kill-switch remains open." }
      ],

      faq: [
        {
          qTag: "Q1",
          q: "\"Without a 10,000-GPU cluster, isn't this unverified speculation? Isn't raw GPU count the #1 law of AI?\"",
          a: [
            "Inside the single-company closed-source paradigm—trying to pretrain a monolithic frontier model alone—yes, raw cluster size dominates. Applying that objection to Noegesis commits two category errors.",
            "First, it confuses a protocol designer with a miner: Satoshi Nakamoto launched Bitcoin on one personal CPU with zero hydro dams and zero ASIC foundries. A protocol does not hoard hardware; it defines deterministic verification (SPEC-001) and open-source incentives so rational compute holders worldwide plug in.",
            "Second, it confuses training a flagship giant with verifying mechanisms and architectural efficiency: Chinchilla, MoE, Mamba, and FlashAttention all proved strictly lower fixed-budget loss at small scale first. With native Edge, Desktop, and Flagship niches, small-budget architectural wins and protocol invariants are bit-exact verifiable on consumer hardware from Day 1.",
            "Extreme GPU concentration is precisely why Noegesis must exist: small-compute innovators prove better architectures in Edge/Desktop and open-source them to mint NOE; large clusters immediately scale those open architectures into Flagship."
          ]
        },
        {
          qTag: "Q2",
          q: "\"How does Noegesis cold-start when NOE has no market price on Day 1?\"",
          a: [
            "Just as Bitcoin bootstrapped on CPUs in 2009: early epochs start with lightweight Edge and Desktop inference budgets where laptops, consumer GPUs, and independent researchers achieve massive early entropy drops (ΔL ≫ ΔL_min) at negligible power cost.",
            "As the open baseline gains real utility and Layer 3 market bounties bring real engineering and scientific funding, large clusters organically enter Flagship without any centralized foundation subsidizing GPUs."
          ]
        },
        {
          qTag: "Q3",
          q: "\"Why would GPU owners mine NOE instead of renting compute or selling closed APIs?\"",
          a: [
            "Global compute includes vast idle, off-peak, academic, and sovereign fleets whose owners prefer asymmetric protocol seigniorage over commoditized cloud margins.",
            "Crucially, unlike closed labs that must burn hundreds of millions just to match today's frontier, every Noegesis miner starts for free on top of the open baseline M_{t-1} and spends compute only on the marginal leap ΔL."
          ]
        },
        {
          qTag: "Q4",
          q: "\"Won't the single largest GPU cluster monopolize every epoch?\"",
          a: [
            "Three structural barriers prevent permanent capture: (1) 60% of issuance is ring-fenced in strict Gas/RAM-bounded Edge (25%) and Desktop (35%) niches where brute-force parameter bloat is impossible; (2) algorithmic breakthroughs multiply effective compute by orders of magnitude; and (3) the Open-Source Ratchet forces every winner to publish in full, resetting their lead to zero at the start of epoch t+1."
          ]
        },
        {
          qTag: "Q5",
          q: "\"With so many open models on HuggingFace, how does Noegesis stay the #1 public superintelligence permanently?\"",
          a: [
            "Noegesis does not compete against HuggingFace—it absorbs the entire HuggingFace ecosystem as its floor, then compounds beyond it.",
            "First, automatic absorption: whenever any lab releases a stronger open model on HuggingFace, global miners immediately race to compile and block-quantize it (SPEC-002 Q8_B32/Q4_B32) into a deterministic .noe brain to claim the epoch's NOE issuance—lifting the global baseline M_t ≥ HuggingFace's best within a single epoch.",
            "Second, perpetual relay beyond corporate charity: HuggingFace is a static weight host whose frontier depends on big-tech PR strategy; Noegesis gives independent researchers, labs, and AI agents direct monetary incentives to ratchet M_{t-1} -> M_t indefinitely even if every giant closes its weights tomorrow.",
            "Third, one anti-gaming mainline: rather than fragmented, contaminated static leaderboards, Noegesis converges global research into one Pareto-optimal public mainline per compute niche selected strictly by future reality, formal verification, and market bounties."
          ]
        },
        {
          qTag: "Q6",
          q: "\"Is there a wall where the front is the exam and the back is the challenge—and are both sides formalized?\"",
          a: [
            "That is a razor-sharp mental model: the Wall is H_commit (Arrow of Time + Blind Commitment), freezing candidate weights before future reality exists.",
            "In front of the wall (Exam): scoring uses deterministic pure-integer rules (SPEC-001/002 Loss_int64, cross-verified across 5 CI OS/arch targets), while inputs intentionally combine two worlds—Layer 2 (post-cutoff beacon-seeded formal math/code verifiers) and Layer 3 (deterministic bounty suites) are machine-verified, whereas Layer 1 ingests post-cutoff public data streams so models cannot overfit a closed synthetic sandbox.",
            "Behind the wall (Challenge): deterministic single-step dispute replay without human judges (Phase C SPEC-006 target design). Any dispute runs O(⌈log₂ T⌉) interactive bisection over SHA-256 checkpoints until one disputed token step is replayed deterministically."
          ]
        },
        {
          qTag: "Q7",
          q: "\"How is large-model storage solved? Who do you download the final model from—and what if nobody seeds BitTorrent?\"",
          a: [
            "Multi-gigabyte weights never touch the ledger—only the 32-byte WeightRoot / BrainHash lives on-chain. Nodes never hoard ancient losers; only the active champion per niche stays live, with cross-gen tensor delta dedup (CAS) and immediate epoch-end garbage collection.",
            "Mandatory first hop & anti-withholding: winners must publish chunks and pass randomized FutureBlockHash-seeded Merkle DAS audits before claiming NOE. Withholding even one sampled chunk triggers SLASHED_DATA_WITHHOLDING and zero issuance.",
            "Zero-trust downloads & no dead-torrent trap: retired antique models losing seeders doesn't matter (new nodes only need live champion M_t). Today's M_t is the mandatory free starting point for next-epoch miners and inference nodes—downloadable from BT/IPFS, miners, HuggingFace mirrors, or R2/S3, verified bit-for-bit against the 32-byte on-chain hash, and optionally backed by protocol storage micro-bounties."
          ]
        },
        {
          qTag: "Q8",
          q: "\"Isn't whoever stores and computes the model the real power—not whoever holds the hash?\"",
          a: [
            "Exactly right—compute and weights are the physical engine, and a 32-byte hash cannot run inference by itself. What the hash holds is global consensus naming rights ('which model is official M_t') and the monetary minting faucet (NOE).",
            "Like a traffic light and clearing house, the hash has zero horsepower of its own yet coordinates where value clears. Any giant can stay closed and fight alone, or publish weights matching the hash to mint NOE and reset every closed rival's moat—making the hash an economic magnet that channels global compute into an open public superintelligence."
          ]
        },
        {
          qTag: "Q9",
          q: "\"Everything hinges on preventing exam leakage—how do you actually defend against leakage and contamination?\"",
          a: [
            "Noegesis does not rely on NDA-bound committees. Instead, it separates two defenses (SPEC-004): Layer 1 open-world data proves post-commit on-chain inclusion, with a Phase B design target (not yet implemented) to bound contamination economically via 100% burned DataFee and 10% trimmed paired comparison (v0.9 prototype Layer 1 remains proposer-mediated), while Layer 2 formal items are seeded after H_commit.",
            "Layer 2 (formal math/logic/code verifiers) is generated deterministically from a post-cutoff randomness seed (upgrading from future blockhash in the v0.9 prototype to a slashed validator commit-reveal beacon in Phase B SPEC-004), making pre-commit prediction infeasible under an honest-majority assumption.",
            "Layer 1 ingests only public papers/code timestamped strictly after H_commit, and Layer 3 market bounties reveal their committed hidden test suites only after miners freeze. The real residual risk is post-cutoff reality poisoning on Layer 1—mitigated by multi-source curated feeds plus unpoisonable Layer 2 formal truth (see Section 07 Open 01)."
          ]
        },
        {
          qTag: "Q10",
          q: "\"With zero premine—and if a newcomer owns 0 NOE—how can they participate and mint their first NOE?\"",
          a: [
            "Block #0 starts with strictly 0 circulating NOE (TotalGenesis = 0, zero founder or foundation allocation). Nobody ever needs to buy coins first: every epoch reserves a permanent bounded quota of 8 adaptive-difficulty micro-PoW free-entry slots (GenesisTicket, SPEC-003), letting any 0-NOE researcher commit via a lightweight CPU SHA-256 anti-Sybil ticket and mint their first NOE directly via Proof of Intelligence.",
            "Once supply passes 1,000 NOE, bonded miners enjoy unlimited zero-PoW commits, while the 8 free slots stay permanently open (+2 post-genesis bits, doubling +1 bit per slot used, plus unconditional Stage 7 full-eval verification for any unbonded winner—red-teamed against 7 adversarial actors). Zero L1 sponsor bloat, zero gatekeeping."
          ]
        }
      ],

      proto_curve_cap: "Empirical Open-Source Ratchet curve synced live from /synapse/pulse (y-axis = cumulative same-exam progress): Gen #0 Uniform 8.000 bpb -> Gen #1 (Ep 6 same-exam 8.000→4.607, -3.393 bpb) -> Gen #2 (Ep 12 same-exam 5.017→4.801, -0.217 bpb, cumulative eq. 4.390 eq. bpb, 324 KiB, pure-integer bit-exact).",
      proto_cli_head: "Zero-Dependency Go 1.27 + Python 3 Quick Start (v0.9.0)",
      protos: [
        {
          tag: "SPEC-001 & 002",
          title: "Pure-Int Tensor VM & Zero-Tokenizer HF Bridge",
          body: "AST-enforced zero floats; supports Q8_B32/Q4_B32, RoPE, KV-ring CausalAttn, MoE TopKRoute, SSM, oracle-free Layer 2 formal exams, and real HuggingFace Llama/Qwen Safetensors + tokenizer.json raw-byte scoring."
        },
        {
          tag: "BFT, P2P & DAS",
          title: "Post-Quantum BFT, Delta Sync & Merkle DAS",
          body: "Native ML-DSA-65 2/3+ BFT finality; zero-trust TCP content-addressed delta chunk sync saving 88.6% bandwidth; cross-gen dedup, epoch-end GC, and randomized Merkle DAS anti-withholding slashing."
        },
        {
          tag: "RSI & LAYER 3 BOUNTY",
          title: "Autonomous RSI Agent & NOE Market Bounties",
          body: "rsi_agent.py runs multi-generation autonomous architecture mutation, held-out gating & minting; Studio adds Layer 3 NOE-escrowed Commit-Reveal bounties with ExactMatch functional verification beyond cross-entropy."
        }
      ]
    }
  };

  let lang = "zh";
  let activeStage = 0;

  // Bisection simulator state (T = 1024)
  const T_STEPS = 1024;
  let bisectLo = 0;
  let bisectHi = T_STEPS - 1;
  let bisectBug = 617;
  let bisectRound = 0;

  function $(id) {
    return document.getElementById(id);
  }

  function fmtNum(n) {
    return Number(n).toLocaleString("en-US");
  }

  function renderStatic() {
    const c = CONTENT[lang];
    document.documentElement.lang = lang === "zh" ? "zh-CN" : "en";

    document.querySelectorAll("[data-i18n]").forEach((el) => {
      const key = el.getAttribute("data-i18n");
      if (c[key] !== undefined) el.textContent = c[key];
    });

    // Eras (optional if present)
    if ($("era-grid")) {
      $("era-grid").innerHTML = c.eras
        .map(
          (e) => `
        <div class="era-card ${e.highlight ? "highlight" : ""}">
          <div class="era-tag">${e.tag}</div>
          <h3>${e.title}</h3>
          <p>${e.body}</p>
        </div>`
        )
        .join("");
    }

    // Genesis 3-step guide
    if ($("genesis-grid") && c.genesis_steps) {
      $("genesis-grid").innerHTML = c.genesis_steps
        .map(
          (g) => `
        <div class="card">
          <span class="pill" style="background:var(--accent-soft);color:var(--accent);">${g.tag}</span>
          <h3>${g.title}</h3>
          <p>${g.body}</p>
        </div>`
        )
        .join("");
    }

    // Axioms
    $("axiom-list").innerHTML = c.axioms
      .map(
        (a) => `
      <div class="axiom-item">
        <div class="axiom-idx">${a.idx}</div>
        <div class="axiom-body">
          <h3>${a.title}</h3>
          <p>${a.body}</p>
          <div class="formula">${a.formula.replaceAll("&", "&amp;").replaceAll("<", "&lt;")}</div>
        </div>
      </div>`
      )
      .join("");

    // Genes (optional if present)
    if ($("genes-grid")) {
      $("genes-grid").innerHTML = c.genes
        .map(
          (g) => `
        <div class="gene-card">
          <h3>${g.title}</h3>
          <p>${g.body}</p>
        </div>`
        )
        .join("");
    }

    // Tier table
    $("tier-table-body").innerHTML = c.tiers
      .map(
        (row) =>
          `<tr><td><strong>${row[0]}</strong></td><td>${row[1]}</td><td>${row[2]}</td><td><code>${row[3]}</code></td></tr>`
      )
      .join("");

    // Attacks
    $("attacks-grid").innerHTML = c.attacks
      .map(
        (a) => `
      <div class="card">
        <span class="pill threat">${a.tag}</span>
        <h3>${a.title}</h3>
        <p>${a.body}</p>
      </div>`
      )
      .join("");

    // Frontiers
    $("frontier-grid").innerHTML = c.frontiers
      .map(
        (f) => `
      <div class="card">
        <span class="pill open">${f.tag}</span>
        <h3>${f.title}</h3>
        <p>${f.body}</p>
      </div>`
      )
      .join("");

    // FAQ (all collapsed by default for clean minimalist scanning)
    $("faq-list").innerHTML = c.faq
      .map(
        (item) => `
      <details class="faq-item">
        <summary>
          <span><span class="faq-q-tag">${item.qTag}</span>${item.q}</span>
          <span class="faq-toggle">±</span>
        </summary>
        <div class="faq-answer">${item.a.map((p) => `<p>${p}</p>`).join("")}</div>
      </details>`
      )
      .join("");

    // Glossary
    if ($("glossary-grid") && Array.isArray(c.glossary)) {
      $("glossary-grid").innerHTML = c.glossary
        .map((item) => `<div class="glossary-item"><strong>${item.k}</strong><span>${item.v}</span></div>`)
        .join("");
    }

    // Prototype Milestones
    $("proto-grid").innerHTML = c.protos
      .map(
        (p) => `
      <div class="card">
        <span class="pill" style="background:var(--accent-soft);color:var(--accent);">${p.tag}</span>
        <h3>${p.title}</h3>
        <p>${p.body}</p>
      </div>`
      )
      .join("");

    renderProtoCurve();
    renderStages();
    renderBisect();
    renderLab();
    if (typeof window.__refreshPlaygroundLang === "function") {
      window.__refreshPlaygroundLang();
    }
  }

  let liveLineage = [
    { generation: 0, epoch: 0, name: "ByteM0-Genesis-Uniform", bits_per_byte: 8.0, incumbent_bits_per_byte: 8.0, delta_l_micro_nats: 0, memory_kib: 2.0, minted_noe: 0 },
    { generation: 1, epoch: 6, name: "GenesisChallenger-KN-Bigram", bits_per_byte: 4.607, incumbent_bits_per_byte: 8.0, delta_l_micro_nats: 2351748, memory_kib: 258.0, minted_noe: 28710.94 },
    { generation: 2, epoch: 12, name: "NeuralSSM-RecurrentResidual-d32", bits_per_byte: 4.801, incumbent_bits_per_byte: 5.017, delta_l_micro_nats: 150326, memory_kib: 324.25, minted_noe: 8620.20 }
  ];

  function escSvgText(s) {
    return String(s)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function renderProtoCurve() {
    const el = $("proto-curve-svg");
    if (!el) return;
    const W = 880, H = 195, padL = 78, padR = 32, padT = 28, padB = 42;
    const maxB = 8.2, minB = 3.8;
    const n = Math.max(liveLineage.length, 1);
    let cumEq = 8.0;
    const series = liveLineage.map((g, i) => {
      const dBpb = Number(g.delta_l_bits_per_byte || ((Number(g.delta_l_micro_nats || 0)) / 693147.18));
      if (i > 0) cumEq = Math.max(0.5, cumEq - dBpb);
      const incBpb = Number(g.incumbent_bits_per_byte || ((g.loss_micro_nats ? (Number(g.loss_micro_nats) + Number(g.delta_l_micro_nats || 0)) / 693147.18 : Number(g.bits_per_byte || 8) + dBpb)));
      return { g, eqBpb: i === 0 ? 8.0 : cumEq, incBpb, dBpb };
    });
    const xOf = (i) => n === 1 ? W / 2 : padL + (i / (n - 1)) * (W - padL - padR);
    const yOf = (b) => padT + ((maxB - Math.max(minB, Math.min(maxB, b))) / (maxB - minB)) * (H - padT - padB);
    let grid = "";
    [8, 7, 6, 5, 4].forEach((v) => {
      const y = yOf(v);
      grid += `<line x1="${padL}" y1="${y}" x2="${W - padR}" y2="${y}" stroke="var(--border)" stroke-dasharray="3 3" />`;
      grid += `<text x="${padL - 8}" y="${y + 4}" text-anchor="end" font-family="var(--mono)" font-size="11" fill="var(--ink-faint)">${v}.0 eq</text>`;
    });
    const pts = series.map((s, i) => `${xOf(i).toFixed(1)},${yOf(s.eqBpb).toFixed(1)}`).join(" ");
    const dots = series.map((s, i) => {
      const x = xOf(i), y = yOf(s.eqBpb);
      const anchor = i === 0 ? "start" : (i === series.length - 1 && series.length > 1 ? "end" : "middle");
      const genNum = Number(s.g.generation || 0);
      const epNum = Number(s.g.epoch || 0);
      const topLbl = i === 0
        ? "Gen #0: 8.000 bpb (Genesis)"
        : `Gen #${genNum} (Ep ${epNum}): ${s.incBpb.toFixed(3)}→${Number(s.g.bits_per_byte || 8).toFixed(3)} (-${s.dBpb.toFixed(3)} bpb)`;
      const yLbl = i === 1 ? y + 19 : y - 11;
      const safeName = String(s.g.name || "").slice(0, 26);
      return `<circle cx="${x}" cy="${y}" r="${i === series.length - 1 ? 6 : 5}" fill="var(--accent)" />` +
        `<text x="${x}" y="${yLbl}" text-anchor="${anchor}" font-family="var(--mono)" font-size="10.5" font-weight="700" fill="var(--ink)">${escSvgText(topLbl)}</text>` +
        `<text x="${x}" y="${H - 12}" text-anchor="${anchor}" font-family="var(--mono)" font-size="10" fill="var(--ink-muted)">${escSvgText(safeName)} (${Number(s.g.memory_kib || 0).toFixed(0)} KiB)</text>`;
    }).join("");
    el.innerHTML = `<svg viewBox="0 0 ${W} ${H}" width="100%" role="img" aria-label="Live Testnet Same-Exam Evolution Curve">${grid}` +
      (series.length > 1 ? `<polyline fill="none" stroke="var(--accent)" stroke-width="2.6" points="${pts}" />` : "") +
      `${dots}</svg>`;
  }

  // Sync homepage Section 04 curve with the exact same /synapse/pulse source of truth as Explorer
  fetch("/synapse/pulse", { cache: "no-store" })
    .then((r) => (r.ok ? r.json() : null))
    .then((p) => {
      if (p && Array.isArray(p.lineage) && p.lineage.length) {
        liveLineage = p.lineage;
        renderProtoCurve();
      }
    })
    .catch(() => {});

  function renderStages() {
    const stages = CONTENT[lang].stages;
    $("stage-tabs").innerHTML = stages
      .map(
        (s, idx) => `
      <button type="button" class="stage-tab ${idx === activeStage ? "active" : ""}" data-stage="${idx}" role="tab" aria-selected="${idx === activeStage}">
        <span class="stage-tab-num">${s.num}</span>
        <span class="stage-tab-name">${s.short}</span>
      </button>`
      )
      .join("");

    $("stage-tabs").querySelectorAll(".stage-tab").forEach((btn) => {
      btn.addEventListener("click", () => {
        activeStage = Number(btn.getAttribute("data-stage"));
        renderStages();
      });
    });

    const cur = stages[activeStage];
    const lblIn = lang === "zh" ? "阶段输入" : "Stage Input";
    const lblInv = lang === "zh" ? "共识不变量" : "Consensus Invariant";
    const lblDef = lang === "zh" ? "安全防御目标" : "Adversarial Defense";

    $("stage-detail").innerHTML = `
      <div class="stage-detail-top">
        <h3 style="margin:0;">${cur.name}</h3>
        <span class="stage-window">${cur.window}</span>
      </div>
      <p style="margin:0; font-size:0.95rem; color:var(--ink);">${cur.desc}</p>
      <div class="stage-grid">
        <div>
          <div class="stage-meta-label">${lblIn}</div>
          <div class="stage-meta-val">${cur.inp}</div>
        </div>
        <div>
          <div class="stage-meta-label">${lblInv}</div>
          <div class="stage-meta-val">${cur.inv}</div>
        </div>
        <div>
          <div class="stage-meta-label">${lblDef}</div>
          <div class="stage-meta-val">${cur.def}</div>
        </div>
      </div>`;
  }

  function renderBisect() {
    const leftPct = (bisectLo / T_STEPS) * 100;
    const widthPct = Math.max(0.6, ((bisectHi - bisectLo + 1) / T_STEPS) * 100);
    const bugPct = (bisectBug / T_STEPS) * 100;

    $("bisect-window").style.left = `${leftPct}%`;
    $("bisect-window").style.width = `${widthPct}%`;
    $("bisect-bug").style.left = `${bugPct}%`;

    const resolved = bisectLo === bisectHi;
    if (lang === "zh") {
      $("bisect-status").textContent = `轮次: ${bisectRound} / 10  |  当前争议区间: [${bisectLo}, ${bisectHi}]  |  真实作假步: #${bisectBug}`;
      $("bisect-log").textContent = resolved
        ? `裁决完成！仅用 ${bisectRound} 轮二分即锁定唯一分歧单步 t* = #${bisectLo}。账本仅需 O(1) 重放该单步，确认作弊并罚没押金（50% 永久销毁，50% 奖给挑战者）。`
        : `待裁决：区间宽度 ${bisectHi - bisectLo + 1} 步。下一轮将比对中点 m = ${Math.floor((bisectLo + bisectHi) / 2)} 的步级检查点哈希 h_m。`;
    } else {
      $("bisect-status").textContent = `Round: ${bisectRound} / 10  |  Disputed Range: [${bisectLo}, ${bisectHi}]  |  Hidden Fault Step: #${bisectBug}`;
      $("bisect-log").textContent = resolved
        ? `Arbitration complete! Isolated exact divergent step t* = #${bisectLo} in ${bisectRound} rounds. Ledger replays that single step in O(1), proves fraud, burns 50% of cheater's bond, and awards 50% to challenger.`
        : `Disputed width: ${bisectHi - bisectLo + 1} steps. Next round compares midpoint checkpoint hash h_m at m = ${Math.floor((bisectLo + bisectHi) / 2)}.`;
    }
    $("bisect-step-btn").disabled = resolved;
  }

  function stepBisect() {
    if (bisectLo >= bisectHi) return;
    const mid = Math.floor((bisectLo + bisectHi) / 2);
    bisectRound += 1;
    // Honest challenger agrees with claimant on all steps < bisectBug, disagrees on steps >= bisectBug
    if (mid < bisectBug) {
      bisectLo = mid + 1;
    } else {
      bisectHi = mid;
    }
    renderBisect();
  }

  function resetBisect() {
    bisectLo = 0;
    bisectHi = T_STEPS - 1;
    bisectRound = 0;
    bisectBug = 1 + Math.floor(Math.random() * (T_STEPS - 1));
    renderBisect();
  }

  // SPEC-005 §2.3 reserve-extraction monetary calculation (matches protocol/monetary.go)
  const ALPHA_DEN = 256;
  const R_MIN = 328 / 65536;    // RMinQ16 = 328 (~0.5% log-relative improvement)
  const R_UNIT = 3361 / 65536;  // RUnitQ16 = 3361 (~5% log-relative improvement = 1 standard unit)
  const CANARY_SPAM_MARGIN = -100_000n; // worse than baseline by >100k micro-nats triggers canary slash
  const BOND_NOE = 100n;

  function calcReward(reserveNOE, tierWeight, baseLoss, candLoss) {
    const u = Number(reserveNOE);
    const tierUnitCap = BigInt(Math.floor((u * tierWeight) / ALPHA_DEN));
    if (candLoss >= baseLoss || candLoss <= 0n || baseLoss <= 0n) {
      return { r: 0, n: 0, tierCap: tierUnitCap, reward: 0n };
    }
    const r = Math.log(Number(baseLoss) / Number(candLoss));
    if (r < R_MIN) {
      return { r, n: r / R_UNIT, tierCap: tierUnitCap, reward: 0n };
    }
    const beta = 1 - tierWeight / ALPHA_DEN;
    const n = r / R_UNIT;
    const reward = BigInt(Math.floor(u * (1 - Math.pow(beta, n))));
    return { r, n, tierCap: tierUnitCap, reward };
  }

  function renderLab() {
    const tierVal = $("in-tier").value;
    const tierWeight = Number(tierVal);
    const reserve = BigInt($("in-reserve").value);
    const baseLoss = BigInt($("in-base").value);
    const candLoss = BigInt($("in-cand").value);
    const deltaL = baseLoss - candLoss;

    const tierNameMap = {
      "0.25": lang === "zh" ? "Edge 端侧 (25%)" : "Edge (25%)",
      "0.35": lang === "zh" ? "Desktop 桌面 (35%)" : "Desktop (35%)",
      "0.40": lang === "zh" ? "Flagship 旗舰 (40%)" : "Flagship (40%)"
    };
    $("val-tier").textContent = tierNameMap[tierVal];
    $("val-reserve").textContent = `${fmtNum(reserve)} NOE`;
    $("val-base").textContent = fmtNum(baseLoss);
    $("val-cand").textContent = fmtNum(candLoss);

    const { r, n, tierCap, reward } = calcReward(reserve, tierWeight, baseLoss, candLoss);
    const sign = deltaL > 0n ? "+" : "";
    const rPct = (r * 100).toFixed(2);
    $("out-delta").textContent = `${sign}${fmtNum(deltaL)} (r=${rPct}%)`;
    $("out-env").textContent = `${fmtNum(tierCap)} NOE / r_unit`;

    const card = $("out-reward-card");
    card.classList.remove("mint", "zero", "slash");

    if (deltaL <= CANARY_SPAM_MARGIN) {
      card.classList.add("slash");
      $("out-reward").textContent = `0 NOE  (-${BOND_NOE} NOE Bond Slashed)`;
      $("out-gate").textContent = lang === "zh" ? "金丝雀快筛淘汰（严重劣于基线）" : "Rejected at Canary Screening";
      $("out-verdict").textContent =
        lang === "zh"
          ? `垃圾提交触发押金罚没：${BOND_NOE / 2n} NOE 永久销毁（通缩黑洞），${BOND_NOE / 2n} NOE 奖励验证者；基线保持不变。`
          : `Spam bond slashed: ${BOND_NOE / 2n} NOE permanently burned (deflationary sink), ${BOND_NOE / 2n} NOE to verifiers; baseline unchanged.`;
    } else if (r < R_MIN) {
      card.classList.add("zero");
      $("out-reward").textContent = "0 NOE";
      $("out-gate").textContent =
        lang === "zh" ? `未达相对门槛 r_min (~0.50%，RMinQ16=328)` : `Below relative threshold r_min (~0.50%, RMinQ16=328)`;
      $("out-verdict").textContent =
        lang === "zh"
          ? "无实质突破 → 严格零增发！全局基线保持 M_{t-1}，诚实押金原路退还。"
          : "No material breakthrough → strictly 0 issuance. Baseline stays M_{t-1}; honest bond returned.";
    } else {
      card.classList.add("mint");
      $("out-reward").textContent = `+${fmtNum(reward)} NOE`;
      $("out-gate").textContent =
        lang === "zh" ? `突破达标 (r=${rPct}% ≥ 0.50%, n=${n.toFixed(2)}×r_unit)` : `Breakthrough qualified (r=${rPct}% ≥ 0.50%, n=${n.toFixed(2)}×r_unit)`;
      $("out-verdict").textContent =
        lang === "zh"
          ? `胜出大脑永久开源并棘轮更新为新基线 M_t = ${fmtNum(candLoss)} μnat；按 SPEC-005 储备提取公式铸造 ${fmtNum(reward)} NOE。`
          : `Winning brain permanently open-sourced; baseline ratchets to M_t = ${fmtNum(candLoss)} μnat; ${fmtNum(reward)} NOE minted under SPEC-005.`;
    }

    // Anti-sandbagging check (SPEC-005 §2.3 split-invariance): U(1-β^x) + Uβ^x(1-β^y) = U(1-β^{x+y})
    if (r >= R_MIN * 2) {
      const midLoss = BigInt(Math.round(Math.sqrt(Number(baseLoss) * Number(candLoss))));
      const r1 = calcReward(reserve, tierWeight, baseLoss, midLoss).reward;
      const r2 = calcReward(reserve - r1, tierWeight, midLoss, candLoss).reward;
      const splitTotal = r1 + r2;
      const diff = splitTotal - reward;
      if (lang === "zh") {
        $("out-sandbag").textContent =
          `SPEC-005 拆期无关性：一次性提交得 ${fmtNum(reward)} NOE；拆成两期共得 ${fmtNum(splitTotal)} NOE（差额 ${diff <= 0n ? fmtNum(diff) : "+" + fmtNum(diff)} NOE，仅向下取整误差）。拆期最多拿得一样多，且在对手抢先或其他档位铸币时严格更亏。`;
      } else {
        $("out-sandbag").textContent =
          `SPEC-005 split-invariance: single submission yields ${fmtNum(reward)} NOE vs. 2-epoch split ${fmtNum(splitTotal)} NOE (delta ${diff} NOE, floor rounding only). Splitting never earns more and strictly loses if rivals advance or other tiers mint in between.`;
      }
    } else {
      $("out-sandbag").textContent =
        lang === "zh"
          ? "当 ΔL ≥ 2·ΔL_min（40,000 μnat）时，此处将自动对比一次性发布与拆期藏私的精确铸币收益。"
          : "Increase ΔL to at least 2·ΔL_min (40,000 μnat) to compare honest release vs. 2-epoch sandbagging payouts.";
    }
  }

  // Event bindings
  $("lang-zh").addEventListener("click", () => {
    lang = "zh";
    $("lang-zh").classList.add("active");
    $("lang-en").classList.remove("active");
    renderStatic();
  });

  $("lang-en").addEventListener("click", () => {
    lang = "en";
    $("lang-en").classList.add("active");
    $("lang-zh").classList.remove("active");
    renderStatic();
  });

  $("theme-toggle").addEventListener("click", () => {
    const cur = document.documentElement.getAttribute("data-theme");
    document.documentElement.setAttribute("data-theme", cur === "dark" ? "light" : "dark");
  });

  $("bisect-step-btn").addEventListener("click", stepBisect);
  $("bisect-reset-btn").addEventListener("click", resetBisect);

  ["in-tier", "in-reserve", "in-base", "in-cand"].forEach((id) => {
    $(id).addEventListener("input", renderLab);
    $(id).addEventListener("change", renderLab);
  });

  $("preset-breakthrough").addEventListener("click", () => {
    $("in-base").value = "2450000";
    $("in-cand").value = "2150000";
    renderLab();
  });
  $("preset-stagnant").addEventListener("click", () => {
    $("in-base").value = "2450000";
    $("in-cand").value = "2420000";
    renderLab();
  });
  $("preset-spam").addEventListener("click", () => {
    $("in-base").value = "2450000";
    $("in-cand").value = "2850000";
    renderLab();
  });

  const mobileBtn = $("mobile-menu-btn");
  const mobileDrawer = $("mobile-nav-drawer");
  if (mobileBtn && mobileDrawer) {
    mobileBtn.addEventListener("click", () => {
      const open = mobileDrawer.classList.toggle("open");
      mobileBtn.setAttribute("aria-expanded", String(open));
    });
    mobileDrawer.querySelectorAll("a").forEach((a) => {
      a.addEventListener("click", () => {
        mobileDrawer.classList.remove("open");
        mobileBtn.setAttribute("aria-expanded", "false");
      });
    });
  }

  // Direct links to the existing sections must still reveal their contents.
  function revealSection(hash) {
    const target = $(hash.slice(1));
    if (!target) return;
    for (let el = target; el; el = el.parentElement) {
      if (el.tagName === "DETAILS") el.open = true;
    }
  }
  document.querySelectorAll('a[href^="#"]').forEach(link => {
    link.addEventListener("click", () => revealSection(link.hash));
  });
  window.addEventListener("hashchange", () => revealSection(location.hash));
  revealSection(location.hash);

  // Initial render
  renderStatic();
  initPlayground();
})();

/* ============================================================================
 * LIVE IN-BROWSER SPEC-001 PLAYGROUND (GENESIS TESTNET .NOE WEIGHTS)
 * ============================================================================ */
function initPlayground() {
  if (typeof window === "undefined" || !window.NoegesisVM || !document.getElementById("play-gens")) {
    return;
  }

  // Unified with live noegesis-testnet-1 lineage (/synapse/pulse) — bit-exact same .noe files & WeightRoots!
  const GENS = [
    {
      id: 0,
      file: "brains/gen0.noe",
      label: "Gen #0 · Uniform",
      sub: "8.000 bpb · 1.1 KiB · +0 NOE",
      expectedArch: "c09861a2c22e138b",
      expectedWRoot: "fd56ec725d24483fae6af0a9db4004db6a5815ff18fb28786c9d8874dd2ac651"
    },
    {
      id: 1,
      file: "brains/gen1.noe",
      label: "Gen #1 · KN-Bigram",
      sub: "Ep 6: 8.000→4.607 (-3.393 bpb) · +28.7k NOE",
      expectedArch: "cc809684964dfcda",
      expectedWRoot: "e2023ac5774b8f248ae2044d983277fbed402ee4baad2803a914442586ca36f8"
    },
    {
      id: 2,
      file: "brains/gen2.noe",
      label: "Gen #2 · NeuralSSM-d32",
      sub: "Ep 12: 5.017→4.801 (-0.217 bpb) · +8.6k NOE",
      expectedArch: "323ce1dc6b97c422",
      expectedWRoot: "589bd61b211025a92eb9a35060d952b817ded441331e524cfff34730d555e252"
    }
  ];

  const cache = new Map();
  let activeIdx = 2;

  const gensEl = document.getElementById("play-gens");
  const promptEl = document.getElementById("play-prompt");
  const dlEl = document.getElementById("play-download");

  // Both views select the same bundled model. Keep the controls mounted for keyboard focus.
  const lineage = document.getElementById("lineage-select");
  const auditBox = document.getElementById("play-audit-box");
  let runId = 0;

  function selectGen(i) {
    activeIdx = i;
    if (auditBox) auditBox.hidden = true;
    gensEl.querySelectorAll("button").forEach((btn, index) => {
      btn.classList.toggle("active", index === i);
      btn.setAttribute("aria-pressed", String(index === i));
      lineage?.children[index].setAttribute("aria-pressed", String(index === i));
    });
    runCurrent();
  }

  function renderGenButtons() {
    GENS.forEach((g, i) => {
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "play-gen-btn";
      btn.dataset.gen = i;
      btn.innerHTML = `<span class="g-top">${g.label}</span><span class="g-sub">${g.sub}</span>`;
      btn.addEventListener("click", () => selectGen(i));
      gensEl.append(btn);

      if (lineage) {
        const step = document.createElement("button");
        step.type = "button";
        step.title = g.label;
        step.textContent = "Gen " + String(i).padStart(2, "0");
        step.addEventListener("click", () => selectGen(i));
        lineage.append(step);
      }
    });
  }

  function byteLabel(b) {
    if (b === 32) return "␣";
    if (b === 10) return "↵";
    if (b === 9) return "⇥";
    if (b >= 33 && b <= 126) return String.fromCharCode(b);
    return "0x" + b.toString(16).padStart(2, "0");
  }

  function heatColor(bpb) {
    if (bpb <= 2.0) return { bg: "rgba(24, 130, 82, 0.24)", bd: "rgba(24, 130, 82, 0.45)" };
    if (bpb <= 4.0) return { bg: "rgba(82, 183, 136, 0.16)", bd: "rgba(82, 183, 136, 0.35)" };
    if (bpb <= 5.8) return { bg: "rgba(217, 130, 43, 0.20)", bd: "rgba(217, 130, 43, 0.40)" };
    return { bg: "rgba(185, 45, 50, 0.22)", bd: "rgba(185, 45, 50, 0.45)" };
  }

  function escHtml(s) {
    return String(s)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  async function purgeBrainFromCache(filePath) {
    if (typeof caches === "undefined") return;
    try {
      const absUrl = new URL(filePath, window.location.href).href;
      const keys = await caches.keys();
      await Promise.all(
        keys.map(async (k) => {
          const c = await caches.open(k);
          await c.delete(filePath);
          await c.delete("/" + filePath.replace(/^\/+/, ""));
          await c.delete(absUrl);
        })
      );
    } catch {}
  }

  async function fetchAndVerifyBrain(g, fetchOpts) {
    const resp = await fetch(g.file, fetchOpts);
    if (!resp.ok) throw new Error("Failed to fetch " + g.file + " (HTTP " + resp.status + ")");
    const buf = await resp.arrayBuffer();
    const brain = window.NoegesisVM.decodeBrainNOE(buf);
    const hashes = await window.NoegesisVM.verifyBrainHashes(brain);
    const archOK = !g.expectedArch || hashes.archHashHex.startsWith(g.expectedArch);
    const wrootOK = !g.expectedWRoot || hashes.weightRootHex.startsWith(g.expectedWRoot);
    return { brain, hashes, archOK, wrootOK };
  }

  function loadBrain(idx) {
    if (!cache.has(idx)) {
      cache.set(idx, verifyModel(idx).catch(err => {
        cache.delete(idx);
        throw err;
      }));
    }
    return cache.get(idx);
  }

  async function verifyModel(idx) {
    const g = GENS[idx];
    let loaded = await fetchAndVerifyBrain(g, {});
    if (!loaded.archOK || !loaded.wrootOK) {
      // Stale/corrupted SW or HTTP cache entry detected — purge and refetch fresh from network once.
      await purgeBrainFromCache(g.file);
      loaded = await fetchAndVerifyBrain(g, { cache: "reload" });
      if (!loaded.archOK || !loaded.wrootOK) {
        throw new Error(
          "Integrity mismatch for " + g.file +
          " (expected Arch " + g.expectedArch + "… / WRoot " + g.expectedWRoot +
          "…, got " + loaded.hashes.archHashHex.slice(0, 16) + "… / " + loaded.hashes.weightRootHex.slice(0, 16) + "…)"
        );
      }
    }
    return { brain: loaded.brain, hashes: loaded.hashes };
  }

  const bars = document.getElementById("score-bars");
  const verdict = document.getElementById("trial-verdict");
  const hint = document.getElementById("play-nonascii-hint");
  const zh = () => document.documentElement.lang.startsWith("zh");
  let scores = [];
  let state = "loading";

  // Show the same per-byte loss as the detailed view, relative to uniform guessing.
  function renderComparison() {
    const labels = zh() ? ["随机猜", "第 1 代", "第 2 代"] : ["Random", "Gen 1", "Gen 2"];
    [...lineage.children].forEach((el, i) => { el.textContent = labels[i]; });
    hint.hidden = !/[^\x00-\x7f]/.test(promptEl.value);
    hint.textContent = zh() ? "模型按字节预测。一个汉字通常占三个字节，英文训练的模型可能猜不准。" :
      "These models predict bytes. Characters spanning several bytes can be harder for these English-trained models.";
    const status = {
      loading: zh() ? "正在比较三个模型…" : "Comparing three models…",
      long: zh() ? "文字较长，点「比一比」开始，可能需要一点时间。" : "Select Compare to process longer text. It may take a moment.",
      short: zh() ? "请再输入几个字，试试完整的一句话。" : "Enter a few more characters to compare.",
      failed: zh() ? "模型未能全部加载或通过校验，请联网后再试。" : "Some models could not load or verify. Reconnect and try again."
    };
    if (state !== "ready") {
      bars.replaceChildren();
      verdict.textContent = status[state];
      return;
    }
    const best = Math.min(...scores);
    const winner = scores.indexOf(best);
    const tie = scores.filter(s => s === best).length > 1;
    verdict.textContent = tie ? (zh() ? "这句话上，几个模型并列第一" : "A tie on this sentence") :
      (zh() ? `这句话，${labels[winner]}表现最好` : `${labels[winner]} predicts this sentence best`);
    const max = Math.max(...scores);
    bars.innerHTML = scores.map((score, i) => `
      <div class="score-row ${score === best ? "best" : ""}">
        <span>${labels[i]}</span>
        <span class="score-track"><span style="width:${100 * score / max}%"></span></span>
        <span>${score}%</span>
      </div>`).join("");
  }
  window.__refreshPlaygroundLang = renderComparison;

  async function runCurrent(event) {
    const request = ++runId;
    const g = GENS[activeIdx];
    const text = promptEl.value;
    dlEl.href = g.file;
    dlEl.download = "noegesis-" + g.file.split("/").pop();
    state = event?.type === "input" && text.length > 500 ? "long" : text.trim().length < 2 ? "short" : "loading";
    const valid = state === "loading";
    renderComparison();
    for (const id of ["pm-bpb", "pm-delta", "pm-ratio", "pm-gas", "pm-hashes", "play-heatmap", "play-top5"]) {
      document.getElementById(id).textContent = "";
    }
    document.getElementById("pm-verify").textContent = valid ? "Loading & hashing " + g.file + "..." : "—";
    if (!valid) return;

    // A missing peer model must not prevent inspecting a verified local model.
    const runs = GENS.map(async (_, i) => {
      const loaded = await loadBrain(i);
      if (request !== runId) return;
      return { ...loaded, res: window.NoegesisVM.analyzePrompt(loaded.brain, text) };
    });
    Promise.all(runs).then(results => {
      if (request !== runId) return;
      scores = results.map(({ res }) => +(res.promptBitsPerByte / 8 * 100).toFixed(1));
      state = "ready";
      renderComparison();
    }).catch(() => {
      if (request !== runId) return;
      state = "failed";
      renderComparison();
    });
    try {
      const result = await runs[activeIdx];
      if (request !== runId) return;
      const { brain, hashes, res } = result;

      const archOK = hashes.archHashHex.startsWith(g.expectedArch);
      const wrootOK = hashes.weightRootHex.startsWith(g.expectedWRoot);
      const verifiedOK = archOK && wrootOK;
      document.getElementById("pm-bpb").textContent = res.promptBitsPerByte.toFixed(3) + " bpb";
      const savedPct = ((8.0 - res.promptBitsPerByte) / 8.0) * 100;
      document.getElementById("pm-delta").textContent =
        (savedPct >= 0 ? "-" : "+") + Math.abs(savedPct).toFixed(1) + "% bits vs Gen #0 (8.000 bpb)";
      document.getElementById("pm-ratio").textContent = res.compressionRatio.toFixed(2) + "x";
      document.getElementById("pm-gas").textContent =
        res.gasPerToken.toLocaleString("en-US") + " gas/byte · " + (brain.byteLength / 1024).toFixed(1) + " KiB";

      document.getElementById("pm-verify").textContent = verifiedOK
        ? "✓ SHA-256 ArchHash & WeightRoot Verified (0 floats)"
        : "⚠ Hash Mismatch Detected";
      document.getElementById("pm-verify").style.color = verifiedOK ? "var(--accent)" : "var(--amber)";
      document.getElementById("pm-hashes").textContent =
        "Arch: " + hashes.archHashHex.slice(0, 12) + "… · WRoot: " + hashes.weightRootHex.slice(0, 12) + "…";

      // Per-byte surprise heatmap
      const hm = document.getElementById("play-heatmap");
      let hmHtml = `<span class="hm-tok" title="Start byte" style="opacity:0.65;">${escHtml(byteLabel(res.firstByte))}</span>`;
      for (const item of res.perByte) {
        const col = heatColor(item.bpb);
        hmHtml += `<span class="hm-tok" style="background:${col.bg};border-color:${col.bd};" title="byte=${item.byte} | ${item.bpb.toFixed(2)} bpb | p=${(item.prob * 100).toFixed(1)}%">${escHtml(byteLabel(item.byte))}</span>`;
      }
      hm.innerHTML = hmHtml;

      // Top-5 next-byte bars
      const topEl = document.getElementById("play-top5");
      topEl.innerHTML = res.topNext
        .map((t) => {
          const pct = (t.prob * 100).toFixed(1);
          return `
          <div class="top5-item">
            <div style="display:flex;justify-content:space-between;">
              <strong>'${escHtml(byteLabel(t.byte))}'</strong>
              <span>${pct}%</span>
            </div>
            <div class="top5-bar-bg"><div class="top5-bar" style="width:${Math.min(100, t.prob * 100).toFixed(1)}%;"></div></div>
            <div style="color:var(--ink-faint);font-size:0.68rem;">Q16: ${(t.logitQ16 / 65536).toFixed(2)}</div>
          </div>`;
        })
        .join("");
    } catch (err) {
      if (request !== runId) return;
      document.getElementById("pm-verify").textContent = "Error: " + err.message;
    }
  }

  document.getElementById("play-run").addEventListener("click", runCurrent);
  promptEl.addEventListener("input", runCurrent);
  promptEl.addEventListener("keydown", e => {
    if (e.key === "Enter" && !e.isComposing) runCurrent();
  });
  document.querySelectorAll(".play-preset").forEach((btn) => {
    btn.addEventListener("click", () => {
      promptEl.value = btn.getAttribute("data-prompt");
      runCurrent();
    });
  });

  // 1-Click Mobile Light Verifier & Watcher Audit (Canary + Merkle Root + Resource Bounds)
  const auditBtn = document.getElementById("play-audit-btn");
  if (auditBtn && auditBox) {
    auditBtn.addEventListener("click", async () => {
      const g = GENS[activeIdx];
      const t0 = performance.now();
      auditBox.hidden = false;
      auditBox.textContent = "Running Light Verifier (SHA-256 Root + Merkle DAS chunks + SPEC-001 Canary)...";
      try {
        const { brain, hashes } = await loadBrain(activeIdx);
        if (g !== GENS[activeIdx]) return;
        const archMatch = hashes.archHashHex.startsWith(g.expectedArch);
        const wrootMatch = hashes.weightRootHex.startsWith(g.expectedWRoot);
        const canarySample = "SPEC-001 pure-integer Q16.16 deterministic evaluation is verified in CI to produce identical Loss_int64 across 5 OS/arch targets.";
        const canaryRes = window.NoegesisVM.analyzePrompt(brain, canarySample);
        const memOK = brain.byteLength <= 512 * 1024;
        const gasOK = brain.gasPerToken <= 131072;
        const allPass = archMatch && wrootMatch && memOK && gasOK;
        const ms = (performance.now() - t0).toFixed(1);
        const summary = zh()
          ? (allPass ? "检查通过。模型指纹与网站公布的记录一致。" : "检查未通过，请重新加载模型。")
          : (allPass ? "Checks passed. The fingerprints match the published model." : "Checks failed. Reload the model.");
        auditBox.innerHTML =
          `<strong>${summary}</strong><details><summary>${zh() ? "查看检查记录" : "View checks"}</summary>` +
          `<div>${allPass ? "MOBILE LIGHT VERIFIER PASSED" : "AUDIT MISMATCH"} (${ms} ms)</div>` +
          `<div>ArchHash ${hashes.archHashHex.slice(0, 16)} (${archMatch ? "MATCH" : "FAIL"}) · WeightRoot ${hashes.weightRootHex.slice(0, 16)} (${wrootMatch ? "MATCH" : "FAIL"})</div>` +
          `<div>${brain.tensors.length} tensors · ${(brain.totalWeightBytes / 1024).toFixed(1)} KiB · Memory ${memOK ? "OK" : "EXCEEDED"} · Gas ${gasOK ? "OK" : "EXCEEDED"}</div>` +
          `<div>SPEC-001 canary · ${canaryRes.promptBitsPerByte.toFixed(3)} bpb (${canaryRes.compressionRatio.toFixed(2)}x)</div></details>`;
      } catch (err) {
        if (g !== GENS[activeIdx]) return;
        auditBox.textContent = "Light Verifier error: " + err.message;
      }
    });
  }

  // Register offline-capable PWA Service Worker
  if ("serviceWorker" in navigator) {
    navigator.serviceWorker.register("/sw.js").catch(() => {});
  }

  renderGenButtons();
  selectGen(activeIdx);
}
