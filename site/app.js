(() => {
  "use strict";
  const CONTENT = {
    zh: {
      nav_play: "体验 AI",
      nav_download: "下载模型",
      hero_download: "下载模型 ↓",
      nav_start: "如何参与",
      nav_progress: "测试网进度",
      nav_exp: "进化记录",
      nav_faq: "常见问题",
      nav_mech: "技术资料",
      hero_kind: "开源 AI 网络",
      hero_title: "一个持续进化的",
      hero_em: "公共开源 AI",
      drag_hint: "⟲　拖动旋转 · 进化示意",
      lineage_heading: "模型进化",
      hero_subtitle: "谁都可以训练新模型。新旧模型做同一套题，区块链记录成绩。胜出的模型公开分享，成为下一轮的起点。",
      cta_play: "立即体验",
      cta_join: "我能做什么",
      hero_note: "试试创世模型和两代冠军，无需注册。",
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
      tri2_desc: "选择模型代次，再选择已下载的 .noe 文件。浏览器在本机比对，文件不会上传。",
      tri2_btn: "验证本地文件 →",
      tri3_tag: "适合开发者",
      tri3_title: "改进下一代 AI",
      tri3_desc: "主线已切换到 Wire v11。你可以在本地开发网训练模型，与本地基线比成绩。公开参赛尚未开放。",
      tri3_btn: "查看开发指南 →",
      s8_title: "第一次来，可能想问",
      basic_q0: "这里的 AI 能和我聊天吗？",
      basic_a0: "目前不能。它们学的是根据前面的文字预测下一个字节。你可以把这当作一场接龙比赛，看看哪一代更懂这句话的规律。",
      basic_q1: "我输入的句子会被拿去训练吗？",
      basic_a1: "不会。比较在浏览器里完成，输入的内容不会上传。想让社区看到你的发现，需要你自己去讨论区分享。",
      basic_q2: "为什么有时旧模型表现更好？",
      basic_a2: "一句话只能测出模型在这句话上的表现。正式比较会让新旧模型做同一套题，用整套题的成绩来判断有没有进步。",
      basic_q3: "参与需要买币吗？",
      basic_a3: "体验模型、验证文件和参与讨论都不需要钱包或代币。技术测试网尚未开放，将只邀请节点运营者参加，不设奖励。公开测试网还没有开放日期。",
      learn_title: "深入了解",
      nav_sec: "安全与验签",
      cta_wp: "阅读白皮书 ↗",
      contribute: "贡献代码 ↗",
      gen_cli_head: "从主线编译 Wire v11 节点（需要 Git、Make 和 Go 1.27+）",
      node_open: "编译后留在 noegesis 目录，按下方步骤启动独立开发网。请使用新的数据目录和创世文件，勿复用旧网数据。",
      node_guide: "启动本地节点 →",
      train_guide: "本地训练步骤 →",
      verify_guide: "下载并验真本地模型 →",
      network_guide: "测试网计划 ↗",
      learn_genesis: "如何在电脑上运行节点、训练模型？",
      learn_mechanism: "模型如何评分，为什么要公开？",
      learn_economics: "模拟一轮比赛与奖励计算",
      learn_prototype: "历史测试网的模型成绩",
      "learn_advanced-faq": "技术问答与待解决的问题",
      more_links: "项目链接与协议规范",
      hero_meta: "历史演示 · 测试网均未开放",
      tier_note: "下表是规划中的计算档位。公开测试网计划先开放 Edge。Desktop 和 Flagship 仍需完成大模型验证与分发测试。",
      simulation_note: "教学模拟 · 公开测试网计划先开放 Edge 档。下方假设统计显著性等条件已满足，结果仅用于演示。技术测试网不设奖励。",
      pm_verify: "模型文件指纹",
      pm_bpb: "平均每字节所需比特（越低越好）",
      pm_heat_lbl: "逐字节预测结果（绿色表示更准，红色表示偏差更大）",
      gloss_summary: "术语速查 · bpb、开源棘轮、节点与免费席位",
      glossary: [
        { k: "bpb（每字节比特数）", v: "衡量 AI 预测下一个字节有多准。随机乱猜是 8.000 bpb，越低表示在这份考卷上预测越准。注意：每期考卷不同，只能在「同一张考卷」上比较新旧冠军！" },
        { k: "ΔL（净熵减）与 μnat", v: "同一张考卷上「旧冠军得分 − 新冠军得分」的净进步量（1 bpb ≈ 693,147 μnat）。奖励还取决于相对进步幅度和统计显著性等条件。" },
        { k: "开源棘轮", v: "达标的冠军公开模型程序和权重，供下一轮继续改进。" },
        { k: "节点", v: "运行网络软件、同步区块并检查记录的电脑。" },
        { k: "验证者", v: "参与区块提议和投票的节点。" },
        { k: "中继刷新", v: "只表示最近收到节点消息，链是否前进要看区块高度和出块时间。" },
        { k: "Q16.16", v: "用固定小数位的整数运算，使不同设备可以复算成绩。" },
        { k: "免费席位", v: "协议为零余额参与者设计的有限名额。公开测试网尚未开放。" },
      ],
      play_audit_btn: "检查网页副本",
      play_dl: "下载所选模型 →",
      pm_ratio: "无损压缩倍数",
      pm_top_lbl: "Top-5 下一个字节预测分布（Q16.16 纯整数输出）",
      genesis_steps: [
        { tag: "01", title: "运行本地节点", body: "开发网从创世模型开始。新建的本地网络有自己的区块和比赛记录。" },
        { tag: "02", title: "训练候选模型", body: "在另一终端运行训练示例。模型从本地节点读取基线，训练过程由你决定。" },
        { tag: "03", title: "查看结果", body: "等待本轮结束。只有同卷成绩达到改进门槛并通过验证，胜者才会成为本地新基线。" },
      ],
      bisect_drawer: "规划演示 · 二分查找评分分歧",
      sec_drawer: "验证中有哪些风险和待解决的问题？",
      eras: [
        { tag: "Era 01 · 原子稀缺", title: "商品货币（黄金）", body: "锚定地质稀缺性，抗伪造但清算迟缓，本身是静止资本，不产生任何知识复利。" },
        { tag: "Era 02 · 主权信用", title: "现代法币", body: "锚定税收与法律强制，清算高效，但结构性面临任意超发稀释与中心化政治捕获。" },
        { tag: "Era 03 · 热力学增熵", title: "比特币（PoW）", body: "锚定可验证的哈希做功，首次实现去信任货币；但算力支出在物理上纯属废热耗散。" },
        { tag: "Era 04 · 信息负熵", title: "Noegesis（PoI）", body: "锚定可验证的信息熵减：每一枚 NOE 都对应人类对世界压缩率与真理认知的不可逆跃升。", highlight: true }
      ],
      svg_ratchet_cap: "开源棘轮示意图 · 阶梯表示公共基线。只有达标的冠军才能让它上升。",
      s2_num: "SECTION 02 · 五大第一性原理公理",
      s2_title: "五大第一性原理公理",
      s2_lead: "每一条公理都对应一条不可妥协的物理、信息论或密码学约束，不依赖任何中心化委员会或善意假设。",
      axioms: [
        {
          idx: "AXIOM 01",
          title: "如何衡量预测能力？",
          body: "在同一份考卷上，预测越准，记录数据所需的平均比特数越少。这个指标衡量字节预测能力，不能涵盖所有智能任务。",
          formula: "bpb = −Σ log₂ P(xᵢ | x₁…xᵢ₋₁) / N"
        },
        {
          idx: "AXIOM 02",
          title: "先锁定模型，再确定考卷",
          body: "先提交模型指纹，降低看到考卷后换模型的风险。当前考卷来源仍依赖区块提议者，数据何时创建及是否已被学过，仍需进一步验证。",
          formula: "H_commit < H_exam < H_reveal"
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
          body: "新模型通过同卷比较和验证后，冠军的模型程序与权重公开，成为下一轮基线。训练过程、数据和团队分工由提交者自行安排。",
          formula: "Mₜ = winner  /  Mₜ = Mₜ₋₁"
        },
        {
          idx: "AXIOM 05",
          title: "区块与比赛",
          body: "一轮比赛跨越多个区块。区块记录提交、揭示与结算，验证节点会完整复算暂定胜者的成绩。",
          formula: "承诺 → 出题 → 揭示 → 复核 → 结算"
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
      th_role: "用途",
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
          inv: "提交的指纹必须与揭示的模型一致",
          def: "防御：当期抄作业、内存池抢跑"
        },
        {
          num: "02", short: "确定考卷", name: "Stage 2 · 确定考卷", window: "(H_commit, H_exam]",
          desc: "锁定候选模型后确定本轮考卷。出题过程仍依赖提议者。多方随机选题和形式化题目接入共识属于后续计划。",
          inp: "本轮考卷数据",
          inv: "新旧模型使用相同考卷",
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
          desc: "在同一份考卷上比较候选模型和基线。得分改善还要通过相对进步和统计显著性等门槛，才有资格获得奖励。",
          inp: "SPEC-001 纯整数虚拟机全量考卷执行",
          inv: "纯整数确定性 Loss_int64（已在 CI 的 5 个 OS/arch 目标上验证一致）",
          def: "防御：浮点漂移共识分叉"
        },
        {
          num: "06", short: "复核", name: "Stage 6 · 复核成绩", window: "(H_eval, H_final]",
          desc: "节点完整重跑暂定胜者，检查申报成绩。下方交互式二分只是未来验证方案的演示。",
          inp: "暂定胜者的模型程序、权重和考卷",
          inv: "完整复算结果必须与申报相符",
          def: "发现虚报成绩"
        },
        {
          num: "07", short: "棘轮铸币", name: "Stage 7 · 棘轮更新与铸币（Ratchet & Mint）", window: "H_final",
          desc: "经复核的冠军成为下一轮基线。没有模型达到改进门槛时，保留原基线，本轮不发放进步奖励。",
          inp: "终局无争议胜者 M* 或停滞纪元信号",
          inv: "依据同卷比较决定是否更新基线",
          def: "防御：闭源垄断、无效通胀"
        }
      ],
      bisect_title: "乐观二分欺诈挑战模拟器（O(log₂ T) 单步裁决）",
      bisect_desc: "当前节点会完整复算胜者。下面演示未来的分步验证方案。假设 1,024 步中有一步计算出错，每轮排除一半，最多十轮就能定位。",
      bisect_next: "推进 1 轮二分",
      bisect_reset: "重置 / 随机作假步",
      s5_num: "SECTION 05 · 货币政策与博弈实证",
      s5_title: "弹性铸币与反藏私通缩实验室",
      s5_lead: "拖动滑块，估算不同进步幅度对应的奖励。",
      lab_tier: "计算生态位档位 (w_c)",
      lab_reserve: "剩余未铸造储备 U_t (NOE)",
      lab_base: "当前基线 Loss_int64 (μnat)",
      lab_cand: "候选大脑 Loss_int64 (μnat)",
      pre_bt: "场景：有效突破",
      pre_st: "场景：无突破零增发",
      pre_sp: "模拟快筛淘汰",
      out_delta: "净熵减 ΔL (μnat)",
      out_env: "每个标准进步单位的估算奖励",
      out_mint: "本纪元铸币与基线裁决",
      out_sandbag_k: "反藏私拆分检验（若将 ΔL 故意拆成 2 期提交）",
      s6_num: "SECTION 06 · 对抗博弈论",
      s6_title: "四大攻击面与博弈防御",
      s6_lead: "假设所有参与者都是极致理性、甚至充满恶意的经济博弈者，协议靠密码学与激励结构让作弊成为严格负收益策略。",
      attacks: [
        { tag: "01", title: "题目泄露", body: "先锁定模型，降低事后换模型的风险。仍需改进考卷的来源验证。" },
        { tag: "02", title: "替换模型", body: "揭示时核对提交者、模型程序与权重指纹。" },
        { tag: "03", title: "虚报成绩", body: "节点会重新计算胜者的成绩。" },
        { tag: "04", title: "算力集中", body: "不同计算预算是规划中的限制方式，实际效果仍需验证。" },
      ],
      s7_num: "SECTION 07 · 学术诚实边界",
      s7_title: "当前未解前沿问题（绝不掩饰难点）",
      s7_lead: "正如真正的科学工程所要求的那样，v0.1 明确列出尚未彻底攻克的六大硬骨头，作为从 Phase 0 走向主网的公开研究议程。",
      frontiers: [
        { tag: "01", title: "考卷来源", body: "如何让多方共同决定考卷，并减少数据污染？" },
        { tag: "02", title: "评估范围", body: "字节预测的进步能否推广到更复杂的任务？" },
        { tag: "03", title: "复算成本", body: "如何降低验证更大模型的成本？" },
        { tag: "04", title: "文件可用性", body: "历史文件缺少提供者时，如何让用户仍能取回全部分片？" },
        { tag: "05", title: "公平比较", body: "如何为不同架构计算可比的资源消耗？" },
        { tag: "06", title: "公开发布", body: "如何评估公开模型的滥用风险？" },
      ],
      faq: [
        { qTag: "01", q: "一个人也能改进模型吗？", a: ["个人或团队都可以自由训练。协议按提交的模型评分，团队内部如何分工由成员自行决定。"] },
        { qTag: "02", q: "下一代冠军怎样产生？", a: ["候选模型与上一代做同一份考卷。只有达到改进门槛并通过复核的胜者才能接替上一代。没有合格胜者就沿用原模型。"] },
        { qTag: "03", q: "冠军需要公开什么？", a: ["当前小模型公开可执行的模型程序和权重。训练源码和原始数据未必随模型提供。"] },
        { qTag: "04", q: "模型从哪里下载？", a: ["官网和 GitHub 提供旧测试网的创世模型和两代冠军模型。下载页只核对这三份 .noe 存档。本地开发网的模型可从自己的节点按代次下载。RC2 节点软件暂未开放下载。"] },
        { qTag: "05", q: "大模型如何分块分发？", a: ["按设计，链上记录模型清单，节点在链下逐块传输和校验权重。研发团队已在本地测试分块校验和断点续传。官网目前只提供完整的模型存档。"] },
        { qTag: "06", q: "测试网进展到哪一步了？", a: ["主线已切换到 Wire v11。团队加强了节点 HTTP 接口防护，补充故障恢复测试并更新运维手册。受邀技术测试网尚未开放，不设奖励。开网前，需由未参与编写项目代码的人按运维手册完成所有步骤，并记录操作过程和遇到的问题。还需在至少四台机器、两个网络上连续演练 72 小时。", "公开测试网首期计划只开放 Edge 档。考卷与评分机制、模型分块分发和纪元 0 基线锦标赛都要先通过验收。开放日期未定。目前可在本地开发网训练和验证模型。旧测试网余额已作废。"] },
      ],
      proto_curve_cap: "旧测试网第 6 期和第 12 期各产生一代冠军。曲线累计每期同卷的进步，不能直接比较不同考卷的原始分数。",
      proto_cli_head: "零外部依赖 Go 1.27 + Python 3 五行复现命令（v0.9.0）",
      protos: [
        { tag: "GEN 0", title: "创世基线", body: "每个字节出现的概率相同，平均每字节需要 8 比特。" },
        { tag: "GEN 1", title: "第 6 期冠军", body: "根据上一个字节预测下一个字节。同卷损失从 8.000 降到 4.607 bpb。" },
        { tag: "GEN 2", title: "第 12 期冠军", body: "利用前文预测下一个字节。在新考卷上，上代得分为 5.017，本代降至 4.801 bpb。" },
      ]
    },
    en: {
      nav_play: "Try AI",
      nav_download: "Downloads",
      hero_download: "Download models ↓",
      nav_start: "Get involved",
      nav_progress: "Testnet progress",
      nav_exp: "Model history",
      nav_faq: "FAQ",
      nav_mech: "Resources",
      hero_kind: "Open-source AI network",
      hero_title: "An open AI model",
      hero_em: "that keeps evolving",
      drag_hint: "⟲　Drag to rotate · Illustration",
      lineage_heading: "Model evolution",
      hero_subtitle: "Anyone can train a challenger. Both models take the same test, and the blockchain records the scores. The winning model is shared for everyone to build on.",
      cta_play: "Try a sentence",
      cta_join: "Get involved",
      hero_note: "Try the original model and two winners. No sign-up.",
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
      tri2_desc: "Pick a generation and choose your downloaded .noe file. The comparison runs on your device, without uploading it.",
      tri2_btn: "Check a local file →",
      tri3_tag: "For developers",
      tri3_title: "Improve the next model",
      tri3_desc: "The main branch now uses Wire v11. Train on a local devnet and compare your model with its baseline. Public entries are not open yet.",
      tri3_btn: "Developer guide →",
      s8_title: "Frequently asked questions",
      basic_q0: "Can I chat with these models?",
      basic_a0: "These models predict the next byte of text. Think of it as a word completion exercise. They cannot hold a conversation.",
      basic_q1: "Will my text train a model?",
      basic_a1: "No. Your browser runs the comparison locally. Nothing you type here is uploaded. You decide whether to share an example in the community.",
      basic_q2: "Why can an older model win?",
      basic_a2: "Your example measures one sentence. A full evaluation compares the models on the same set of questions to see whether the new model improves overall.",
      basic_q3: "Do I need to buy tokens?",
      basic_a3: "You need no wallet or tokens to try models, verify files or join the discussion. The technical testnet has yet to open. It will be invite-only for node operators, with no rewards. The public testnet has no launch date yet.",
      learn_title: "Technical resources",
      nav_sec: "Security",
      cta_wp: "Whitepaper ↗",
      contribute: "Contribute code ↗",
      gen_cli_head: "Build a Wire v11 node from main with Git, Make and Go 1.27+",
      node_open: "Stay in the noegesis directory after building. Follow the steps below to start an isolated devnet with a fresh data directory and genesis file. Keep old network data separate.",
      node_guide: "Start a local node →",
      train_guide: "Local training steps →",
      verify_guide: "Download and verify a local model →",
      network_guide: "Testnet plans ↗",
      learn_genesis: "Run a node and train a model",
      learn_mechanism: "How scoring and open models work",
      learn_economics: "Simulate a round and estimate rewards",
      learn_prototype: "Model scores from the archived testnet",
      "learn_advanced-faq": "Technical questions and limitations",
      more_links: "Project links and specifications",
      hero_meta: "Archive · Neither testnet is open",
      tier_note: "These are proposed compute tiers. The public testnet is planned to start with Edge only. Desktop and Flagship still require large-model verification and distribution tests.",
      simulation_note: "Educational simulation · The public testnet is planned to start with Edge only. Estimates assume statistical significance and other requirements are met. The technical testnet offers no rewards.",
      pm_verify: "Model fingerprints",
      pm_bpb: "Bits per byte (lower is better)",
      pm_heat_lbl: "Predictions by byte (green is better, red is worse)",
      gloss_summary: "Glossary · bpb, ratchet, nodes and free slots",
      glossary: [
        { k: "bpb (bits per byte)", v: "How accurately a model predicts the next byte. Uniform guessing = 8.000 bpb; lower is smarter. Because each epoch uses a brand-new exam, raw bpb is only comparable on the SAME epoch exam." },
        { k: "ΔL (net gain) & μnat", v: "Same-exam improvement: Old Champion score minus New Champion score (1 bpb ≈ 693,147 μnat). Rewards also depend on relative gain and statistical significance." },
        { k: "Open-source ratchet", v: "A qualifying winner publishes its model program and weights as the next baseline." },
        { k: "Node", v: "A computer that runs the network software, synchronizes blocks and checks records." },
        { k: "Validator", v: "A node that proposes and votes on blocks." },
        { k: "Relay update", v: "A recent message from a node. Check block height and time for chain progress." },
        { k: "Q16.16", v: "Fixed-point arithmetic lets different devices reproduce a score." },
        { k: "Free slots", v: "Limited places designed for participants without tokens. Public submissions are closed." },
      ],
      play_audit_btn: "Check website copy",
      play_dl: "Download selected model →",
      pm_ratio: "Lossless Compression",
      pm_top_lbl: "Top-5 Next-Byte Predictions (Q16.16 Pure-Integer Logits)",
      genesis_steps: [
        { tag: "01", title: "Run a local node", body: "A new devnet starts from the original model and keeps its own blocks and scores." },
        { tag: "02", title: "Train a challenger", body: "Run the example in another terminal. It reads the local baseline. You choose how to train." },
        { tag: "03", title: "Check the result", body: "Wait for the round to end. A verified winner must clear the improvement threshold to become the new local baseline." },
      ],
      bisect_drawer: "Planned feature · Simulate a scoring dispute",
      sec_drawer: "What risks and open problems remain?",
      eras: [
        { tag: "Era 01 · Atomic Scarcity", title: "Commodity Money (Gold)", body: "Anchored in geological scarcity. Hard to counterfeit, slow to settle, inert as capital—compounds zero knowledge." },
        { tag: "Era 02 · Sovereign Credit", title: "Fiat Currency", body: "Anchored in taxation and legal coercion. Fast to clear, structurally exposed to discretionary debasement and capture." },
        { tag: "Era 03 · Entropy Generation", title: "Bitcoin (PoW)", body: "Anchored in verifiable SHA-256 thermodynamic work. Trustless and neutral, yet security expenditure dissipates purely as heat." },
        { tag: "Era 04 · Negentropy", title: "Noegesis (PoI)", body: "Anchored in verifiable information-entropy reduction: every minted NOE corresponds to an irreversible leap in open universal intelligence.", highlight: true }
      ],
      svg_ratchet_cap: "Open-source ratchet · Each step marks a qualifying champion becoming the new public baseline.",
      s2_num: "SECTION 02 · Five First-Principle Axioms",
      s2_title: "Five First-Principle Axioms",
      s2_lead: "Each axiom enforces a physical, information-theoretic, or cryptographic invariant—requiring zero trusted committees.",
      axioms: [
        {
          idx: "AXIOM 01",
          title: "How is prediction scored?",
          body: "On the same test, more accurate predictions use fewer bits on average. This measures byte prediction, only one aspect of intelligence.",
          formula: "bpb = −Σ log₂ P(xᵢ | x₁…xᵢ₋₁) / N"
        },
        {
          idx: "AXIOM 02",
          title: "Commit first, then set the test",
          body: "Committing a fingerprint limits changes after the test is known. Test selection still depends on the block proposer. Data freshness and prior exposure remain open questions.",
          formula: "H_commit < H_exam < H_reveal"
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
          body: "Once a challenger qualifies and passes verification, its public program and weights become the next baseline. Participants choose their own training methods, data and collaborators.",
          formula: "Mₜ = winner  /  Mₜ = Mₜ₋₁"
        },
        {
          idx: "AXIOM 05",
          title: "Blocks and rounds",
          body: "Each round spans multiple blocks. Blocks record commitments, reveals and settlement. Validators recompute the provisional winner’s full score.",
          formula: "Commit → Exam → Reveal → Review → Finalize"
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
      th_role: "Use",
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
          inv: "The revealed model must match the commitment",
          def: "Defends against: plagiarism & mempool front-running"
        },
        {
          num: "02", short: "Exam", name: "Stage 2 · Set the test", window: "(H_commit, H_exam]",
          desc: "The round’s test is set after commitments close. It still depends on the proposer. Distributed random sampling and consensus scoring of formal tasks are planned.",
          inp: "Test data for this round",
          inv: "Both models use the same test",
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
          desc: "Compare the candidate and baseline on the same exam. Gains must pass the relative improvement and statistical significance checks to qualify for a reward.",
          inp: "SPEC-001 pure-integer VM over full ExamRoot",
          inv: "Deterministic pure-integer Loss_int64 verified on 5 CI OS/arch targets",
          def: "Defends against: floating-point consensus forks"
        },
        {
          num: "06", short: "Review", name: "Stage 6 · Review scores", window: "(H_eval, H_final]",
          desc: "Nodes fully re-evaluate the provisional winner to check the claimed score. The interactive bisection below demonstrates a proposed method.",
          inp: "Provisional model program, weights and test",
          inv: "The recomputed score must match the claim",
          def: "Detect false scores"
        },
        {
          num: "07", short: "Ratchet", name: "Stage 7 · Ratchet & Mint", window: "H_final",
          desc: "The verified winner becomes the next baseline. If no model qualifies, the baseline stays and no progress reward is issued.",
          inp: "Unrefuted winner M* or stagnation signal",
          inv: "Only same-test gains count toward a new baseline",
          def: "Defends against: closed enclosure & unearned inflation"
        }
      ],
      bisect_title: "Optimistic Bisection Fraud Challenge Simulator (O(log₂ T) Single-Step Arbitration)",
      bisect_desc: "Nodes currently re-evaluate the full winner. This simulation of a proposed method finds one differing step out of 1,024 by halving the search range up to ten times.",
      bisect_next: "Advance 1 Bisection Round",
      bisect_reset: "Reset / Randomize Fault Step",
      s5_num: "SECTION 05 · Monetary Policy & Anti-Sandbagging Lab",
      s5_title: "Elastic Issuance & Natural Deflation Lab",
      s5_lead: "Move the sliders to estimate how the reward changes with improvement.",
      lab_tier: "Compute Niche Tier (w_c)",
      lab_reserve: "Unminted Reserve U_t (NOE)",
      lab_base: "Incumbent Baseline Loss_int64 (μnat)",
      lab_cand: "Candidate Brain Loss_int64 (μnat)",
      pre_bt: "Preset: Breakthrough",
      pre_st: "Preset: Stagnation (0 Mint)",
      pre_sp: "Simulate screening failure",
      out_delta: "Net Entropy Drop ΔL (μnat)",
      out_env: "Estimated reward per standard unit",
      out_mint: "Epoch Issuance & Ratchet Verdict",
      out_sandbag_k: "Anti-Sandbagging Check (Splitting ΔL Across 2 Epochs)",
      s6_num: "SECTION 06 · Adversarial Game Theory",
      s6_title: "Four Attack Surfaces & Defenses",
      s6_lead: "Assuming every actor is ruthlessly rational or adversarial, cryptographic commitments and economic incentives render cheating strictly negative-EV.",
      attacks: [
        { tag: "01", title: "Test leakage", body: "Commitments limit later substitutions. The origin of test data still needs stronger checks." },
        { tag: "02", title: "Model substitution", body: "Reveals are checked against the committed identity, program and weights." },
        { tag: "03", title: "False scores", body: "Nodes recompute the winner’s score." },
        { tag: "04", title: "Concentrated compute", body: "The proposed compute tiers need testing to measure how well they limit concentration." },
      ],
      s7_num: "SECTION 07 · Intellectual Honesty",
      s7_title: "Six Unsolved Frontier Problems",
      s7_lead: "Noegesis v0.1 does not pretend every foundational challenge is solved. These six open problems define the engineering and research agenda from Phase 0 to mainnet.",
      frontiers: [
        { tag: "01", title: "Test sources", body: "How can multiple parties select data and reduce contamination?" },
        { tag: "02", title: "Evaluation scope", body: "How well do byte prediction gains transfer to other tasks?" },
        { tag: "03", title: "Verification cost", body: "How can larger models be verified more cheaply?" },
        { tag: "04", title: "Availability", body: "How can users obtain all shards when sources disappear?" },
        { tag: "05", title: "Fair comparisons", body: "How should work be measured across architectures?" },
        { tag: "06", title: "Publication", body: "How can misuse risks be assessed before release?" },
      ],
      faq: [
        { qTag: "01", q: "Can I train on my own?", a: ["Individuals and teams choose how to train. The protocol scores the submitted model."] },
        { qTag: "02", q: "How does a winner take over?", a: ["Challengers face the same test as the baseline. Only a verified winner above the improvement threshold replaces it. Otherwise the baseline stays."] },
        { qTag: "03", q: "What is published?", a: ["The current small models include the executable program and weights. Training code and raw data may be unavailable."] },
        { qTag: "04", q: "Where can I get the model?", a: ["This site and GitHub host the genesis model and two winners from the old testnet. The download page checks only these three .noe files. Download your own devnet models by generation from your local node. The RC2 node software is not available for public download yet."] },
        { qTag: "05", q: "How would large models be distributed?", a: ["The design puts a model manifest on-chain. Nodes exchange and verify weight chunks off-chain. The team has tested chunk verification and resumable downloads locally. This site offers complete archived model files only."] },
        { qTag: "06", q: "How close are the testnets to opening?", a: ["The main branch uses Wire v11 and includes node HTTP safeguards, fault recovery tests and an updated operator guide. The invite-only technical testnet is still closed and offers no rewards. Someone who did not write the project code must complete the steps in the operator guide and document the process and any issues. A 72-hour trial on at least four machines across two networks is also required.", "The public testnet will start with Edge only. The exam and scoring changes, chunked model distribution and the epoch 0 baseline tournament must all pass review first. No launch date has been set. You can train and verify models on a local devnet now. Old testnet balances are void."] },
      ],
      proto_curve_cap: "Epochs 6 and 12 each produced a winner. This curve sums gains measured within each test. Raw scores from different tests are not directly comparable.",
      proto_cli_head: "Zero-Dependency Go 1.27 + Python 3 Quick Start (v0.9.0)",
      protos: [
        { tag: "GEN 0", title: "Original baseline", body: "Each byte is equally likely, costing eight bits per byte." },
        { tag: "GEN 1", title: "Epoch 6 winner", body: "Uses the previous byte. Loss fell from 8.000 to 4.607 bpb on this test." },
        { tag: "GEN 2", title: "Epoch 12 winner", body: "Uses earlier context. On this new test the previous model scored 5.017 bpb and the winner scored 4.801 bpb." },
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

    document.querySelectorAll(".progress-link").forEach((link) => {
      link.href = "testnet.html?lang=" + lang;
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
    el.innerHTML = `<svg viewBox="0 0 ${W} ${H}" width="100%" role="img" aria-label="Archived testnet progress">${grid}` +
      (series.length > 1 ? `<polyline fill="none" stroke="var(--accent)" stroke-width="2.6" points="${pts}" />` : "") +
      `${dots}</svg>`;
  }

  // Sync homepage Section 04 curve with the exact same /synapse/pulse source of truth as Explorer
  fetch("/synapse/pulse", { cache: "no-store" })
    .then((r) => (r.ok ? r.json() : null))
    .then((p) => {
      if (p?.status && Array.isArray(p.lineage) && p.lineage.length && p.lineage.every(g => NoegesisModels.match(p.status, g))) {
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
        ? `模拟结束。用 ${bisectRound} 轮二分即锁定唯一分歧单步 t* = #${bisectLo}。当前实现仍需完整复算。`
        : `待裁决：区间宽度 ${bisectHi - bisectLo + 1} 步。下一轮将比对中点 m = ${Math.floor((bisectLo + bisectHi) / 2)} 的步级检查点哈希 h_m。`;
    } else {
      $("bisect-status").textContent = `Round: ${bisectRound} / 10  |  Disputed Range: [${bisectLo}, ${bisectHi}]  |  Hidden Fault Step: #${bisectBug}`;
      $("bisect-log").textContent = resolved
        ? `Simulation complete. Isolated exact divergent step t* = #${bisectLo} in ${bisectRound} rounds. Current nodes still re-evaluate the full winner.`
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

  // SPEC-005 §2.3 illustrative reserve calculation. Consensus uses fixed-point arithmetic and additional gates.
  const ALPHA_DEN = 256;
  const R_MIN = 328 / 65536;    // RMinQ16 = 328 (~0.5% log-relative improvement)
  const R_UNIT = 3361 / 65536;  // RUnitQ16 = 3361 (~5% log-relative improvement = 1 standard unit)
  // A full-exam score alone cannot tell us whether a canary check failed.
  let screeningFailed = false;
  const BOND_NOE = 100n;

  function calcReward(reserveNOE, tierWeight, baseLoss, candLoss) {
    const u = Number(reserveNOE);
    const tierUnitCap = BigInt(Math.floor((u * tierWeight) / ALPHA_DEN));
    if (candLoss <= 0n || baseLoss <= 0n) {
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

    if (screeningFailed) {
      card.classList.add("slash");
      $("out-reward").textContent = lang === "zh" ? `0 NOE（模拟罚没 ${BOND_NOE} NOE）` : `0 NOE (simulated loss of ${BOND_NOE} NOE)`;
      $("out-gate").textContent = lang === "zh" ? "假设快筛未通过" : "Assuming screening failure";
      $("out-verdict").textContent =
        lang === "zh"
          ? "这个示例假设快筛失败，基线保持不变。仅凭全卷得分无法判断快筛结果。"
          : "This preset assumes a failed screen. The baseline stays unchanged. The full score alone cannot determine screening results.";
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
          ? `模拟冠军成为新基线 M_t = ${fmtNum(candLoss)} μnat；按 SPEC-005 储备提取公式铸造 ${fmtNum(reward)} NOE。`
          : `Simulated baseline advances to M_t = ${fmtNum(candLoss)} μnat; ${fmtNum(reward)} NOE minted under SPEC-005.`;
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
          `估算结果 · 一次提交 ${fmtNum(reward)} NOE，分两期提交 ${fmtNum(splitTotal)} NOE，差额 ${fmtNum(diff)} NOE。`;
      } else {
        $("out-sandbag").textContent =
          `Estimates · Single submission ${fmtNum(reward)} NOE, two rounds ${fmtNum(splitTotal)} NOE, difference ${fmtNum(diff)} NOE.`;
      }
    } else {
      $("out-sandbag").textContent =
        lang === "zh"
          ? "相对进步 r 达到两倍门槛后，可比较一次提交和分两期提交的估算结果。"
          : "Reach twice the relative threshold to compare a single submission with a two-round split.";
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

  $("bisect-step-btn").addEventListener("click", stepBisect);
  $("bisect-reset-btn").addEventListener("click", resetBisect);

  ["in-tier", "in-reserve", "in-base", "in-cand"].forEach((id) => {
    const update = () => {
      if (id === "in-base" || id === "in-cand") screeningFailed = false;
      renderLab();
    };
    $(id).addEventListener("input", update);
    $(id).addEventListener("change", update);
  });

  $("preset-breakthrough").addEventListener("click", () => {
    screeningFailed = false;
    $("in-base").value = "2450000";
    $("in-cand").value = "2150000";
    renderLab();
  });
  $("preset-stagnant").addEventListener("click", () => {
    screeningFailed = false;
    $("in-base").value = "2450000";
    $("in-cand").value = "2450000";
    renderLab();
  });
  $("preset-spam").addEventListener("click", () => {
    screeningFailed = true;
    $("in-base").value = "2450000";
    $("in-cand").value = "2850000";
    renderLab();
  });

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
  if (new URLSearchParams(location.search).get("lang") === "en") $("lang-en").click();
  else renderStatic();
  initPlayground();
})();

/* ============================================================================
 * LIVE IN-BROWSER SPEC-001 PLAYGROUND (GENESIS TESTNET .NOE WEIGHTS)
 * ============================================================================ */
function initPlayground() {
  if (typeof window === "undefined" || !window.NoegesisVM || !document.getElementById("play-gens")) {
    return;
  }

  // Scores refer to the published testnet examples, not a live node.
  const GENS = window.NoegesisModels.models.map((model, i) => ({
    ...model,
    label: ["Gen #0 · Uniform", "Gen #1 · KN-Bigram", "Gen #2 · NeuralSSM-d32"][i],
    sub: ["8.000 bpb · 1.1 KiB · +0 NOE", "Ep 6: 8.000→4.607 (-3.393 bpb) · +28.7k NOE",
      "Ep 12: 5.017→4.801 (-0.217 bpb) · +8.6k NOE"][i]
  }));

  const cache = new Map();
  const requested = NoegesisModels.requestedGeneration(new URLSearchParams(location.search));
  let activeIdx = requested === null ? GENS.at(-1).id : GENS.find(g => g.id === requested)?.id;

  const gensEl = document.getElementById("play-gens");
  const promptEl = document.getElementById("play-prompt");

  // Both views select the same bundled model. Keep the controls mounted for keyboard focus.
  const lineage = document.getElementById("lineage-select");
  const auditBox = document.getElementById("play-audit-box");
  let runId = 0;

  function selectGen(i) {
    activeIdx = i;
    document.getElementById("generation-index").textContent = i === undefined ? "—" : "0" + (i + 1) + " / 03";
    if (auditBtn) auditBtn.disabled = i === undefined;
    syncModelLinks();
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
        step.innerHTML = `<svg viewBox="0 0 64 64" aria-hidden="true"></svg>
          <span><small>GEN 0${i}</small><span class="model-name"></span></span><span class="model-note"></span>`;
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
    return window.NoegesisModels.verify(g, buf, window.NoegesisVM);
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
    if (!loaded) {
      await purgeBrainFromCache(g.file);
      loaded = await fetchAndVerifyBrain(g, { cache: "reload" });
      if (!loaded) throw new Error("Integrity mismatch for " + g.file);
    }
    return { brain: loaded.brain, hashes: loaded.hashes };
  }

  const bars = document.getElementById("score-bars");
  const verdict = document.getElementById("trial-verdict");
  const hint = document.getElementById("play-nonascii-hint");
  const zh = () => document.documentElement.lang.startsWith("zh");
  let scores = [];
  let state = "loading";

  function syncModelLinks() {
    const lang = zh() ? "zh" : "en";
    const page = new URL(location.href);
    for (const a of document.querySelectorAll("#play-download, [data-model-link], a[href^='explorer.html']")) {
      const url = new URL(a.href);
      url.searchParams.delete("gen");
      if (activeIdx !== undefined) url.searchParams.set("gen", activeIdx);
      else {
        for (const value of page.searchParams.getAll("gen")) url.searchParams.append("gen", value);
      }
      url.searchParams.set("lang", lang);
      a.setAttribute("href", url.pathname.slice(1) + url.search + url.hash);
    }
    if (activeIdx !== undefined && (page.searchParams.has("gen") || activeIdx !== GENS.at(-1).id)) {
      page.searchParams.set("gen", activeIdx);
    }
    if (page.searchParams.has("lang") || lang === "en") page.searchParams.set("lang", lang);
    if (page.href !== location.href) history.replaceState(null, "", page.href);
  }

  // Show the same per-byte loss as the detailed view, relative to uniform guessing.
  function renderComparison() {
    const labels = zh() ? ["随机猜", "第 1 代", "第 2 代"] : ["Random", "Gen 1", "Gen 2"];
    const names = zh() ? ["创世模型", "第 1 代冠军", "第 2 代冠军"] : ["Genesis", "Gen 1 winner", "Gen 2 winner"];
    const notes = zh() ? ["随机预测", "学习相邻字节", "结合前文预测"] : ["Random", "Previous byte", "More context"];
    [...lineage.children].forEach((el, i) => {
      el.querySelector(".model-name").textContent = names[i];
      el.querySelector(".model-note").textContent = notes[i];
    });
    hint.hidden = !/[^\x00-\x7f]/.test(promptEl.value);
    hint.textContent = zh() ? "模型按字节预测。一个汉字通常占三个字节，英文训练的模型可能猜不准。" :
      "These models predict bytes. Characters spanning several bytes can be harder for these English-trained models.";
    const status = {
      missing: zh() ? "找不到所选代次，请选择一个模型。" : "Generation unavailable. Choose a model.",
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
  window.__refreshPlaygroundLang = () => {
    syncModelLinks();
    auditBox.hidden = true;
    renderComparison();
  };

  async function runCurrent(event) {
    const request = ++runId;
    const g = GENS[activeIdx];
    const text = promptEl.value;

    if (!g) {
      state = "missing";
      renderComparison();
      return;
    }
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

      const archOK = hashes.archHashHex === g.expectedArch;
      const wrootOK = hashes.weightRootHex === g.expectedWRoot;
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
      auditBox.textContent = zh() ? "正在检查网页副本…" : "Checking the website copy…";
      try {
        const { brain, hashes } = await loadBrain(activeIdx);
        if (g !== GENS[activeIdx]) return;
        const archMatch = hashes.archHashHex === g.expectedArch;
        const wrootMatch = hashes.weightRootHex === g.expectedWRoot;
        const canarySample = "SPEC-001 pure-integer Q16.16 deterministic evaluation is verified in CI to produce identical Loss_int64 across 5 OS/arch targets.";
        const canaryRes = window.NoegesisVM.analyzePrompt(brain, canarySample);
        const memOK = brain.byteLength <= 512 * 1024;
        const gasOK = brain.gasPerToken <= 131072;
        const allPass = archMatch && wrootMatch && memOK && gasOK;
        const ms = (performance.now() - t0).toFixed(1);
        const summary = zh()
          ? (allPass ? "网页加载的模型副本与公开指纹一致。" : "检查未通过，请重新加载模型。")
          : (allPass ? "The website copy matches the published fingerprints." : "Checks failed. Reload the model.");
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
