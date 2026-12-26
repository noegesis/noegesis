# D2 · Edge 模型资源实测

开发机矩阵已完成，归档 95 份原始记录。M1 12/12，M2 24/24，M3 2/2，M4–M5 57/57。x86-64 Linux 参考机尚未提供，参考机的 M1–M7 未测。

## 机器

| 项目 | 开发机 | 参考机 |
| --- | --- | --- |
| 处理器与内存 | Mac17,6，arm64，18 核，137,438,953,472 B（128 GiB） | 未测 |
| 系统与 Go | Darwin 27.2.0，go1.27.2 | 未测 |
| 磁盘 | 内置 APFS SSD，容量 7,998,499,225,600 B，起始可用 5,809,998,700,544 B | 未测 |
| 实测 SHA | `93e89596ce7114f7b3e23d224d8521cc1c49f8ac` | 未测 |
| 机器读数 | [developer-m1-q8-512-none-p2-w0-r1.json](d2/developer-m1-q8-512-none-p2-w0-r1.json) | 未测 |

项目方尚未提供 x86-64 Linux、2 vCPU、4 GiB 参考机。开发机有共享背景负载。应用更新中断过一次 canary，随后从该轮开始续跑。采样进程累计耗时只计完成的运行。每次运行前后的 1 分钟负载、实际内核、文件系统及设备元数据见原始 JSON。F2–F4 的参考机实测值留待实机。

2026-12-22 03:25 UTC，第二轮 Q8/KV-2048、模式 i 的 full-128 运行期间，主机轮询观测到的一分钟负载约为 346。该样本在 JSON 中记录的起止负载为 7.49 和 25.94，复算用时 21,357.07 秒。报告的统计按每轮 JSON 的起止读数计算。 [本轮原始数据](d2/developer-m5-q8-2048-full-128-p1-w1-r2.json)

## 模型与组成

Qwen2.5-0.5B，Apache-2.0，上游提交 `060db6499f32faf8b98477b0a26969ef7d8b9987`。[固定版本模型目录](https://huggingface.co/Qwen/Qwen2.5-0.5B/tree/060db6499f32faf8b98477b0a26969ef7d8b9987)

| 输入文件 | SHA-256 |
| --- | --- |
| model.safetensors | `88c142557820ccad55bb59756bfcfcf891de9cc6202816bd346445188a0ed342` |
| tokenizer.json | `c0382117ea329cdf097041132f6d735924b697924d6f6fc3945713e96ce87539` |
| config.json | `479dcf0c5286339e41ad3992cd08ae88a467c4187587936248e2b7c96283484b` |
| LICENSE | `832dd9e00a68dd83b3c3fb9f5588dad7dcf337a0db50f7d9483f310cd292e92e` |

导入器对层和输出头使用同一种量化，`-max-seq` 与 `-kv-cap` 相同。M1 的 `result.tensors` 逐张量记录序号、用途、行数、存储列数、格式、字节数和 `ChunkRoot`。KV 环分配在持久寄存器，计入 `4 · sum(RegisterDims)`。

## M1 · 转换与组成

| 量化 / KV | 次数 | 转换秒数中位 / 最大 | 转换峰值 RSS 最大 | 权重 B | .noe B | 寄存器 B | Gas/token | 指令 | 原始数据 | 参考机 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| Q8 / 512 | 3 | 33.520 / 34.340 | 2,720,956,416（2,594.91 MiB） | 1,139,672,576 | 1,139,685,879 | 88,748,544 | 154,733,952 | 507 | [1](d2/developer-m1-q8-512-none-p2-w0-r1.json) [2](d2/developer-m1-q8-512-none-p2-w0-r2.json) [3](d2/developer-m1-q8-512-none-p2-w0-r3.json) | 未测 |
| Q8 / 2048 | 3 | 8.840 / 12.100 | 2,871,345,152（2,738.33 MiB） | 1,145,177,600 | 1,145,190,903 | 352,989,696 | 220,794,240 | 507 | [1](d2/developer-m1-q8-2048-none-p2-w0-r1.json) [2](d2/developer-m1-q8-2048-none-p2-w0-r2.json) [3](d2/developer-m1-q8-2048-none-p2-w0-r3.json) | 未测 |
| Q4 / 512 | 3 | 6.360 / 7.260 | 2,626,273,280（2,504.61 MiB） | 876,176,896 | 876,190,199 | 88,748,544 | 110,817,917 | 507 | [1](d2/developer-m1-q4-512-none-p2-w0-r1.json) [2](d2/developer-m1-q4-512-none-p2-w0-r2.json) [3](d2/developer-m1-q4-512-none-p2-w0-r3.json) | 未测 |
| Q4 / 2048 | 3 | 7.060 / 8.930 | 2,628,943,872（2,507.16 MiB） | 881,681,920 | 881,695,223 | 352,989,696 | 176,878,205 | 507 | [1](d2/developer-m1-q4-2048-none-p2-w0-r1.json) [2](d2/developer-m1-q4-2048-none-p2-w0-r2.json) [3](d2/developer-m1-q4-2048-none-p2-w0-r3.json) | 未测 |

以下为同组张量表按用途汇总，字段单位为 B。

| 量化 / KV | Embedding | 输出头 | RoPE | K/V | Q/O | MLP | Norm 与偏置 | 权重合计 | .noe 与权重差额 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| Q8 / 512 | 544,538,624 | 153,151,488 | 1,835,008 | 43,352,064 | 43,352,064 | 353,009,664 | 433,664 | 1,139,672,576 | 13,303 |
| Q8 / 2048 | 544,538,624 | 153,151,488 | 7,340,032 | 43,352,064 | 43,352,064 | 353,009,664 | 433,664 | 1,145,177,600 | 13,303 |
| Q4 / 512 | 544,538,624 | 85,084,160 | 1,835,008 | 24,084,480 | 24,084,480 | 196,116,480 | 433,664 | 876,176,896 | 13,303 |
| Q4 / 2048 | 544,538,624 | 85,084,160 | 7,340,032 | 24,084,480 | 24,084,480 | 196,116,480 | 433,664 | 881,681,920 | 13,303 |

用张量表反推规范估算的同字节率基线。排除 RoPE 和独立输出头，K/V 投影及其偏置按 7 倍扩展还原，把 Q8/Q4 的存储列换算成元素列。由此得到源模型 494,032,768 个参数。下表从统一字节率逐项加回差额，单位 B。

| 量化 / KV | 同字节率基线 | 稠密 embedding 增量 | 独立输出头 | K/V 投影扩展 | 稠密 norm/偏置增量 | K/V 偏置扩展 | RoPE | 实际权重 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| Q8 / 512 | 555,786,864 | 391,387,136 | 153,151,488 | 37,158,912 | 205,712 | 147,456 | 1,835,008 | 1,139,672,576 |
| Q8 / 2048 | 555,786,864 | 391,387,136 | 153,151,488 | 37,158,912 | 205,712 | 147,456 | 7,340,032 | 1,145,177,600 |
| Q4 / 512 | 308,770,480 | 459,454,464 | 85,084,160 | 20,643,840 | 241,488 | 147,456 | 1,835,008 | 876,176,896 |
| Q4 / 2048 | 308,770,480 | 459,454,464 | 85,084,160 | 20,643,840 | 241,488 | 147,456 | 7,340,032 | 881,681,920 |

| 量化 / KV | WeightRootV2 | 规范估算 GiB | 实测 / 估算 | 权重差 MiB | 寄存器超出 64 MiB |
| --- | --- | --- | --- | --- | --- |
| Q8 / 512 | `eceedc0316137821a831f8279121668d2a516aa075fba591a0d6531205533ed0` | 0.52 | 2.041× | 554.40 | 20.64 MiB |
| Q8 / 2048 | `7e998bdd6b419b40bb368d0f0030b129db502523cfca48f353423f5f4ec2e44e` | 0.52 | 2.051× | 559.65 | 272.64 MiB |
| Q4 / 512 | `b465ffff0756d56e30e78e417b8c05ffd40f9558e00b57efeccc8df631499c8f` | 0.29 | 2.814× | 538.63 | 20.64 MiB |
| Q4 / 2048 | `d8db1ff4fb9450b7d3cfcadf7d4a816d7f79d8717a6ce67b4cfa8a90ce73d6f1` | 0.29 | 2.831× | 543.88 | 272.64 MiB |

## M2 · 校验吞吐

`Brain.WeightRoot()` 计时包含 4 KiB 分块叶、`ChunkRoot`、张量叶及总根，加载和解码开销见 `process_wall_seconds`。当前实现串行计算 `ChunkLeaves`。两种 GOMAXPROCS 运行同一生产路径。吞吐为 `sum(byte_len) / 2²⁰ / wall_seconds`，对照 6 MiB/s 的规范带宽。

| 量化 / KV | GOMAXPROCS | 次数 | 秒数中位 / 最大 | MiB/s 中位 / 最低 | 最低 / 6 MiB/s | 原始数据 | 参考机 |
| --- | --- | --- | --- | --- | --- | --- | --- |
| Q8 / 512 | 1 | 3 | 3.151 / 3.724 | 344.97 / 291.85 | 48.64× | [1](d2/developer-m2-q8-512-none-p1-w0-r1.json) [2](d2/developer-m2-q8-512-none-p1-w0-r2.json) [3](d2/developer-m2-q8-512-none-p1-w0-r3.json) | 未测 |
| Q8 / 512 | 2 | 3 | 1.883 / 2.070 | 577.24 / 525.06 | 87.51× | [1](d2/developer-m2-q8-512-none-p2-w0-r1.json) [2](d2/developer-m2-q8-512-none-p2-w0-r2.json) [3](d2/developer-m2-q8-512-none-p2-w0-r3.json) | 未测 |
| Q8 / 2048 | 1 | 3 | 1.833 / 2.371 | 595.83 / 460.62 | 76.77× | [1](d2/developer-m2-q8-2048-none-p1-w0-r1.json) [2](d2/developer-m2-q8-2048-none-p1-w0-r2.json) [3](d2/developer-m2-q8-2048-none-p1-w0-r3.json) | 未测 |
| Q8 / 2048 | 2 | 3 | 2.375 / 3.234 | 459.83 / 337.74 | 56.29× | [1](d2/developer-m2-q8-2048-none-p2-w0-r1.json) [2](d2/developer-m2-q8-2048-none-p2-w0-r2.json) [3](d2/developer-m2-q8-2048-none-p2-w0-r3.json) | 未测 |
| Q4 / 512 | 1 | 3 | 1.048 / 1.349 | 797.00 / 619.34 | 103.22× | [1](d2/developer-m2-q4-512-none-p1-w0-r1.json) [2](d2/developer-m2-q4-512-none-p1-w0-r2.json) [3](d2/developer-m2-q4-512-none-p1-w0-r3.json) | 未测 |
| Q4 / 512 | 2 | 3 | 1.047 / 1.058 | 798.18 / 789.92 | 131.65× | [1](d2/developer-m2-q4-512-none-p2-w0-r1.json) [2](d2/developer-m2-q4-512-none-p2-w0-r2.json) [3](d2/developer-m2-q4-512-none-p2-w0-r3.json) | 未测 |
| Q4 / 2048 | 1 | 3 | 1.065 / 1.098 | 789.62 / 766.07 | 127.68× | [1](d2/developer-m2-q4-2048-none-p1-w0-r1.json) [2](d2/developer-m2-q4-2048-none-p1-w0-r2.json) [3](d2/developer-m2-q4-2048-none-p1-w0-r3.json) | 未测 |
| Q4 / 2048 | 2 | 3 | 1.315 / 1.459 | 639.47 / 576.13 | 96.02× | [1](d2/developer-m2-q4-2048-none-p2-w0-r1.json) [2](d2/developer-m2-q4-2048-none-p2-w0-r2.json) [3](d2/developer-m2-q4-2048-none-p2-w0-r3.json) | 未测 |

## M3 · 磁盘

两种布局各一次，均使用 Q8/KV-2048。每块一个文件的布局在每个张量写完后同步张量目录，该调用用于同步目录项，单个文件数据没有独立 fsync。每张量一个文件的布局按块偏移写入，写完同步文件。读回紧接写入，受系统缓存影响。Darwin 占用值由 `du -k` 乘以 1,024，Linux 使用 `du -B1`，inode 数包含实验目录和张量子目录。

| 布局 | 写入秒 | 读回秒 | 占用 B | inode | 原始数据 | 参考机 |
| --- | --- | --- | --- | --- | --- | --- |
| 每块一个文件 | 193.901 | 121.573 | 1,145,438,208 | 279,941 | [1](d2/developer-m3-q8-2048-chunks-p1-w0-r1.json) | 未测 |
| 每张量一个文件 | 13.358 | 1.203 | 1,166,651,392 | 293 | [1](d2/developer-m3-q8-2048-tensors-p1-w0-r1.json) | 未测 |

本机每张量布局少用 279,648 个 inode，多分配 21,213,184 B。本次写入与读回时间分别缩短到每块布局的 6.9% 和 1.0%。两次运行的背景负载与同步对象有差异。D3 可优先评估按张量偏移写入，并在参考盘上复验实际读写。

## M4–M5 · 峰值 RSS 与逐文档复算

语料取 Noegesis `1faec13d3f95dddf1dba62964034d9388e29d53e` 的 `spec/*.md` 与全树 `*.go`，按路径排序拼接并在 UTF-8 字符边界切分。canary 一份 16 KiB、full-128 两份 64 KiB、full-544 八份 64 KiB 加一份 32 KiB。逐文档 SHA-256、大小、bytes/token、损失与 trace 在 `result.documents`。计分步数等于正文 token 数，`tokens_with_bos` 另计每份文档的 BOS。

| 考卷 | 拼接后字节数 | 依文档原顺序拼接的 SHA-256 |
| --- | ---: | --- |
| canary | 16,384 | `fd77b6423e66e1087caa3b2785fac04d2241d455b9328f1e581910f8883c8cd0` |
| full-128 | 131,072 | `84af4b36d5e91a4b290c5d12ff915a2441f39715fb6c0f943a0e4b457eb7b5a6` |
| full-544 | 557,056 | `bf4c212ce9a8275f2d8568392d887c5ed5f5b41674903fec27ceafc9a144cb98` |

用 `BuildTokenizedExamDocument` 构卷，通过 `EvaluateDocuments` 的 SPEC-002 离线 limits 复算。模式 i、ii、iii 的 GOMAXPROCS/worker 分别为 1/1、2/1、2/2。canary 只有一份文档，模式 iii 实际启用一个 worker。峰值 RSS 包含加载模型、分词与复算，开发机用 `/usr/bin/time -l`，参考机用 `/usr/bin/time -v`。4 GiB 余量用 4,294,967,296 B 减该组最高 RSS，开发机列是按参考内存预算做的算术对照。

`wall_seconds` 只计分组复算。full-544 通过随后独立复算每份文档取得 `solo_wall_seconds`，组内计时不含这一遍。进程墙钟及 RSS 覆盖两个阶段。

| 量化 / KV | 考卷 | GOMAXPROCS / worker | 次数 | 秒数中位 / 最大 | RSS 最大 MiB | 4 GiB 余量 MiB | LossPerByte µnat/B | 原始数据 | 参考机 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| Q8 / 512 | canary | 1 / 1 | 3 / 3 | 2,042.733 / 2,064.095 | 1,260.06 | 2,835.94 | 1,244,332.379150 | [1](d2/developer-m5-q8-512-canary-p1-w1-r1.json) [2](d2/developer-m5-q8-512-canary-p1-w1-r2.json) [3](d2/developer-m5-q8-512-canary-p1-w1-r3.json) | 未测 |
| Q8 / 512 | canary | 2 / 1 | 3 / 3 | 1,734.009 / 1,781.255 | 1,617.33 | 2,478.67 | 1,244,332.379150 | [1](d2/developer-m5-q8-512-canary-p2-w1-r1.json) [2](d2/developer-m5-q8-512-canary-p2-w1-r2.json) [3](d2/developer-m5-q8-512-canary-p2-w1-r3.json) | 未测 |
| Q8 / 512 | canary | 2 / 2 | 3 / 3 | 530.750 / 610.438 | 1,890.58 | 2,205.42 | 1,244,332.379150 | [1](d2/developer-m5-q8-512-canary-p2-w2-r1.json) [2](d2/developer-m5-q8-512-canary-p2-w2-r2.json) [3](d2/developer-m5-q8-512-canary-p2-w2-r3.json) | 未测 |
| Q8 / 2048 | canary | 1 / 1 | 3 / 3 | 799.446 / 914.554 | 2,120.19 | 1,975.81 | 879,754.258423 | [1](d2/developer-m5-q8-2048-canary-p1-w1-r1.json) [2](d2/developer-m5-q8-2048-canary-p1-w1-r2.json) [3](d2/developer-m5-q8-2048-canary-p1-w1-r3.json) | 未测 |
| Q8 / 2048 | canary | 2 / 1 | 3 / 3 | 776.051 / 821.253 | 2,112.27 | 1,983.73 | 879,754.258423 | [1](d2/developer-m5-q8-2048-canary-p2-w1-r1.json) [2](d2/developer-m5-q8-2048-canary-p2-w1-r2.json) [3](d2/developer-m5-q8-2048-canary-p2-w1-r3.json) | 未测 |
| Q8 / 2048 | canary | 2 / 2 | 3 / 3 | 745.290 / 746.965 | 2,126.81 | 1,969.19 | 879,754.258423 | [1](d2/developer-m5-q8-2048-canary-p2-w2-r1.json) [2](d2/developer-m5-q8-2048-canary-p2-w2-r2.json) [3](d2/developer-m5-q8-2048-canary-p2-w2-r3.json) | 未测 |
| Q4 / 512 | canary | 1 / 1 | 3 / 3 | 668.468 / 669.130 | 1,386.38 | 2,709.62 | 1,335,441.241394 | [1](d2/developer-m5-q4-512-canary-p1-w1-r1.json) [2](d2/developer-m5-q4-512-canary-p1-w1-r2.json) [3](d2/developer-m5-q4-512-canary-p1-w1-r3.json) | 未测 |
| Q4 / 512 | canary | 2 / 1 | 3 / 3 | 668.137 / 669.863 | 1,387.16 | 2,708.84 | 1,335,441.241394 | [1](d2/developer-m5-q4-512-canary-p2-w1-r1.json) [2](d2/developer-m5-q4-512-canary-p2-w1-r2.json) [3](d2/developer-m5-q4-512-canary-p2-w1-r3.json) | 未测 |
| Q4 / 512 | canary | 2 / 2 | 3 / 3 | 668.837 / 669.587 | 1,386.78 | 2,709.22 | 1,335,441.241394 | [1](d2/developer-m5-q4-512-canary-p2-w2-r1.json) [2](d2/developer-m5-q4-512-canary-p2-w2-r2.json) [3](d2/developer-m5-q4-512-canary-p2-w2-r3.json) | 未测 |
| Q4 / 2048 | canary | 1 / 1 | 3 / 3 | 930.443 / 931.792 | 1,655.16 | 2,440.84 | 985,112.631409 | [1](d2/developer-m5-q4-2048-canary-p1-w1-r1.json) [2](d2/developer-m5-q4-2048-canary-p1-w1-r2.json) [3](d2/developer-m5-q4-2048-canary-p1-w1-r3.json) | 未测 |
| Q4 / 2048 | canary | 2 / 1 | 3 / 3 | 932.422 / 934.014 | 1,655.62 | 2,440.38 | 985,112.631409 | [1](d2/developer-m5-q4-2048-canary-p2-w1-r1.json) [2](d2/developer-m5-q4-2048-canary-p2-w1-r2.json) [3](d2/developer-m5-q4-2048-canary-p2-w1-r3.json) | 未测 |
| Q4 / 2048 | canary | 2 / 2 | 3 / 3 | 931.780 / 931.805 | 1,655.53 | 2,440.47 | 985,112.631409 | [1](d2/developer-m5-q4-2048-canary-p2-w2-r1.json) [2](d2/developer-m5-q4-2048-canary-p2-w2-r2.json) [3](d2/developer-m5-q4-2048-canary-p2-w2-r3.json) | 未测 |
| Q8 / 2048 | full-128 | 1 / 1 | 3 / 3 | 14,153.768 / 21,357.071 | 2,313.47 | 1,782.53 | 1,023,032.736969 | [1](d2/developer-m5-q8-2048-full-128-p1-w1-r1.json) [2](d2/developer-m5-q8-2048-full-128-p1-w1-r2.json) [3](d2/developer-m5-q8-2048-full-128-p1-w1-r3.json) | 未测 |
| Q8 / 2048 | full-128 | 2 / 1 | 3 / 3 | 10,732.699 / 14,809.118 | 2,312.23 | 1,783.77 | 1,023,032.736969 | [1](d2/developer-m5-q8-2048-full-128-p2-w1-r1.json) [2](d2/developer-m5-q8-2048-full-128-p2-w1-r2.json) [3](d2/developer-m5-q8-2048-full-128-p2-w1-r3.json) | 未测 |
| Q8 / 2048 | full-128 | 2 / 2 | 3 / 3 | 3,363.385 / 3,417.732 | 2,852.89 | 1,243.11 | 1,023,032.736969 | [1](d2/developer-m5-q8-2048-full-128-p2-w2-r1.json) [2](d2/developer-m5-q8-2048-full-128-p2-w2-r2.json) [3](d2/developer-m5-q8-2048-full-128-p2-w2-r3.json) | 未测 |
| Q4 / 2048 | full-128 | 1 / 1 | 3 / 3 | 12,030.910 / 16,797.331 | 2,008.94 | 2,087.06 | 1,182,226.411636 | [1](d2/developer-m5-q4-2048-full-128-p1-w1-r1.json) [2](d2/developer-m5-q4-2048-full-128-p1-w1-r2.json) [3](d2/developer-m5-q4-2048-full-128-p1-w1-r3.json) | 未测 |
| Q4 / 2048 | full-128 | 2 / 1 | 3 / 3 | 9,090.660 / 15,010.875 | 2,019.16 | 2,076.84 | 1,182,226.411636 | [1](d2/developer-m5-q4-2048-full-128-p2-w1-r1.json) [2](d2/developer-m5-q4-2048-full-128-p2-w1-r2.json) [3](d2/developer-m5-q4-2048-full-128-p2-w1-r3.json) | 未测 |
| Q4 / 2048 | full-128 | 2 / 2 | 3 / 3 | 3,826.571 / 4,380.915 | 2,393.64 | 1,702.36 | 1,182,226.411636 | [1](d2/developer-m5-q4-2048-full-128-p2-w2-r1.json) [2](d2/developer-m5-q4-2048-full-128-p2-w2-r2.json) [3](d2/developer-m5-q4-2048-full-128-p2-w2-r3.json) | 未测 |
| Q8 / 2048 | full-544 | 1 / 1 | 1 / 1 | 31,464.788 / 31,464.788 | 2,403.77 | 1,692.23 | 1,030,889.699235 | [1](d2/developer-m5-q8-2048-full-544-p1-w1-r1.json) | 未测 |
| Q8 / 2048 | full-544 | 2 / 1 | 1 / 1 | 34,562.374 / 34,562.374 | 2,413.30 | 1,682.70 | 1,030,889.699235 | [1](d2/developer-m5-q8-2048-full-544-p2-w1-r1.json) | 未测 |
| Q8 / 2048 | full-544 | 2 / 2 | 1 / 1 | 21,858.335 / 21,858.335 | 3,043.69 | 1,052.31 | 1,030,889.699235 | [1](d2/developer-m5-q8-2048-full-544-p2-w2-r1.json) | 未测 |

| 量化 / KV | 模式 | 单次 canary 最慢秒数 | 16 次顺序复算秒数 | 原始数据 |
| --- | --- | --- | --- | --- |
| Q4 / 2048 | 1 / 1 | 931.792 | 14,908.677 | [1](d2/developer-m5-q4-2048-canary-p1-w1-r1.json) [2](d2/developer-m5-q4-2048-canary-p1-w1-r2.json) [3](d2/developer-m5-q4-2048-canary-p1-w1-r3.json) |
| Q4 / 2048 | 2 / 1 | 934.014 | 14,944.224 | [1](d2/developer-m5-q4-2048-canary-p2-w1-r1.json) [2](d2/developer-m5-q4-2048-canary-p2-w1-r2.json) [3](d2/developer-m5-q4-2048-canary-p2-w1-r3.json) |
| Q4 / 2048 | 2 / 2 | 931.805 | 14,908.878 | [1](d2/developer-m5-q4-2048-canary-p2-w2-r1.json) [2](d2/developer-m5-q4-2048-canary-p2-w2-r2.json) [3](d2/developer-m5-q4-2048-canary-p2-w2-r3.json) |
| Q4 / 512 | 1 / 1 | 669.130 | 10,706.074 | [1](d2/developer-m5-q4-512-canary-p1-w1-r1.json) [2](d2/developer-m5-q4-512-canary-p1-w1-r2.json) [3](d2/developer-m5-q4-512-canary-p1-w1-r3.json) |
| Q4 / 512 | 2 / 1 | 669.863 | 10,717.809 | [1](d2/developer-m5-q4-512-canary-p2-w1-r1.json) [2](d2/developer-m5-q4-512-canary-p2-w1-r2.json) [3](d2/developer-m5-q4-512-canary-p2-w1-r3.json) |
| Q4 / 512 | 2 / 2 | 669.587 | 10,713.390 | [1](d2/developer-m5-q4-512-canary-p2-w2-r1.json) [2](d2/developer-m5-q4-512-canary-p2-w2-r2.json) [3](d2/developer-m5-q4-512-canary-p2-w2-r3.json) |
| Q8 / 2048 | 1 / 1 | 914.554 | 14,632.861 | [1](d2/developer-m5-q8-2048-canary-p1-w1-r1.json) [2](d2/developer-m5-q8-2048-canary-p1-w1-r2.json) [3](d2/developer-m5-q8-2048-canary-p1-w1-r3.json) |
| Q8 / 2048 | 2 / 1 | 821.253 | 13,140.044 | [1](d2/developer-m5-q8-2048-canary-p2-w1-r1.json) [2](d2/developer-m5-q8-2048-canary-p2-w1-r2.json) [3](d2/developer-m5-q8-2048-canary-p2-w1-r3.json) |
| Q8 / 2048 | 2 / 2 | 746.965 | 11,951.435 | [1](d2/developer-m5-q8-2048-canary-p2-w2-r1.json) [2](d2/developer-m5-q8-2048-canary-p2-w2-r2.json) [3](d2/developer-m5-q8-2048-canary-p2-w2-r3.json) |
| Q8 / 512 | 1 / 1 | 2,064.095 | 33,025.527 | [1](d2/developer-m5-q8-512-canary-p1-w1-r1.json) [2](d2/developer-m5-q8-512-canary-p1-w1-r2.json) [3](d2/developer-m5-q8-512-canary-p1-w1-r3.json) |
| Q8 / 512 | 2 / 1 | 1,781.255 | 28,500.077 | [1](d2/developer-m5-q8-512-canary-p2-w1-r1.json) [2](d2/developer-m5-q8-512-canary-p2-w1-r2.json) [3](d2/developer-m5-q8-512-canary-p2-w1-r3.json) |
| Q8 / 512 | 2 / 2 | 610.438 | 9,767.005 | [1](d2/developer-m5-q8-512-canary-p2-w2-r1.json) [2](d2/developer-m5-q8-512-canary-p2-w2-r2.json) [3](d2/developer-m5-q8-512-canary-p2-w2-r3.json) |

### 全卷耗时与逐文档计时

按同一模式的 128 KiB 中位数和 544 KiB 单次读数计算斜率和截距。两点之间的背景负载差异会影响估计，不能据此外推参考机性能。

| 量化 / KV | 模式 | 128 KiB 中位秒 | 544 KiB 秒 | 斜率 s/KiB | 截距 s | 原始数据 |
| --- | --- | --- | --- | --- | --- | --- |
| Q8 / 2048 | 1 / 1 | 14,153.768 | 31,464.788 | 41.613028 | 8,827.301 | [1](d2/developer-m5-q8-2048-full-128-p1-w1-r1.json) [2](d2/developer-m5-q8-2048-full-128-p1-w1-r2.json) [3](d2/developer-m5-q8-2048-full-128-p1-w1-r3.json) [4](d2/developer-m5-q8-2048-full-544-p1-w1-r1.json) |
| Q8 / 2048 | 2 / 1 | 10,732.699 | 34,562.374 | 57.282874 | 3,400.491 | [1](d2/developer-m5-q8-2048-full-128-p2-w1-r1.json) [2](d2/developer-m5-q8-2048-full-128-p2-w1-r2.json) [3](d2/developer-m5-q8-2048-full-128-p2-w1-r3.json) [4](d2/developer-m5-q8-2048-full-544-p2-w1-r1.json) |
| Q8 / 2048 | 2 / 2 | 3,363.385 | 21,858.335 | 44.459014 | -2,327.369 | [1](d2/developer-m5-q8-2048-full-128-p2-w2-r1.json) [2](d2/developer-m5-q8-2048-full-128-p2-w2-r2.json) [3](d2/developer-m5-q8-2048-full-128-p2-w2-r3.json) [4](d2/developer-m5-q8-2048-full-544-p2-w2-r1.json) |

Q8/KV-2048 的 544 KiB 全卷包含以下 9 份文档。每列为该模式下独立复算一份文档的秒数。

| 文档 | 字节 | 模式 i 独立秒 | 模式 ii 独立秒 | 模式 iii 独立秒 |
| --- | --- | --- | --- | --- |
| 1 | 65,536 | 2,884.152 | 2,832.555 | 2,875.195 |
| 2 | 65,536 | 6,468.879 | 2,662.123 | 2,668.165 |
| 3 | 65,536 | 3,193.896 | 2,814.232 | 2,801.863 |
| 4 | 65,536 | 2,732.102 | 2,893.459 | 2,715.802 |
| 5 | 65,536 | 2,954.637 | 9,682.291 | 2,801.073 |
| 6 | 65,536 | 3,343.327 | 9,853.419 | 3,070.581 |
| 7 | 65,536 | 3,052.708 | 5,962.493 | 3,105.234 |
| 8 | 65,536 | 2,929.960 | 6,885.523 | 2,985.050 |
| 9 | 32,768 | 1,553.940 | 3,473.693 | 1,595.378 |

## M6 · 确定性

`d2bench verify` 按测量项、量化、KV 与考卷分组对照。复算组核对总损失、每份文档和汇总 trace、语料与分词边界，比较排除逐文档独立计时。转换组核对整个张量表、大小和根。

| 量化 / KV | 考卷 | LossInt64 | TraceRoot | 跨 GOMAXPROCS 1/2 | 参考机对照 | 原始数据 |
| --- | --- | --- | --- | --- | --- | --- |
| Q4 / 512 | canary | 1335441 | `0e78b9165846580051aadf1e71b91df13b1513a61e9d82e363e6548f3a97f1c4` | 逐位相同 | 未测 | [1](d2/developer-m5-q4-512-canary-p1-w1-r1.json) [2](d2/developer-m5-q4-512-canary-p1-w1-r2.json) [3](d2/developer-m5-q4-512-canary-p1-w1-r3.json) [1](d2/developer-m5-q4-512-canary-p2-w1-r1.json) [2](d2/developer-m5-q4-512-canary-p2-w1-r2.json) [3](d2/developer-m5-q4-512-canary-p2-w1-r3.json) [1](d2/developer-m5-q4-512-canary-p2-w2-r1.json) [2](d2/developer-m5-q4-512-canary-p2-w2-r2.json) [3](d2/developer-m5-q4-512-canary-p2-w2-r3.json) |
| Q4 / 2048 | canary | 985112 | `4a36db304a61af73e10ccc6f9fcf9508364c500e8ed530b8b6bcc4427604d6ae` | 逐位相同 | 未测 | [1](d2/developer-m5-q4-2048-canary-p1-w1-r1.json) [2](d2/developer-m5-q4-2048-canary-p1-w1-r2.json) [3](d2/developer-m5-q4-2048-canary-p1-w1-r3.json) [1](d2/developer-m5-q4-2048-canary-p2-w1-r1.json) [2](d2/developer-m5-q4-2048-canary-p2-w1-r2.json) [3](d2/developer-m5-q4-2048-canary-p2-w1-r3.json) [1](d2/developer-m5-q4-2048-canary-p2-w2-r1.json) [2](d2/developer-m5-q4-2048-canary-p2-w2-r2.json) [3](d2/developer-m5-q4-2048-canary-p2-w2-r3.json) |
| Q8 / 512 | canary | 1244332 | `f91aee2e5c839f896196bf2d53122677c59c15739bab033f7c9bbf90ee5a55c7` | 逐位相同 | 未测 | [1](d2/developer-m5-q8-512-canary-p1-w1-r1.json) [2](d2/developer-m5-q8-512-canary-p1-w1-r2.json) [3](d2/developer-m5-q8-512-canary-p1-w1-r3.json) [1](d2/developer-m5-q8-512-canary-p2-w1-r1.json) [2](d2/developer-m5-q8-512-canary-p2-w1-r2.json) [3](d2/developer-m5-q8-512-canary-p2-w1-r3.json) [1](d2/developer-m5-q8-512-canary-p2-w2-r1.json) [2](d2/developer-m5-q8-512-canary-p2-w2-r2.json) [3](d2/developer-m5-q8-512-canary-p2-w2-r3.json) |
| Q8 / 2048 | canary | 879754 | `8aa6cddc1c111e85e5cca74270c08ec638cdea27fbb3026f862af53cac93c756` | 逐位相同 | 未测 | [1](d2/developer-m5-q8-2048-canary-p1-w1-r1.json) [2](d2/developer-m5-q8-2048-canary-p1-w1-r2.json) [3](d2/developer-m5-q8-2048-canary-p1-w1-r3.json) [1](d2/developer-m5-q8-2048-canary-p2-w1-r1.json) [2](d2/developer-m5-q8-2048-canary-p2-w1-r2.json) [3](d2/developer-m5-q8-2048-canary-p2-w1-r3.json) [1](d2/developer-m5-q8-2048-canary-p2-w2-r1.json) [2](d2/developer-m5-q8-2048-canary-p2-w2-r2.json) [3](d2/developer-m5-q8-2048-canary-p2-w2-r3.json) |
| Q8 / 2048 | full-128 | 1023032 | `60c45d075a5fe4c2b152addac508708f6b443736a5dd066f1222cf7532acf504` | 逐位相同 | 未测 | [1](d2/developer-m5-q8-2048-full-128-p1-w1-r1.json) [2](d2/developer-m5-q8-2048-full-128-p1-w1-r2.json) [3](d2/developer-m5-q8-2048-full-128-p1-w1-r3.json) [4](d2/developer-m5-q8-2048-full-128-p2-w1-r1.json) [5](d2/developer-m5-q8-2048-full-128-p2-w1-r2.json) [6](d2/developer-m5-q8-2048-full-128-p2-w1-r3.json) [7](d2/developer-m5-q8-2048-full-128-p2-w2-r1.json) [8](d2/developer-m5-q8-2048-full-128-p2-w2-r2.json) [9](d2/developer-m5-q8-2048-full-128-p2-w2-r3.json) |
| Q4 / 2048 | full-128 | 1182226 | `7795a649e8f22db35ed1dc9cfee3a8938f40c57dfec6c14ed573f8266de20ba7` | 逐位相同 | 未测 | [1](d2/developer-m5-q4-2048-full-128-p1-w1-r1.json) [2](d2/developer-m5-q4-2048-full-128-p1-w1-r2.json) [3](d2/developer-m5-q4-2048-full-128-p1-w1-r3.json) [4](d2/developer-m5-q4-2048-full-128-p2-w1-r1.json) [5](d2/developer-m5-q4-2048-full-128-p2-w1-r2.json) [6](d2/developer-m5-q4-2048-full-128-p2-w1-r3.json) [7](d2/developer-m5-q4-2048-full-128-p2-w2-r1.json) [8](d2/developer-m5-q4-2048-full-128-p2-w2-r2.json) [9](d2/developer-m5-q4-2048-full-128-p2-w2-r3.json) |
| Q8 / 2048 | full-544 | 1030889 | `6f280583eb7afd8fb5bcf2b6d78a179df781389806d85d5a10b6ae6d406cb6b8` | 逐位相同 | 未测 | [1](d2/developer-m5-q8-2048-full-544-p1-w1-r1.json) [2](d2/developer-m5-q8-2048-full-544-p2-w1-r1.json) [3](d2/developer-m5-q8-2048-full-544-p2-w2-r1.json) |

开发机的 M1 与 M2 根逐组校验，两台机器之间的模型组成、损失与 trace 尚待实机对照。

## M7 · 代入 F1–F4

按 SPEC-006 §6.4.6 和 SPEC-003 §3.9.3 使用主网目标默认值。

| 条件 | 代入与余量 | 判定 |
| --- | --- | --- |
| F1 | `2 × 8 GiB / (6 MiB/s) = 2,730.667 s`，21,600 s 窗口余 18,869.333 s | 按规范带宽参数成立 |
| F2 | `T_canary(ref) ≤ 21,600 / (2 × 16) = 675 s`，余量 `21,600 − 32 × T_canary(ref)` | 未测 |
| F3 | `T_full(ref) ≤ 43,200 / 2 = 21,600 s`，余量 `43,200 − 2 × T_full(ref)` | 未测 |
| F4 | `2 × [(2 + 2) × 8 GiB + 2 GiB] = 68 GiB`，余量为参考机可用容量减 68 GiB | 未测 |

开发机上 Q8/KV-2048 的三次全卷分组复算均超过 21,600 s，最快一次超出 258.335 s。三种模式的 canary 最慢读数也都超过 675 s。参考机的 F2、F3 仍需独立测量。

## 与规范不符之处

1. **估算对所有参数使用统一字节率。** `EMBED_LOOKUP` 读取稠密 Q16，每元素 4 B。151,936 × 896 的 embedding 本身占 544,538,624 B。源模型共享输出投影，导入器为 `QMATVEC` 再存量化输出头。K/V 投影将 2 个 KV 头扩为 14 个查询头，相关行数增至 7 倍。M1 的按用途汇总表可重建每组权重大小。
2. **可探索用同一稠密张量供 `EMBED_LOOKUP` 和 `MATVEC` 引用。** 现有编码可表达，能省去独立输出头。这会改变当前量化输出头的精度、Gas 和吞吐，需独立实测。
3. **KV 为 168 KiB/token，SPEC-002 §6.2 估算 24 KiB/token。** 24 层 × 2 个 int32 环 × 每槽 896 元素 × 4 B，得 172,032 B/token。其余寄存器 668,160 B，含 607,744 B logits。KV-512 和 KV-2048 分别需 88,748,544 B 和 352,989,696 B 寄存器，均超过 64 MiB 的设计上限。当前布局在该上限内最多容纳 386 槽，留出 20% 余量时最多 321 槽。缩短 KV 后的质量和时延待测。
4. **物理乘加数与 Gas 采用不同口径。** 规范估计约 5×10⁸ 次乘加。现行 `Brain.Validate` 对 Q8 和 Q4 矩阵分别按矩阵元素数的 1/4 和 1/6 收费，注意力按环容量收费。M1 记录当前导出路径的静态 Gas。SPEC-002 §6.2 的设计字段还包含 Wire v11 每步记账开销。
5. **RoPE 回绕影响长文质量。** 位置达到 `-max-seq` 后用 `stepPos % rows` 查表，计时涵盖这些实际执行。回绕使窗口边界附近复用位置编码并改变相对位置关系，两种 KV 设置的损失应按完整配置比较。

## 建议值与推导

同一份 128 KiB 考卷上，KV-2048 的 Q8 和 Q4 每字节损失分别为 1,023,032.736969 和 1,182,226.411636 µnat/B。Q8 低 13.47%，因此选 Q8/KV-2048 做 544 KiB 全卷复算。以下为各组合的参数下界。

四项按对应使用量乘以 1.2 并向上取整。Gas 使用量按 SPEC-001 §4 从 M1 指令 Gas 加上 `2 × 151,936 + (register_bytes − 668,160) / 4` 推导。既有导入器只把 K/V 环标成 `StateRegs`，两组 KV 的每步补计分别为 22,323,968 和 88,384,256。寄存器要求超过当前设计上限，以下数字供架构师权衡。

| 量化 / KV | MaxWeightBytes | MaxRegisterBytes | 含步骤开销的 Gas | MaxGasPerToken | MaxProgramOps |
| --- | --- | --- | --- | --- | --- |
| Q8 / 512 | 1,367,607,092 | 106,498,253 | 177,057,920 | 212,469,504 | 609 |
| Q8 / 2048 | 1,374,213,120 | 423,587,636 | 309,178,496 | 371,014,196 | 609 |
| Q4 / 512 | 1,051,412,276 | 106,498,253 | 133,141,885 | 159,770,262 | 609 |
| Q4 / 2048 | 1,058,018,304 | 423,587,636 | 265,262,461 | 318,314,954 | 609 |

所选配置的建议上限为 1,374,213,120 B 权重、423,587,636 B 寄存器、371,014,196 Gas/token 和 609 条指令。按 8 GiB 预算与每份实测权重 1,145,177,600 B 计算，每纪元最多容纳 7 份同样大小的模型。

建议在取得参考机结果前，继续以 16 个候选、8 GiB/纪元、保留 2 纪元、21,600/21,600/43,200 s 和 68 GiB 最低可用盘作测量基准。

若 F2 超限，固定窗口时可把候选数降至 `floor(21,600 / (2 × T_canary(ref)))`，代价是每纪元参评名额减少。若 F3 超限，需减全卷求值耗时至 21,600 秒以内；缩卷会降低覆盖面，实际大小应按同配置实测重新验证。降低每纪元权重预算可放宽 F1 和 F4，单候选全卷耗时仍应独立验证。

## 复现

准备上述四个固定版本文件。运行工具需要 Python 3、仓库规定的 Go 版本及系统的 `time`、`du`。临时模型和磁盘试验使用 `TMPDIR`。同一输出目录可续跑同一工具 SHA、模型和机器的样本。

```bash
# 最小验收路径，三次 Q8/KV-512 转换及一次 canary 模式 i
D2_PART=quick scripts/d2/run.sh /path/to/pinned-model /tmp/d2-dev

# 开发机完整矩阵。先完成 canary 和 full-128，再按比较结果选择 full-544 配置
D2_PART=m123 scripts/d2/run.sh /path/to/pinned-model /tmp/d2-dev
D2_PART=canary scripts/d2/run.sh /path/to/pinned-model /tmp/d2-dev
D2_PART=full128 scripts/d2/run.sh /path/to/pinned-model /tmp/d2-dev
D2_PART=full544 D2_FULL544_QUANT=q8 D2_FULL544_KV=2048 scripts/d2/run.sh /path/to/pinned-model /tmp/d2-dev

# 项目方提供的参考机。以下参数与开发机全卷配置相同
D2_ROLE=reference D2_PROVIDER='<提供商>' D2_INSTANCE='<实例型号>' \
  D2_FULL544_QUANT=q8 D2_FULL544_KV=2048 \
  scripts/d2/run.sh /path/to/pinned-model /tmp/d2-ref
```

从 `2026-12-21T13:32:34Z` 到 `2026-12-26T01:03:36Z` 经过 387,062 s，已归档 95 个开发机样本（其中 57 个复算），采样进程累计 385,698.24 s。开发机 1 分钟背景负载最小、中位与最大分别为 3.09、28.08 和 222.23。

完整复算累计执行 1,893,324 个计分步（含 full-544 逐文档独立计时），M4–M5 采样进程累计 106.95 小时。参考机需用自身读数估计全矩阵时长。

本地 `bash -n scripts/d2/run.sh`、`go vet ./...` 与 `go test -race ./tools/d2bench/...` 通过。
