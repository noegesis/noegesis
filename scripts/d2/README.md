# D2 开发机复测

[原始测量报告](../../docs/measurements/D2-EDGE-REFERENCE.md)列出了固定模型版本、四个文件的摘要和各阶段命令。原始 95 份记录保留当时的布局和计费口径。新测量请使用新的输出目录。

从仓库根目录运行。省略 `D2_PROFILE` 时沿用默认导入、原分组策略和输出路径。选择 `compact` 后，脚本在转换和重建模型时都使用 `-compact-gqa`。对多文档考卷的双工作线程模式，脚本还会传入 `-balance`。单文档 canary 只使用一个工作线程。

```bash
# 快速检查。Q8、512 槽，三次转换和一次 canary
D2_PROFILE=compact D2_PART=quick scripts/d2/run.sh "$MODEL_DIR" "$OUT"

# 544 KiB 全卷，三种执行模式各一次，包含逐文档独立复算
D2_PROFILE=compact D2_PART=full544 D2_FULL544_QUANT=q8 D2_FULL544_KV=2048 \
  scripts/d2/run.sh "$MODEL_DIR" "$OUT"

go run ./tools/d2bench verify -require-realtime -corpus-rev 1faec13d3f95dddf1dba62964034d9388e29d53e -tokenizer "$MODEL_DIR/tokenizer.json" "$OUT"/compact/developer-*.json
```

紧凑布局的记录放在 `$OUT/compact/`，默认布局仍在 `$OUT/`。续跑时使用相同的 `$OUT`、配置、代码提交、模型和机器。不要将两种布局的记录放进同一次校验。旧记录缺少 `profile` 字段时按默认布局处理。单独运行快速检查和全卷不会产生完整矩阵。

`verify` 比较同一配置下的原始整数损失、Gas、步数、文档和轨迹，另按每次运行的工作线程数核验分组。传入匹配的 M1 样本时，还能核对 M2 权重根、M3 读回字节和文件系统条目数、M5 每步 Gas。耗时和机器负载可不同。

每次校验都会检查考卷篇数和每篇字节数，允许在 UTF-8 字符边界回退最多 3 字节。上面的命令和 `run.sh` 的新测、续跑还会用 `-corpus-rev` 从本地 Git 重建固定考卷，逐篇核对顺序、长度和 SHA-256。请确保本地有该提交。省略此参数可在没有 Git 历史时核对记录内部的一致性，但不会核对原文。以上检查均不能证明实际执行过复算或矩阵完整。

开发机上的结果不能替代项目方指定的参考机。配置不修改节点或协议上限。

## 复算计时检查

M5 在同一对起止点记录 Go 单调时钟耗时（沿用 `wall_seconds`）和系统时钟耗时（`realtime_seconds`）。单独复算各篇时对应 `solo_wall_seconds` 和 `solo_realtime_seconds`。`process_wall_seconds` 另含加载、分词等工作，跑全卷时还包含逐篇重跑，不能直接与分组耗时相减来判断睡眠。

`run.sh` 对新记录和续跑记录都启用 `verify -require-realtime`。分组与逐篇分别检查。读数必须为正，两个时钟相差达到 1 秒时校验失败。分组耗时若分别位于[测量基准](../../docs/measurements/D2-EDGE-REFERENCE.md)的预算内和预算外，即使相差不到 1 秒也会失败（canary 为 675 秒，full-544 为 21,600 秒）。1 秒是工具识别计时异常的阈值，不给预算增加任何宽限。两个读数都超时但彼此一致时，记录仍有效，性能仍超限。校验无法识别两种时钟受到的相同影响。

校验失败时原始记录保留，错误会指出文件及分组或篇号。查明睡眠、系统校时等原因后，将异常文件移入输出目录外的留档目录，按原命令补跑，勿手动改写读数。对旧开发机归档，可省略 `-require-realtime`，输出的 `legacy_exams_without_realtime` 标明缺少第二个时钟的 M5 记录数。参考机记录始终要求双时钟。严格模式下 full-544 还须有完整的逐篇计时。

### 复核分词与逐篇汇总

脚本对 M5 新测、恢复和最终检查都传入固定分词器。单独执行 `verify` 时，配合 `-corpus-rev` 和 `-tokenizer` 可核对分词器文件摘要、解析模式、逐篇 token 数和 BOS 计数，并用逐篇轨迹根和重建的字节宽度重新计算全卷轨迹根。省略分词器时跳过这组核对。所有模式均检查总损失是否落在逐篇整数舍入所允许的区间内。区间内的微小差异无法从舍入均值还原。以上均为记录一致性检查，不能证明模型实际执行或逐篇根真实。

### Full-paper mode coverage

For `full544` and `all`, the runner also calls `verify -require-full544` with
the three full-paper records, the pinned corpus revision and tokenizer. This
requires both clocks and one trial each for GOMAXPROCS/workers 1/1, 2/1 and
2/2 from a single declared machine, commit and model configuration. The order
of files does not matter. A repeated mode fails even under a different filename.
Ordinary verification still supports partial runs and historical data.

A complete set checks internal consistency only. It does not authenticate the
machine, certify the timing budget or establish reference-host acceptance.
