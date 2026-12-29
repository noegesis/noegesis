# D2 开发机复测

[原始测量报告](../../docs/measurements/D2-EDGE-REFERENCE.md)列出了固定模型版本、四个文件的摘要和各阶段命令。原始 95 份记录保留当时的布局和计费口径。新测量请使用新的输出目录。

从仓库根目录运行。省略 `D2_PROFILE` 时沿用默认导入、原分组策略和输出路径。选择 `compact` 后，脚本在转换和重建模型时都使用 `-compact-gqa`。对多文档考卷的双工作线程模式，脚本还会传入 `-balance`。单文档 canary 只使用一个工作线程。

```bash
# 快速检查。Q8、512 槽，三次转换和一次 canary
D2_PROFILE=compact D2_PART=quick scripts/d2/run.sh "$MODEL_DIR" "$OUT"

# 544 KiB 全卷，三种执行模式各一次，包含逐文档独立复算
D2_PROFILE=compact D2_PART=full544 D2_FULL544_QUANT=q8 D2_FULL544_KV=2048 \
  scripts/d2/run.sh "$MODEL_DIR" "$OUT"

go run ./tools/d2bench verify "$OUT"/compact/developer-*.json
```

紧凑布局的记录放在 `$OUT/compact/`，默认布局仍在 `$OUT/`。续跑时使用相同的 `$OUT`、配置、代码提交、模型和机器。不要将两种布局的记录放进同一次校验。旧记录缺少 `profile` 字段时按默认布局处理。单独运行快速检查和全卷不会产生完整矩阵。

`verify` 比较同一配置下的原始整数损失、Gas、步数、文档和轨迹，另按每次运行的工作线程数核验分组。传入匹配的 M1 样本时，还能核对 M2 权重根、M3 读回字节和文件系统条目数、M5 每步 Gas。耗时和机器负载可不同。它只检查提供的样本之间是否一致，不能证明测量来源或矩阵完整性。

开发机上的结果不能替代项目方指定的参考机。配置不修改节点或协议上限。
