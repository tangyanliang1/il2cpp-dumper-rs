# il2cpp-dumper-rs 模块入口

IL2CPP 二进制 dumper（Rust，Rodroid Il2CppDumper V8.5）——fork 自 `rodroidmods/il2cpp-dumper-rs`，跟踪 `develop` 分支；本 fork 增加 **MHY 魔改 IL2CPP metadata 原生解析**（不伪造标准 metadata 再交给 stock Il2CppDumper）。

[上游说明](README.md) · 设计文档（父仓库）：`docs/plans/mhy-il2cpp-dumper-rs-design.md` · 消费方：`research/genshin/metadata/` 管线

## 结构

- `src/il2cpp/mhy.rs` — MHY 识别、section 边界、metadata-report.json
- `src/il2cpp/mhy_profile.rs` / `mhy_decode.rs` — profile+指纹、记录与 lane 解码
- `src/il2cpp/mhy_types.rs` / `mhy_generics.rs` — Il2CppType[]、泛型类/inst/实参
- `src/il2cpp/mhy_runtime.rs` / `mhy_relocs.rs` — methodPointers[] 静态重建、APS2 重定位
- `src/output/mhy_csharp.rs` — dump.cs 输出
- `dotnetdll-main/` — **vendored** 的 dotnetdll 库源码（随 fork 直接提交，不是独立上游，勿单独同步）
- `scripts/` — 辅助分析脚本（audit_dump.py 等）

## 不变量

- fork 主开发分支是 `develop`；父仓库以 `chore: bump il2cpp-dumper-rs to <short-sha> (<要点>)` 提交记录指针。
- `target/` 是本地构建产物（约 3.8G，子仓库内已 ignore）；闲置时 `cargo clean`，或构建时用 `CARGO_TARGET_DIR` 外置。
- 解码结论的量化验收（与真机快照 diff 计数）记在设计文档 §0.1–§0.3；改解码逻辑先跑对应验收再下结论。

## 验证

```bash
cd 3rd/il2cpp-dumper-rs
cargo build   # 或 cargo test
# MHY dump 用法示例（引自 research/genshin/metadata/README.md）：
PROFILE=../../research/genshin/metadata/profiles/mhy-710gi-v46.json
target/debug/il2cpp_dumper --binary /path/libyuanshen.so \
  --metadata /path/global-metadata.dat --metadata-format auto --mhy-profile $PROFILE \
  --output /tmp/mhy-dump --mhy-output-level methods
```
