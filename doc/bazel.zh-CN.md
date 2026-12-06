# CAF 的可选 Bazel 构建后端

CAF 提供声明生成器和 `rules_caf`；Bazel 负责调度、输入失效判断与缓存。原来的 `caf-tool build`、Cargo 工作区和 GIS `build.sh` 仍可独立使用。GIS 使用生成器；相邻 libai 项目直接复用共享规则，按册定义内容加工与合订本依赖。

## 从 GIS 开始

在 CAF 仓库根目录执行：

```sh
cargo build --locked -p caf-tool
# 安装 Bazelisk，或安装 .bazelversion 指定的 Bazel 8.4.2。
target/debug/caf-tool bazel generate --project caf-build.toml
target/debug/caf-tool bazel generate --project caf-build.toml --check
target/debug/caf-tool bazel build --project caf-build.toml --target gis
target/debug/caf-tool bazel build --project caf-build.toml --target gis_sealed
```

`build` 自动同步描述和宿主工具，并构建 `<名称>_verified`；产物位于 `bazel-bin/gis.caf`、`bazel-bin/gis_sealed.caf`。直接运行 `bazel build //:gis` 只打包；`bazel build //:gis_verified` 包含验证。manifest 可通过 `--output_groups=manifest` 获取。包装命令支持在 `--` 后传入 Bazel build 参数。

CAF 不安装或下载 Bazel。Bazel/Bazelisk 自身在第一次执行时可能下载所需版本、模块及工具链；离线环境需要提前准备对应缓存。GIS 固定 rules_rust 0.65.0、Rust 1.90.0、rules_python 1.6.3、Python 3.12.11。Cargo 编译的宿主工具仍使用当前宿主 Rust 工具链，二进制内容是 action 的输入。

## 项目声明

`caf-build.toml` 所在目录就是 Bazel 项目根目录。原 `build.toml` 继续描述 CAF 容器，不加入业务加工逻辑。

```toml
schema_version = 1

[[tasks]]
name = "convert"
tool = "//tools:converter"
inputs = ["//data:source.json"]
outputs = ["result.bin"]
args = ["--input", "$(location //data:source.json)", "--output", "$(out result.bin)"]

[[artifacts]]
name = "document"
config = "book/build.toml"
[artifacts.generated]
"payload/result.bin" = ":convert"
"app.wasm" = "//app:wasm"
```

- `tasks` 是通用命令 action。`tool` 必须是可执行 Bazel label；参数以 argv 传递，不通过 shell。`inputs` 是显式依赖；输出路径相对于该任务的独立输出目录。多输出任务需由外部 filegroup 选择单文件，再用于 artifact。
- `artifacts.generated` 的键是相对容器配置目录的目标路径，值为提供单个文件或目录的 Bazel label。它替换同路径的磁盘文件，避免旧生成文件参与输入。
- 配置中的 WIT、WASM 和 payload 源文件自动列举；新增、删除或重命名源文件后必须重新生成描述。包装命令每次都会执行这一步。空目录结构也记录在生成描述中。
- 不推断 Python import、环境变量、字体、网络依赖。外部规则负责声明语言依赖和工具 runfiles。文件路径必须在项目内，payload 不支持符号链接。
- 容器配置中的 `[components.build]` 隐式 shell 编译被拒绝；将该步骤移入显式 Bazel target，并移除原内联命令。
- 普通源文件不能引用尚未声明的生成文件。子包应通过 `exports_files` 显式导出被生成规则引用的源文件。
- 一个 artifact 中一个 label 只能映射一个目标路径；需要重复使用时，在外部 BUILD 中提供不同的 filegroup label。目标路径不能重叠。

生成器维护根 `BUILD.bazel`、`caf.generated.bzl` 和 `bazel/` 下的三个运行支持文件。只有带生成标识的文件可更新；检测到人工文件冲突会报错，不覆盖。已有 Bazel 项目可直接加载 `bazel/defs.bzl` 中的规则，避免让生成器接管根 BUILD。

直接使用规则时，`caf_artifact(extension = ".cafd")` 可输出 CAF Document 后缀（默认 `.caf`）。`caf_artifact` 和 `caf_verify` 的 `runner` 属性允许项目提供显式 Python 工具链包装器；其工具依赖须纳入 runfiles。`local`、`no-remote` 等执行标签会传给 action。libai 的本地 Python/字体工具链使用这一接口，并禁止远程执行与缓存。

`MODULE.bazel` 和 `.bazelversion` 只在缺失时初始化，之后由项目维护。自定义 Rust/Python 规则放在独立子包，引用现有 Bazel 规则，不把语言依赖解析写进 CAF。

生成命令还将当前 `caf-tool` 原子复制到 `.caf-bazel/caf-tool`；内容未变化则保留原文件。该目录属于本地生成物，其他项目也应将其加入 `.gitignore`。`--check` 完全只读，只检查生成文本，不要求宿主工具副本已经存在。

## 增量行为与边界

GIS 的 GeoJSON→WKB、Rust→WASM、普通/加密打包、验证是独立 action。Rust 的 WASM 平台转换局限于组件，Python 和宿主 CAF 工具继续在执行平台运行。

打包器只读取声明输入，在临时目录中按逻辑路径组织 payload，不写源码目录；`.caf`、manifest 和验证报告都是 Bazel 输出。每个最终 CAF 仍是完整打包 action，任何相关输入变化均会重打该包；本阶段不做块级打包、原地更新、远程执行或发布。

仓库 `.bazelrc` 启用本地磁盘缓存，没有配置远程缓存。签名及加密配置、明文输入和 manifest 可能含敏感数据，不应直接套用共享远程缓存。GIS 的收敛密钥是公开演示材料。随机加密不适用于此缓存后端，生成器和执行器都拒绝，应改用直接 `caf-tool build`。

## 验证

```sh
cargo test --workspace
CAF_TEST_TOOL="$PWD/target/debug/caf-tool" python3 -m unittest discover -s bazel -p 'test_*.py'
python3 script/test_bazel.py --tool target/debug/caf-tool
```

验收脚本在临时副本中检查执行日志：无修改命中、数据/Rust/WIT 修改的重建范围、文件新增/删除/重命名、产物丢失恢复、工具变化失效，以及禁用磁盘缓存后的冷构建一致性。它还使用同一 WASM 输入比较 Bazel 打包与原 CLI 打包的字节；不同 Rust 工具链或 Cargo/Bazel 编译参数之间不承诺 WASM 字节一致。

CI 配置了真实 Bazel 验收，已在本地和 act 下端到端验证通过。`MODULE.bazel` 注册的 C++ 工具链通过 `//bazel/toolchains:host_cc_any_target` 重新暴露给 wasm32 目标（宿主 cc 工具链带有宿主平台约束；Rust 经 rust-lld 链接 wasm32，只需工具链解析成功即可）。GIS 组件的外部 crate 由 `bazel/gis-deps`（最小 manifest/lockfile 对）固定，因为 crate_universe 无法同时拼接 `examples/gis-demo` 与根 Cargo 工作区。
