# MurphySec

中文 | [English](README_EN.md) | [完整变更记录](CHANGELOG.md)

MurphySec 是一个本地软件依赖解析与 SBOM 工具，提供 CLI 和 Go SDK，可导出包含 PURL 与依赖关系的 SPDX 2.3 清单。它不需要平台 Token，也不调用远程漏洞审计 API；依赖解析仍可能按解析器和 Maven settings 访问仓库获取元数据。

## 功能

- 解析项目清单、锁文件及传递依赖，保留项目模块、依赖关系和覆盖诊断。
- 支持 Maven、Gradle、Ivy、SBT、npm、Yarn、pnpm、Go、Python/Poetry、NuGet、Composer、Cargo、Bundler、Pub、CocoaPods、Conan、LuaRocks、Perl、rebar3、R/renv 和 ArkTS/ohpm。实际结果取决于输入文件及所需工具和元数据。
- 导出 SPDX 2.3 JSON（生态映射可用时附 PURL）或 MurphySec `msdx1.1+json`，并可过滤开发依赖和传递依赖。
- 通过 `envscan` 采集本机已安装组件，可选扫描运行中进程。

## 安装

从本仓库 [Releases](https://github.com/winezer0/murphysec/releases) 下载平台产物，或使用 Go 1.25.5 及以上版本从源码构建：

```bash
git clone https://github.com/winezer0/murphysec.git
cd murphysec
go build -o murphysec .
./murphysec --help
```

Windows PowerShell：

```powershell
go build -o murphysec.exe .
.\murphysec.exe --help
```

主分支可能包含尚未进入发布版本的改动；Go 版本要求以 [go.mod](go.mod) 为准。

## CLI 用法

```bash
# 解析源码并导出 SPDX，不运行外部构建工具
murphysec sbom /path/to/project --build off --out project.spdx.json

# 将 SBOM 写入标准输出
murphysec sbom /path/to/project --build off --out -

# 仅保留未标记为开发依赖的直接依赖
murphysec sbom /path/to/project --build off --exclude-dev --direct-only --out direct.spdx.json

# 导出本机已安装组件
murphysec envscan --out environment.spdx.json
```

`sbom` 接收项目目录；`envscan` 不接收位置参数。输出目录需存在，同名文件会被覆盖。

| 常用参数 | 含义 |
| --- | --- |
| `--format spdx-json\|msdx1.1+json` | 输出格式，默认 SPDX JSON；也接受 `spdx` |
| `--out <PATH>` | 输出文件，`-` 表示标准输出 |
| `--exclude-dev` | 按解析器的开发依赖标记过滤；Maven 排除 test，保留 provided/system |
| `--direct-only` | 仅保留直接依赖，并同步过滤关系 |
| `--build off\|auto\|on` | 源码扫描的外部工具策略，默认 `auto` |
| `--offline[=true\|false]` | 禁止内置依赖元数据联网，保留本地数据和有效下载缓存；默认关闭 |
| `--maven-module-name <NAME>` | 仅保留指定 Maven 模块，可重复指定 |
| `--gradle-project-name <NAME>` | 仅保留指定 Gradle 项目，可重复指定 |
| `--maven-settings <FILE>` | 指定用户 settings 文件 |
| `--maven-audit-public-fallback[=true\|false]` | 配置仓库不可用时允许附加公网 release 元数据回退；默认关闭，离线时不生效 |
| `--maven-version <VERSION>` | 指定原生 Maven 解析语义，如 `3` 或 `4` |
| `--maven-command <PATH>` | 指定 Maven 可执行文件 |
| `--maven-arg=<ARG>` | 追加 Maven 参数，可重复；前置参数用 `--maven-prepend-arg` |

`--build` 仅适用于 `sbom`：`off` 禁止外部依赖工具，`auto` 使用各生态的解析和回退策略，`on` 优先使用工具并诊断未满足的要求。它不是离线开关；静态解析仍可能访问依赖仓库。

Maven 依赖图构建使用共享进程管理，取消、超时及宿主进程退出时清理受管构建进程组。`COMMAND_TIMEOUT` 控制无输出超时，默认 25 秒，从启动时开始计时；非正值关闭该项限制。`MVN_COMMAND_TIMEOUT` 是独立的总执行秒数，默认不附加总时限；SDK 调用方的 context 期限始终适用。

`--offline` 和 SDK 的 `sca.Options.Offline` 约束内置 HTTP 请求，不修改宿主网络或外部构建工具配置。需要静态离线扫描时组合 `--offline --build off`。Maven settings 的 `<offline>true</offline>` 及 `--maven-arg=-o`/`--maven-arg=--offline` 也限制原生 Maven 元数据请求；显式联网不能放宽已有的离线约束。

Maven 示例：

```bash
murphysec sbom /path/to/java-project --build off --maven-settings /path/to/settings.xml --maven-arg=-Pprod --maven-arg=-Denv=prod --out java.spdx.json
```

完整参数及模块选择选项见 `murphysec sbom --help`、`murphysec envscan --help`。

`sbom` 默认将 SPDX JSON 写入当前目录的 `spdx.json`；`envscan` 默认写到标准输出。`--out -` 可显式写到标准输出。目标目录必须已存在，同名文件会被覆盖。`spdx-json`（也接受 `spdx`）会写出 SPDX 2.3；生态映射可用时包含 PURL，缺少映射时保留组件并报告诊断。`msdx1.1+json` 是 MurphySec 格式，包含扫描诊断，但不提供 SPDX PURL。

Maven 公网回退由 SDK 的 `sca.Options.Maven.AuditPublicFallback` 或 CLI 对应参数控制，与构建设置独立，不向附加公网仓库转发私有凭据。已成功读取的原生版本目录（包括有效空目录）不会与公网目录合并；可变 SNAPSHOT 不使用附加 release 回退。

## Go SDK

导入 `github.com/winezer0/murphysec/v4/sca`，使用 `sca.Scan` 解析已存在的项目目录。以下示例保留可用的部分结果，并返回扫描或导出错误：

```go
package example

import (
    "context"
    "errors"
    "os"

    "github.com/winezer0/murphysec/v4/model"
    "github.com/winezer0/murphysec/v4/sca"
)

func exportSPDX(ctx context.Context, projectDir string) error {
    result, scanErr := sca.Scan(ctx, sca.Options{
        Path: projectDir,
        Build: model.BuildOff,
    })
    if result == nil {
        return scanErr
    }
    return errors.Join(scanErr, result.WriteSPDX(os.Stdout))
}
```

SDK 默认构建策略同样为 `auto`。调用方应检查 `Result.Warnings`；诊断也会写入 SPDX annotations。配置类型见 [toolver](toolver/)，完整接口见 [sca](sca/)。

`sca.Options.Proxy` 可传入 `*proxy.Policy`（`github.com/winezer0/processkit/proxy`），为单次扫描的内置 HTTP 请求指定 `ModeCustom`、`ModeSystem` 或 `ModeDirect`；继承策略须由调用方先解析。`nil` 保留原有环境与 Maven settings 代理行为。显式任务代理优先于 Maven settings 的代理；离线约束始终优先。每次扫描独立克隆和清理 HTTP transport，保留客户端 TLS、超时和重定向设置，不修改进程环境或全局 HTTP 客户端；外部构建工具仍使用各自网络配置。

## 结果与限制

| CLI 退出码 | 含义 |
| --- | --- |
| `0` | 完成扫描，生成含依赖组件的完整 SBOM |
| `1` | 有可用组件，但存在错误或诊断，结果不完整 |
| `2` | 扫描或输出失败，没有可用结果 |
| `3` | 正常完成但未识别到依赖，仍生成有效的空 SBOM |

缺少 POM、缓存或仓库访问失败可能影响传递依赖完整性；已有依赖事实会尽可能保留，并通过退出码和输出诊断标记部分结果。Maven 4 根据显式版本或项目 Wrapper 证据选择语义，不按本机安装版本猜测；完整 4.1.0 模型仍未支持。版本解析成功表示静态依赖图已选定版本，不表示项目已构建或检查过 JAR 内容。

空 SBOM 不代表项目没有漏洞。Maven 配置、解析边界和迁移说明见[完整变更记录](CHANGELOG.md)；外部漏洞扫描器衔接见 [OSV 兼容性记录](osv-scanner%20%E5%85%BC%E5%AE%B9%E6%80%A7%E8%AE%B0%E5%BD%95.md)。

## 开发与许可证

```bash
go test ./module/maven ./inspector ./sca ./cmd/murphy/internal/scan ./toolver
```

OSV 集成测试需另外设置 `OSV_SCANNER`，具体环境要求见兼容性记录。工程决策和验收边界见 [implementation-notes.md](implementation-notes.md)。

采用 [Apache License 2.0](LICENSE)，保留原项目版权及许可证声明。

### Maven SDK 配置归属

Maven 扫描选项使用 `sca.Options{Maven: sca.MavenOptions{Environment: target, ModuleNames: []string{"app"}, AuditPublicFallback: true}}`。
旧的平铺字段已移除。工具命令、版本、settings 和参数通过 `toolver.WithConfig(ctx, &toolver.Config{Maven: toolver.Maven{MavenCommand: "mvn"}})` 传入。
直接调用 Maven 解析器并希望共享任务缓存时，先绑定 `maven.WithRepositoryPolicy`，再调用 `maven.WithRepositorySession`；常规 SDK 扫描自动管理会话。

## 共享清单结果接口

`Result.InventoryResult()` 是 SDK 唯一完整结果发布入口；需要事实时读取其 `Document`。CLI 的 --format scago-json 输出同一完整结果，旧清单格式仅为派生事实视图。原 Inventory() / MarshalInventory() 在本分支移除，属于 Go API 不兼容变更，发布版本尚待确定。`Scan` 仍返回原执行 error，同时保留在 Result.Error，避免后续发布遗漏。

旧引擎尚未报告完整发现/解析边界，因此新入口对成功扫描保守发布 partial/analysis_coverage_unknown；有事实的失败也发布 partial，无事实的失败发布 failed。缺失版本保留并记录不可匹配原因，默认匹配不排除开发依赖或未知工具用途；任务需要过滤时优先对发布后的 Result.ForScope 显式投影。

模块图保持独立，未知顶层直接性不再被改写成直接依赖。pnpm importer 的直接性在原生声明边界明确记录，保留其已知根依赖边和包间依赖。

接口固定使用已发布的 scago v0.1.12（schema 1.6），独立构建和验收使用 GOWORK=off，无需本地 replace 或相邻源码。依赖解析继续由本引擎完成；共享结果接口不代表接入 scago 独立分析 SDK。现有 CLI 格式、冻结旧基线和 TanSpec 平台接入分别验收。
