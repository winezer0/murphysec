# MurphySec

中文 | [English](README_EN.md) | [更新记录](changlog.md)

基于 [murphysecurity/murphysec](https://github.com/murphysecurity/murphysec) 的本地依赖解析工具，提供 CLI 和 Go SDK，可导出带 PURL 和依赖关系的 SPDX 2.3 SBOM。无需平台 Token，不调用远程漏洞审计 API；漏洞匹配可由其他扫描器消费 SBOM 完成。

## 功能

- 解析源码清单、锁文件及传递依赖，保留模块、依赖关系和解析诊断。
- 支持 Maven、Gradle、npm、Yarn、pnpm、Go、Python、NuGet、Composer、Cargo 等生态。
- 导出 SPDX JSON 或 `msdx1.1+json`，支持开发依赖和直接依赖过滤。
- 通过 `envscan` 采集本机已安装组件。

## 安装

从本仓库 [Releases](https://github.com/winezer0/murphysec/releases) 下载对应平台产物，或使用 Go 1.24.0 及以上版本从源码构建：

```bash
git clone https://github.com/winezer0/murphysec.git
cd murphysec
go build -o murphysec .
./murphysec --help
```

Windows 使用 `go build -o murphysec.exe .`，运行 `.\murphysec.exe`。主分支可能包含尚未进入发布版本的改动，构建要求以 [go.mod](go.mod) 为准。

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

`sbom` 接收项目目录，默认写入当前工作目录的 `spdx.json`；`envscan` 默认写标准输出。输出目录需存在，同名文件会被覆盖。

| 常用参数 | 含义 |
| --- | --- |
| `--format spdx-json\|msdx1.1+json` | 输出格式，默认 SPDX JSON；也接受 `spdx` |
| `--out <PATH>` | 输出文件，`-` 表示标准输出 |
| `--exclude-dev` | 按解析器的开发依赖标记过滤；Maven 排除 test，保留 provided/system |
| `--direct-only` | 仅保留直接依赖，并同步过滤关系 |
| `--build off\|auto\|on` | 源码扫描的外部工具策略，默认 `auto` |
| `--maven-settings <FILE>` | 指定用户 settings 文件 |
| `--maven-version <VERSION>` | 指定原生 Maven 解析语义，如 `3` 或 `4` |
| `--maven-command <PATH>` | 指定 Maven 可执行文件 |
| `--maven-arg=<ARG>` | 追加 Maven 参数，可重复；前置参数用 `--maven-prepend-arg` |

`--build` 仅适用于 `sbom`：`off` 禁止外部依赖工具，`auto` 使用各生态的解析和回退策略，`on` 优先使用工具并诊断未满足的要求。三者均不等同于网络开关；静态解析仍可能访问依赖仓库。

Maven 示例：

```bash
murphysec sbom /path/to/java-project --build off --maven-settings /path/to/settings.xml --maven-arg=-Pprod --maven-arg=-Denv=prod --out java.spdx.json
```

完整参数及模块选择选项见 `murphysec sbom --help`、`murphysec envscan --help`。

## Go SDK

导入 `github.com/winezer0/murphysec/v3/sca`，使用 `sca.Scan` 解析已存在的项目目录。以下示例保留可用的部分结果，并返回扫描或导出错误：

```go
package example

import (
    "context"
    "errors"
    "os"

    "github.com/winezer0/murphysec/v3/model"
    "github.com/winezer0/murphysec/v3/sca"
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

## 结果与限制

| CLI 退出码 | 含义 |
| --- | --- |
| `0` | 完成扫描，生成含依赖组件的完整 SBOM |
| `1` | 有可用组件，但存在错误或诊断，结果不完整 |
| `2` | 扫描或输出失败，没有可用结果 |
| `3` | 正常完成但未识别到依赖，仍生成有效的空 SBOM |

缺少 POM、缓存或仓库访问失败可能影响传递依赖完整性。Maven 4 根据显式版本或项目 Wrapper 证据选择语义，不按本机安装版本猜测；完整 4.1.0 模型仍未支持。未解析的版本和不支持的特性会保留事实并报告诊断。

依赖解析和过滤不代表实际构建或 JAR 内容；空清单也不表示没有漏洞。其他解析边界、Maven 配置及迁移说明见[详细变更记录](changlog.md)，外部漏洞扫描器衔接见 [OSV 兼容性记录](osv-scanner%20%E5%85%BC%E5%AE%B9%E6%80%A7%E8%AE%B0%E5%BD%95.md)。

## 开发与许可证

```bash
go test ./module/maven ./inspector ./sca ./cmd/murphy/internal/scan ./toolver
```

OSV 集成测试需另外设置 `OSV_SCANNER`，具体环境要求见兼容性记录。工程决策和验收边界见 [implementation-notes.md](implementation-notes.md)。

采用 [Apache License 2.0](LICENSE)，保留原项目版权及许可证声明。


### Maven 仓库网络诊断

Maven POM 和元数据请求共用 30 秒总预算（包含重试等待），调用方更短的期限优先。TLS/连接超时、连接中断、响应截断及 HTTP 408/429/502/503/504 最多重试一次，至少等待 250ms，并遵守 Retry-After。证书错误、认证失败、404、无效文档和响应超限不重试；取消会停止等待与后续请求。重试失败后仍按已配置的仓库顺序处理，不绕过镜像。Debug 日志包含连接等待、DNS、TCP、TLS、首字节、读取和总耗时；端点不记录用户信息、查询参数或片段。

### Dependency facts and explicit auditing

Ordinary SDK/CLI scans retain resolver facts and verified dependencies; unresolved declarations remain versionless with coverage diagnostics. Catalog failures do not alter the inventory. `inspector.AuditCandidates` explicitly creates an independent candidate projection; it is not invoked by dependency discovery. The default catalog cache belongs to `murphysec/version-directory`. These local post-v3.22.3 changes are not part of the released tag.
