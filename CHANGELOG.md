# 中文更新日志

按 [GitHub Releases](https://github.com/winezer0/murphysec/releases) 中已发布的版本整理，最新版本在前。

## [v3.22.5](https://github.com/winezer0/murphysec/releases/tag/v3.22.5)

- 修正 Maven 多模块 SBOM 的项目根归属：每个源模块保留自己的直接依赖边；源项目根与被消费的同坐标依赖分开表示。
- 修正导入 BOM 的管理项优先级，并在导出前检测依赖环，保留不同排除路径下的有效关系，避免输出循环边。
- 完成三份本地项目快照的 CLI/SDK 和下游消费链路核对；按设计保留部分覆盖诊断。

## [v3.22.4](https://github.com/winezer0/murphysec/releases/tag/v3.22.4)

- 普通 CLI/SDK 扫描保留解析器得到的版本、声明和依赖关系；无法确定的版本继续标记为未知，不再用审计候选端点替代。
- 将审计候选作为独立显式投影；修正 Python 精确版本约束判断及 Go 主模块根节点诊断，并将版本目录缓存归 MurphySec 管理。
- 通过解析器、SCA、CLI 测试及针对性静态检查；Themis、Gateway、Rider 三份快照的 CLI/SDK、持久化和导出结果完成核对。

## [v3.22.3](https://github.com/winezer0/murphysec/releases/tag/v3.22.3)

- Maven POM 和元数据请求使用每资源 30 秒共享预算，短于该预算的调用方期限优先。
- 瞬时传输错误和 HTTP 408/429/502/503/504 最多重试一次，遵守 Retry-After；证书、认证、404、无效文档和超限响应不重试。取消后停止等待和后续请求，仓库与镜像配置不会被绕过。
- 增加 DNS、TCP、TLS、首字节和读取阶段的耗时诊断，避免日志输出端点凭据、查询参数等敏感信息。

## [v3.22.2](https://github.com/winezer0/murphysec/releases/tag/v3.22.2)

- 原生 Maven 语义根据显式 `--maven-version` 或项目 Maven Wrapper 证据选择，不根据本机安装版本或 POM modelVersion 猜测。
- 补充有版本证据时的 Maven 4 `subprojects`、子模块发现、本地父 POM 坐标和唯一 reactor 版本推断；证据缺失或歧义时保留已知依赖并报告诊断。完整 Maven 4.1.0 模型仍未支持。
- 改进 Maven settings、Profile、仓库及版本范围处理；解析失败时保留已知依赖事实，不把区间端点猜作已解析版本。

## [v3.22.1](https://github.com/winezer0/murphysec/releases/tag/v3.22.1)

- 将本地 CLI 收敛为 `sbom <DIR>` 和 `envscan`，统一 `--format`、`--out`，移除旧远程命令、参数和 SDK 远程接口，不提供兼容别名。
- 修正 Maven 默认本地仓库解析，使未配置 `localRepository` 时稳定使用用户目录下的 `~/.m2/repository`，并保留显式仓库设置。

## [v3.22.0](https://github.com/winezer0/murphysec/releases/tag/v3.22.0)

- 增加 `--build=off|auto|on` 和 SDK `Options.Build`，默认 `auto`。该策略控制外部依赖构建工具，不作为网络开关；仓库元数据解析仍可能访问网络。
- 移除平台远程审计入口，保留本地源码 SBOM 和环境清单流程。Maven 仓库失败时按配置尝试后续仓库，并在依赖 POM 缺失时保留已知依赖及不完整诊断。

## [v3.21.8](https://github.com/winezer0/murphysec/releases/tag/v3.21.8)

- 修复 Maven 仓库解析失败后的重试与备用仓库处理，改善依赖元数据暂时不可用时的解析结果。

## [v3.21.7](https://github.com/winezer0/murphysec/releases/tag/v3.21.7)

- 统一本地 SBOM 扫描的退出码：`0` 表示扫描完整，`1` 表示扫描不完整但仍有可用组件，`2` 表示扫描失败且没有可用 SBOM，`3` 表示扫描成功但没有识别出依赖组件。
- 即使没有识别出组件，也会生成有效的空 SBOM；扫描失败或不完整时，会在标准错误输出中说明状态。
- 补充无效扫描路径等场景的集成测试，并将扫描包测试加入构建流程。

## [v3.21.6](https://github.com/winezer0/murphysec/releases/tag/v3.21.6)

- 修复 Go 多项目扫描时 SPDX 清单中的项目根节点处理，保留各项目对应的根信息。
- 增加多项目根目录回归测试，覆盖多个 Go 项目共同生成 SPDX 清单的情况。

## [v3.21.5](https://github.com/winezer0/murphysec/releases/tag/v3.21.5)

- 修复 Go 模块版本信息处理，在生成依赖清单时保留 `go.mod` 中声明的模块版本。

## [v3.21.4](https://github.com/winezer0/murphysec/releases/tag/v3.21.4)

- 修复 npm 和 Yarn 项目的 SBOM 扫描问题，改进从锁文件生成依赖清单的处理。
- 支持对象形式的 npm workspace 配置。
- 修正 npm 和 Yarn 开发依赖的分类，确保依赖过滤结果符合配置。

## [v3.21.3](https://github.com/winezer0/murphysec/releases/tag/v3.21.3)

- 修复 Yarn 依赖经过 SBOM 过滤后丢失的问题。
- 对支持的平台压缩发布二进制文件，减小发布包体积。

## [v3.21.1](https://github.com/winezer0/murphysec/releases/tag/v3.21.1)

- 将 Go 模块路径迁移到 `/v3`，同步更新相关导入路径。
- 新增 SCA Go API，并调整源码扫描 CLI，使审计流程通过该 API 执行。
- 修复无头环境下的 Go 模块扫描问题。

## [v3.20.18](https://github.com/winezer0/murphysec/releases/tag/v3.20.18)

- 将版本审计实现纳入仓库自身维护，减少对外部仓库实现的依赖。
- 修复主分支的 CI 流程。

## [v3.20.16](https://github.com/winezer0/murphysec/releases/tag/v3.20.16)

- 修复 Go 模块依赖识别，区分 `go.mod` 中声明的直接依赖与间接依赖。

## [v3.20.15](https://github.com/winezer0/murphysec/releases/tag/v3.20.15)

- 增加 SPDX 2.3 SBOM 输出、多生态 PURL 生成，以及 `--exclude-dev`、`--direct-only` 过滤选项。
- 改进 Maven、Go 和 npm 依赖解析：修复 Maven 依赖去重、scope 和父 POM 处理，支持 Go `replace` 与 vendor 依赖，并补全 npm workspace 和独立锁文件扫描。
- 增加 `--maven-command` 参数；改进 SBOM 告警、部分结果和依赖关系输出，并修复发布工作流。
