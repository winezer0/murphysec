# 中文更新日志

按 [GitHub Releases](https://github.com/winezer0/murphysec/releases) 中已发布的版本整理，最新版本在前。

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
