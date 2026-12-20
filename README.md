# MurphySec CLI · winezer0 分支

## 本地入口清理（待发布）

仅保留两个业务命令：`sbom <DIR>` 解析源码依赖，`envscan` 采集已安装环境。
两者使用 `--format spdx-json|msdx1.1+json` 和 `--out <PATH>`，默认格式为 SPDX。
源码默认写 `spdx.json`，环境默认写 stdout；`--out -` 可显式写 stdout。
已删除 `dfscan`、`internal scanner_scan`、两处 `machine-id` 命令及旧远程支持 API，不提供兼容别名。SDK Options.AccessType 和仅服务远程协议的 ScanTask 字段也已删除。
`sbom` 支持所有现有 Maven/Gradle 选择参数，`--build=off|auto|on` 默认 auto，与元数据联网独立。
旧 `--sbom-format`、`--sbom-output` 参数不再支持。


中文 | [English](README_EN.md) | [原项目中文 README](https://github.com/murphysecurity/murphysec/blob/v3/README_ZH.md) | [Original upstream English README](https://github.com/murphysecurity/murphysec/blob/v3/README.md)

本项目基于 [murphysecurity/murphysec](https://github.com/murphysecurity/murphysec)，重点增强本地依赖解析、SPDX 2.3 SBOM 导出及与 osv-scanner 的衔接，仅提供本地解析和导出入口。

这里的“新版”指 [winezer0/murphysec](https://github.com/winezer0/murphysec) 当前代码，不代表上游官方发布的新版本。下文以本仓库导入原项目的快照 `f1ccb33` 为比较基线，用 **[新增]**、**[修改]**、**[修复]** 标明分支改动；旧版文档仅供查阅原项目用法。

## 文档索引

- [相对原项目的改动](#相对原项目的改动)
- [安装与快速开始](#安装与快速开始)
- [命令与参数](#命令与参数)
- [典型用法](#典型用法)
- [生态与 PURL](#生态与-purl)
- [迁移说明与已知限制](#迁移说明与已知限制)
- [验证与许可证](#验证与许可证)

## 相对原项目的改动

| 类型 | 改动 | 对用户的影响 / 新用法 |
| --- | --- | --- |
| **[新增]** | `sbom` 支持 `--format spdx-json`，也接受简写 `spdx` | 可在本地导出带 PURL 的 SPDX 2.3，交给第三方漏洞扫描器；原有 `msdx1.1+json` 格式继续支持 |
| **[新增]** | `--exclude-dev`、`--direct-only` | 在两种 SBOM 输出格式中按需排除开发依赖、仅保留直接依赖，同时过滤依赖关系 |
| **[修改]** | 扩展多生态 PURL；补充 SPDX 文档元数据与告警 annotation，稳定关系输出顺序 | 包名不再混入版本；没有 PURL 映射的生态会被明确标记，避免把无法匹配误认为没有漏洞 |
| **[修复]** | SPDX 依赖图以 `SPDXRef-DOCUMENT DEPENDS_ON` 标记直接依赖，并正确连接扫描到的传递依赖 | 消费方可区分项目直接依赖与包间传递关系，避免依赖链断开 |
| **[新增]** | `sbom` 支持 `--maven-command` | 可指定 Maven 可执行文件路径；`sbom` 与 `sbom` 共用此参数 |
| **[修复]** | SBOM 路径正确传递 `--build off`；仅指定 `--out` 时提前报错 | 跳过受此开关控制的构建；导出时必须明确指定 `--format`，避免意外进入平台扫描 |
| **[修复]** | inspector 失败不再被忽略，扫描策略按实际值序列化 | 本地扫描失败时输出 stderr 提示、非零退出码，并尽可能保留带告警的部分 SBOM；降级原因也写入输出 |
| **[修改]** | 本地 SBOM 导出的退出码统一为 `0` 完整、`1` 有可用依赖的部分结果、`2` 失败、`3` 正常完成但没有识别到依赖 | 自动化可以区分完整、部分、失败和空结果；空清单不代表“无漏洞” |
| **[修复]** | Maven 按 type/classifier 区分依赖，修正 scope 遍历、默认本地仓库与父 POM `relativePath` 解析 | 减少依赖合并错误、库的开发依赖误报和 runtime 传递依赖漏报；未配置 `localRepository` 时使用默认 `~/.m2/repository` |
| **[新增]** | Maven 静态解析支持项目内激活的 profile | 合并 profile 的 properties、dependencyManagement 和 dependencies；支持显式 `-P`、默认、JDK、OS、属性及文件激活条件，无法判定时记告警 |
| **[修复]** | Go 应用 `replace`，优先读取 `vendor/modules.txt`，补充主模块根节点及直接依赖边 | 报告替换后的模块身份/版本；vendor 项目使用 vendored 模块清单；不再生成完全无关系的 Go SBOM |
| **[修复]** | npm 支持独立 `package-lock.json` v1/v2/v3；修正 workspace、嵌套安装位置和开发依赖处理 | 缺少根/成员 `package.json` 时仍可扫描锁文件；保留不同分支的传递版本；损坏或缺少必需引用的锁文件明确报错 |
| **[修复]** | R / renv 的 ecosystem 从误标的 `spm` 改为 `cran` | R 包使用 `pkg:cran/...`，避免按 Swift 包识别 |
| **[修改]** | 调整本分支构建发布流程，移除继承的部分工作流与 issue 模板 | Linux / macOS 发布产物为 `.tar.gz`，Windows 为 `.zip`，并生成 `SHA256SUMS`；是否已有对应发布请查看本分支 Releases |
| **[新增]** | 新增 `sca` Go API | Go 应用可执行本地依赖解析并写出 SPDX 2.3；仓库元数据解析可以联网 |

实现可查阅 [CLI](cmd/murphy/internal/scan/)、[Go API](sca/sca.go)、[SPDX 格式化器](inspector/textual_formatter.go)、[Maven](module/maven/)、[Go](module/go_mod/)、[npm](module/npm/) 和 [发布流程](.github/workflows/build.yml)。

## 安装与快速开始

### 安装本分支

从 [winezer0/murphysec Releases](https://github.com/winezer0/murphysec/releases) 选择本分支发布的对应平台产物；Linux / macOS 下载 `.tar.gz`，Windows 下载 `.zip`，解压后运行。若没有所需发布，或要使用当前源码中的改动，请从源码构建。旧 README 中的上游安装脚本和上游 Releases 不保证包含本分支改动。

源码构建需要 Git 和 **Go 1.24.0 或更高版本**（以 [go.mod](go.mod) 为准）。

Linux / macOS：

```bash
git clone https://github.com/winezer0/murphysec.git
cd murphysec
go build -o murphysec .
./murphysec --version
./murphysec --help
```

Windows PowerShell：

```powershell
git clone https://github.com/winezer0/murphysec.git
Set-Location murphysec
go build -o murphysec.exe .
.\murphysec.exe --version
.\murphysec.exe --help
```

下文假设 `murphysec` 已加入 `PATH`；否则使用 `./murphysec` 或 `.\murphysec.exe`。构建扫描按生态需要 Maven/JDK、Go、npm 等工具；静态解析也需要足够的清单、锁文件或本地依赖缓存。

### 第一次本地导出

```bash
murphysec sbom /path/to/project --build off --out project.spdx.json
```

此命令无需 Token，不调用墨菲安全平台 API，也不上传项目。它生成依赖清单，**不会自行查询漏洞**。需要漏洞结果时，使用下面的 osv-scanner 示例。

本地导出不调用平台 API，与完全断网是两个条件：默认可能执行包管理器；`--build off` 跳过受支持的构建路径，但依赖解析仍可能读取缓存或访问包仓库。隔离网络使用前应准备好依赖数据并核对告警。

## 命令与参数

| 命令 | 用途 | 墨菲平台 API / Token |
| --- | --- | --- |
| `sbom <DIR>` | 本地导出 SPDX 2.3；默认写当前工作目录的 `spdx.json` | 不调用 / 不需要 |
| `sbom <DIR> --format spdx-json` | 本地导出 SPDX，提供更多 Maven 等参数；默认写 `spdx.json` | 不调用 / 不需要 |
| `sbom <DIR> --format msdx1.1+json` | 本地导出原有私有格式；默认写 `spdx.json` | 不调用 / 不需要 |
| `envscan --format spdx-json --out -` | 导出已安装环境；默认 stdout | 不调用 / 不需要 |

以下是与本地导出相关的常用参数，完整列表以各命令 `--help` 为准。

| 参数 | 适用命令 | 含义 |
| --- | --- | --- |
| `--out <FILE>` | `sbom` | 默认 `spdx.json`；`-` 表示 stdout |
| `--format <FORMAT>` | `sbom` | `spdx-json` / `spdx` / `msdx1.1+json`；默认 spdx-json |
| `--build off` | `sbom` | 跳过受支持的项目构建，完整性取决于现有依赖数据 |
| `--exclude-dev` **[新增]** | `sbom` 的 SBOM 输出 | 排除被解析器标为非运行时的依赖，如 Maven test/provided/system、npm dev |
| `--direct-only` **[新增]** | `sbom` 的 SBOM 输出 | 仅保留直接依赖，可与 `--exclude-dev` 组合 |
| `--maven-command <PATH>` **[新增]** | `sbom` | 指定 Maven 可执行文件 |
| `--maven-settings <FILE>` | `sbom` | 指定 Maven settings 文件 |
| `--maven-arg=<ARG>` / `--maven-prepend-arg=<ARG>` | `sbom` | 追加 / 前置一个 Maven 参数，可重复；以 `-` 开头的值建议使用 `=` 传入 |
| `--no-log-file` / `--log-level debug` | 全局 | 禁止写日志文件 / 输出排查日志 |

输出目录需预先存在；同名输出文件会被覆盖。两个过滤参数控制导出的依赖树，不是文件目录排除规则。

## 典型用法

### 本地 SPDX 与原格式

```bash
# 默认 SPDX 输出
murphysec sbom /path/to/project --build off --out project.spdx.json

# 显式选择格式
murphysec sbom /path/to/project --build off --format spdx-json --out project.spdx.json

# 原私有格式：modules、scan_warnings_codes 等字段
murphysec sbom /path/to/project --build off --format msdx1.1+json --out project.msdx.json

# stdout；也可使用 sbom --out -
murphysec sbom /path/to/project --build off --format spdx-json --out -

# 只输出运行时直接依赖
murphysec sbom /path/to/project --build off --exclude-dev --direct-only --out runtime-direct.spdx.json
```

### SBOM-only 退出码

以下退出码适用于 `sbom` 和 `envscan` 本地导出。参数解析错误会返回非零；扫描和输出错误使用下表状态。

| 退出码 | 含义 |
| --- | --- |
| `0` | 扫描完成且生成了含依赖组件的完整 SBOM |
| `1` | 扫描不完整，但已生成含可用依赖组件的部分 SBOM |
| `2` | 扫描失败，或没有生成可用依赖 SBOM |
| `3` | 扫描正常完成，但没有识别到依赖；仍会写出有效的空 SBOM |

旧版本可能将更广泛的扫描错误也返回为 `1`。兼容旧二进制时，只有本次新生成的 SBOM 含可用依赖组件，才应将 `1` 视为部分结果；空清单不能证明“无漏洞”。

### Go 应用集成

在 Go 项目中导入 `github.com/winezer0/murphysec/v3/sca`。`sca.Scan` 只扫描本地依赖，不调用平台 API；结果可通过 `MarshalSPDX` 或 `WriteSPDX` 导出 SPDX 2.3。`Path` 必须是已存在的项目目录，`Build: model.BuildOff` 可跳过受支持的构建路径。
以下示例假设已导入标准库 `context`、`os` 以及 `github.com/winezer0/murphysec/v3/sca`。

```go
func exportSPDX(ctx context.Context, projectDir string) error {
    result, err := sca.Scan(ctx, sca.Options{Path: projectDir, Build: model.BuildOff})
    if err != nil {
        return err
    }
    return result.WriteSPDX(os.Stdout)
}
```

### Maven 专用参数与 profile

静态解析会合并 Maven 安装目录的 `conf/settings.xml` 与用户的 `~/.m2/settings.xml`，用户配置优先；`--maven-settings` 替换默认用户文件。通过 Maven 参数入口传入的 `-gs`/`--global-settings`、`-is`/`--install-settings`、`-s`/`--settings` 也会选择对应配置层，支持独立参数及 `=` 写法，相对路径按项目目录解释；优先级与命令一致，为前置参数、显式用户配置、追加参数。文件缺失、不可读或 XML 无效时保留独立有效配置及本地依赖事实，并输出不完整诊断；不会使用被替换的默认文件，也不会因此启用隐式公共仓库。安装目录可来自指定 Maven 命令、`MAVEN_HOME`、`M2_HOME` 或 PATH，读取配置不执行 Maven。

原生解析按 CLI `--maven-version` 或 `toolver.Maven.MavenVersion`（环境配置 `maven_version`）显式版本优先、项目 Maven Wrapper 版本证据其次选择 Maven 3/4 语义。只读取 Wrapper 配置，不执行或下载 Wrapper；不根据本机 Maven 或 POM modelVersion 猜测。证据缺失时仍解析通用依赖，但不应用需要版本证据的配置并明确诊断；显式版本与 Wrapper 主版本冲突时以显式值为准并提示。

根 POM 和 Profile 中的 `subprojects` 复用既有 `modules` 遍历和 Profile 选择策略。仅在上述版本证据选择 Maven 4、模型为 4.1.0、packaging 为 `pom` 且根声明列表为空时，自动发现包含 `pom.xml` 的直接子目录；先自动发现，再合并激活 Profile 的声明。空 `<subprojects/>` 不禁用自动发现。

有 Maven 4 证据时，可从本地父 POM 补齐缺失的父坐标。省略 `relativePath` 默认查找 `../pom.xml`，显式 `<relativePath/>` 禁止本地查找；已提供坐标必须匹配，缺失、冲突和循环保留事实并诊断。4.1.0 普通直接依赖省略版本时，仅从本次发现的唯一 GA 模块取得版本表达式，并按引用方属性求值；此步骤先于 dependencyManagement，显式依赖版本保持不变。重复模块、缺少属性证据等不猜测版本；Profile 独有的省略版本不宣称支持。推断版本标记为解析所得，不伪装为源码固定声明；完整 4.1.0 语义仍有覆盖诊断。

Maven 4 语义下加载项目 `.mvn/settings.xml`，支持 `-ps`/`--project-settings` 替代路径，按 user > project > installation 合并；剔除项目代理、凭据和本地仓库路径。Maven 3 忽略自动项目 settings；显式项目参数不支持时诊断。三层有效配置复用同一 Profile、仓库和依赖解析链路；缺失/非法显式文件不回退默认文件，保留部分结果并诊断。支持 Maven 4 顶层依赖仓库，但不执行插件。POM 4.1.0、新 artifact type 的完整模型语义未实现，本地识别时报告 `mvn_model_unsupported`，不能将部分解析视为完整 Maven 4 支持。

父 POM 和导入 BOM 的范围在模型继承/导入前选定具体版本，复用原生版本目录和仓库策略；模型失败后，已知但无法确定版本的依赖仍保留为无版本组件，并标记审计覆盖不足。

SDK 显式注入的 `http.DefaultClient.Transport` 或替换后的 `http.DefaultTransport` 优先，其次使用 settings 中首个启用且 host 非空的代理，否则保留 Go 的环境代理行为。空代理不修改网络行为；支持代理认证及 `nonProxyHosts` 的 `|` 分隔和 `*` 匹配。代理失败不会转为直连。加密 server/代理密码会报告不支持，不进行解密或发送密文；可改用明文或环境变量。以上优先级用于原生静态解析；启用构建时由 Maven 自身处理网络。

普通模块和依赖不要求配置 Profile。静态解析中，未知激活条件按启用处理并保留诊断，显式禁用优先；构建模式保留 Maven 原生激活行为。

静态 Maven 构图对普通版本使用最近路径、同深度先声明；`[2]`、区间和区间并集作为硬约束汇总，选择满足全部约束的最高可用版本，再用选中版本的 POM 重建传递图。版本目录复用原生仓库、mirror、认证、代理及 release/SNAPSHOT 策略，同时读取本地 `maven-metadata*.xml`。不把区间端点猜测为已经选中的依赖版本。

约束冲突、非法范围或版本目录不可用时，保留无版本组件和声明，报告 `mvn_version_resolution`；不生成未经解析的后继。重建会删除淘汰版本的子依赖和约束；检测到选择循环或超过 64 轮时，受影响版本保持未知并报告诊断。SPDX 的版本证据使用 `resolved` / `unresolved`，后置端点审计不会覆盖该解析结论；`resolved` 表示静态图选择，不表示实际执行构建或检查了 JAR。

仓库超时、404、认证失败或 POM 无效后，会尝试下一个独立配置的仓库；任务取消后停止。镜像会替换匹配仓库，不会因失败自动绕过镜像访问原站。可在 settings 的激活 Profile 中按顺序声明主仓库和不同 ID 的备用仓库，例如：

```xml
<profiles>
  <profile>
    <id>sca-repositories</id>
    <repositories>
      <repository><id>central</id><url>https://repo1.maven.org/maven2/</url></repository>
      <repository><id>central-backup</id><url>https://repo1.maven.org/maven2/</url></repository>
    </repositories>
  </profile>
</profiles>
<activeProfiles><activeProfile>sca-repositories</activeProfile></activeProfiles>
```

以上为 `<settings>` 内的片段。当现有镜像仅匹配 `central` 时，先请求其镜像，再请求 `central-backup`；若使用 `mirrorOf=*`，备用项也会被镜像替换，需按实际策略明确排除，例如 `*,!central-backup`。每个仓库只使用其自身 ID 对应的凭据；全部失败时保留已知组件并报告解析不完整。SDK 每次按当前扫描配置探测 Maven，不再跨扫描缓存命令、settings、JavaHome、参数或探测失败。

```bash
# 构建法：自定义 Maven 路径和 settings，可能下载插件/依赖
murphysec sbom /path/to/java-project --format spdx-json --out java.spdx.json --maven-command /opt/apache-maven/bin/mvn --maven-settings /path/to/settings.xml

# [新增] 静态法：显式选择 prod profile，并提供属性
murphysec sbom /path/to/java-project --build off --format spdx-json --out java-prod.spdx.json --maven-arg=-Pprod --maven-arg=-Denv=prod
```


### npm 独立锁文件、Go vendor

**[修复]** 扫描入口仍接收目录。npm 目录中可以只有 `package-lock.json`，不必补造 `package.json`。

```bash
murphysec sbom /path/to/lockfile-directory --build off --out npm.spdx.json
murphysec sbom /path/to/vendored-go-project --build off --out go.spdx.json
```

npm 支持 lockfileVersion 1/2/3；v2/v3 保留 workspace、安装位置和嵌套依赖信息。Go 在存在可读取的 `vendor/modules.txt` 时优先使用其中的模块清单，并结合 `go.mod` 判断直接/间接依赖。

### 衔接 osv-scanner

MurphySec 负责依赖解析与 SBOM 导出，osv-scanner 负责漏洞匹配。安装 OSV-Scanner v2 后，可使用以下流程；文件名保留 `.spdx.json`，便于其识别为 SPDX。参见 [OSV 官方 SBOM 用法](https://google.github.io/osv-scanner/usage/scan-source)。

```bash
murphysec sbom /path/to/project --build off --out project.spdx.json
osv-scanner scan source --lockfile project.spdx.json --format json --output-file osv-results.json
```

第二步默认查询在线漏洞服务。若需离线匹配，先按 [OSV 官方离线说明](https://google.github.io/osv-scanner/usage/offline-mode/) 准备数据库，再使用其 `--offline` 模式。PURL 可以生成，不代表目标漏洞库覆盖该生态或该版本。

项目内已有解析兼容性与固定离线漏洞 fixture 测试，覆盖范围见 [兼容性记录](OSV_SCANNER_COMPATIBILITY.md)。这不等于所有输入都能生成完整依赖图。

### 远程审计入口移除

CLI 平台命令、SDK Audit/NewClient、低层 api/codehash/chunkupload 上报包、token 文件和旧远程结果模型已删除。依赖元数据下载、本地许可证与代码片段扫描保留。

## 生态与 PURL

当前解析器包含 Maven、Gradle、Ivy、SBT、npm、Yarn、pnpm、Go、Python / Poetry、NuGet、Composer、Cargo、Bundler、Pub、CocoaPods、Conan、LuaRocks、Perl、rebar3、R / renv 和 ArkTS / ohpm。具体支持范围取决于输入格式及工具环境，不能将“存在解析器”视为所有项目均已验证。

**[修改]** SPDX 导出的 ecosystem → PURL type 映射如下：

| ecosystem | PURL type |
| --- | --- |
| `maven` / `npm` / `pypi` / `nuget` | 同名类型 |
| `go` / `bundler` / `pubspec` / `composer` | `golang` / `gem` / `pub` / `composer` |
| `cargo` / `conan` / `cocoapods` / `luarocks` | 同名类型 |
| `cran` / `hex` / `rebar` / `perl` / `spm` | `cran` / `hex` / `hex` / `cpan` / `swift` |

映射表中的 `spm → swift` 只是输出映射，不代表新增 Swift 项目解析器；R / renv 实际输出已修正为 `cran`。没有映射的生态（如 `ohpm`）仍可保留组件信息，但不编造 PURL，SPDX annotation 会提示匹配缺口。

## 迁移说明与已知限制

| 旧用法 / 场景 | 当前行为与建议 |
| --- | --- |
| `sbom DIR --out out.json` | 命令保留；**[修改]** 复用统一导出流程，可增加过滤参数；交给 OSV 时建议改用 `.spdx.json` 后缀 |
| `sbom --type ...` | 旧命令隐藏的 `--type` 参数已移除；使用 `--format` 选择格式，默认 SPDX JSON |
| 用 `--json` 请求本地 SBOM | `--json` 已随平台审计入口删除；本地导出使用 `sbom` 或 `sbom --format ...` |
| 本地扫描退出非零但仍有 SBOM 文件 | **[修改]** inspector 失败时可能保留部分结果；检查 stderr、SPDX `annotations` 或 msdx `scan_warnings_codes`，勿将文件存在视为成功 |
| 降级扫描退出 0 | 仍可能包含 `mvn_not_found`、`mvn_failed`、`mvn_profile_activation_unknown` 等告警；自动化流程需同时检查输出中的告警 |
| Maven 构建法 profile | 使用 Maven 原生激活及调用方显式参数，不再强制启用全部 Profile；静态法对未知条件保守启用并诊断，两种方式可能存在范围差异 |
| Go 静态 / vendor 图 | 可识别直接/间接类别，但不能还原全部传递边；本地目录 `replace` 保留原 require 身份/版本，不能推断本地改动内容；静态法命中 `exclude` 会告警，不重算 MVS |
| npm v1 仅锁文件输入 | 缺少原清单时，以锁内顶层项为起点，直接/传递关系不能保证完全还原 |
| 开发依赖过滤 | 依赖解析器的标记；未标记的依赖不会自动当作开发依赖，不能据此证明最终部署包组成 |

## 验证与许可证

本分支包含 Maven profile、Go replace/vendor、npm 锁文件/依赖图、SPDX 格式和告警等回归测试。常规测试：

```bash
go test ./...
```

OSV 集成测试需要额外设置 `OSV_SCANNER`；未设置时跳过。运行方法、已验证输入和在线/离线测试区别见 [OSV_SCANNER_COMPATIBILITY.md](OSV_SCANNER_COMPATIBILITY.md)。

遵循 [Apache License 2.0](LICENSE)，保留原项目的版权与许可证声明。

## 外部构建模式

`--build=off|auto|on` 与 SDK `Options.Build` 使用引擎自有 `model.BuildMode`。CLI/SDK 默认 `auto`，保留生态解析与回退策略；`off` 禁止外部依赖工具，元数据联网不受影响；`on` 优先外部工具，失败通过现有扫描警告中的 `build_requirement_unmet` 标明要求未满足，并保留已解析数据。TanSpec 显式传入 `off`。删除旧 no-build 参数和 SDK NoBuild 字段，不保留兼容别名。进程环境的禁用构建限制仍优先。本批不新增全局 offline 开关。
