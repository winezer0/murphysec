# 更新记录 / Change log

[中文说明](README.md) | [English guide](README_EN.md) | [已发布版本历史](CHANGELOG.zh-CN.md)

## 未发布 / Unreleased

- 补齐有源码版本证据时的 Maven 4 `subprojects`、自动子模块发现、本地父坐标和 reactor 缺失依赖版本推断。缺失或歧义模型保留已知依赖与诊断，不猜测版本。完整 Maven 4.1.0 能力仍未实现。
- 完善源模型在单次扫描内的复用，保留继承链中的推断结果和版本来源；重复坐标模块保留各自路径上的依赖事实。
- 通过 24 组真实 Maven 4 对照、CLI/SDK 一致性和隔离 TanSpec 消费链路验收，并复扫三份本地项目快照。仅生成候选二进制，未发布新 tag 或 Release；Linux amd64 仅编译验收。
- 精简中英文 README，将详细改动、配置和迁移说明迁入本文；修正文档中的过期参数与依赖过滤说明。

English: evidenced Maven 4 module discovery, source-parent and reactor version inference now preserve source provenance and partial facts. Acceptance covers 24 Maven 4 reference cases, CLI/SDK parity and isolated consumer tests, plus three local project snapshots. Candidate builds do not constitute a tag/Release; Linux runtime remains unverified. READMEs now focus on current usage.

## 分支累计变更 / Cumulative fork changes

以下详细说明从原 README 迁入，以导入上游快照 `f1ccb33` 为比较基线，包含已发布与未发布改动，不代表这些内容均属于下一个版本。版本号及发布记录见[已有版本历史](CHANGELOG.zh-CN.md)。旧接口仅用于说明迁移，当前用法以 README 和命令 `--help` 为准。

The following details were moved from the previous READMEs. They compare this fork with imported upstream snapshot `f1ccb33` and include both released and unreleased changes. They are not a release manifest. See the [existing version history](CHANGELOG.zh-CN.md) for published versions; use the READMEs and command help for current usage.

### 本地入口与接口清理 / Local entry points and API cleanup

仅保留两个业务命令：`sbom <DIR>` 解析源码依赖，`envscan` 采集已安装环境。
两者使用 `--format spdx-json|msdx1.1+json` 和 `--out <PATH>`，默认格式为 SPDX。
源码默认写 `spdx.json`，环境默认写 stdout；`--out -` 可显式写 stdout。
已删除 `dfscan`、`internal scanner_scan`、两处 `machine-id` 命令及旧远程支持 API，不提供兼容别名。SDK Options.AccessType 和仅服务远程协议的 ScanTask 字段也已删除。
`sbom` 支持所有现有 Maven/Gradle 选择参数，`--build=off|auto|on` 默认 auto，与元数据联网独立。
旧 `--sbom-format`、`--sbom-output` 参数不再支持。

#### English

The two business commands are `sbom <DIR>` for source dependencies and `envscan` for installed components.
Both accept `--format spdx-json|msdx1.1+json` and `--out <PATH>`, defaulting to SPDX.
Source output defaults to `spdx.json`; environment output defaults to stdout. Use `--out -` explicitly for stdout.
`dfscan`, `internal scanner_scan`, both `machine-id` commands and the old remote support APIs are removed without aliases. SDK Options.AccessType and remote-only ScanTask fields are also removed.
`sbom` accepts the existing Maven/Gradle selection options. `--build=off|auto|on` defaults to auto, independently of metadata networking.
The old `--sbom-format` and `--sbom-output` flags are removed.

### 相对导入快照的改动 / Changes relative to the imported snapshot

| 类型 | 改动 | 对用户的影响 / 新用法 |
| --- | --- | --- |
| **[新增]** | `sbom` 支持 `--format spdx-json`，也接受简写 `spdx` | 可在本地导出带 PURL 的 SPDX 2.3，交给第三方漏洞扫描器；原有 `msdx1.1+json` 格式继续支持 |
| **[新增]** | `--exclude-dev`、`--direct-only` | 在两种 SBOM 输出格式中按需排除开发依赖、仅保留直接依赖，同时过滤依赖关系 |
| **[修改]** | 扩展多生态 PURL；补充 SPDX 文档元数据与告警 annotation，稳定关系输出顺序 | 包名不再混入版本；没有 PURL 映射的生态会被明确标记，避免把无法匹配误认为没有漏洞 |
| **[修复]** | SPDX 保留真实 Maven/Go 模块根及其直接依赖边，并连接传递依赖 | 消费方可区分项目直接依赖与包间传递关系，避免依赖链断开 |
| **[新增]** | `sbom` 支持 `--maven-command` | 可指定源码扫描使用的 Maven 可执行文件路径 |
| **[修复]** | SBOM 路径正确传递 `--build off`，统一本地输出参数 | 跳过受此开关控制的构建；默认导出 SPDX JSON，也可通过 `--format` 选择格式 |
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

#### English

| Type | Change | Effect / usage |
| --- | --- | --- |
| **[Added]** | `sbom --format spdx-json`, with `spdx` as a shorthand | Export local SPDX 2.3 with PURLs for external vulnerability scanners; the existing `msdx1.1+json` format remains supported |
| **[Added]** | `--exclude-dev` and `--direct-only` | Filter packages and relationships in either SBOM output format |
| **[Changed]** | More ecosystem PURLs, additional SPDX metadata, warning annotations, and stable relationship ordering | Package names no longer include their versions; missing PURL mappings are reported explicitly so an identification gap is visible |
| **[Fixed]** | Preserve real Maven/Go module roots, their direct edges and transitive relationships | Consumers can trace dependency ownership without losing module context |
| **[Added]** | `sbom --maven-command` | Select the Maven executable for source scans |
| **[Fixed]** | Honor `--build off` and unify local output options | SPDX JSON is the default; use `--format` to select another format |
| **[Fixed]** | Inspector failures are surfaced; scan strategies serialize their actual values | Local inspector failures produce stderr diagnostics and a nonzero exit code, while preserving a partial SBOM where possible; degradation warnings are included in the output |
| **[Changed]** | Local SBOM export uses unified exit codes: `0` complete, `1` partial with usable dependencies, `2` failed, and `3` completed with no recognized dependencies | Automation can distinguish complete, partial, failed, and empty results; an empty inventory does not mean “no vulnerabilities” |
| **[Fixed]** | Maven dependency identity includes type/classifier; corrected scope traversal, default local repository, and parent POM `relativePath` resolution | Reduce incorrect merges, library development dependencies, and missing runtime transitives; use `~/.m2/repository` when settings omit `localRepository` |
| **[Added]** | Active project profiles in Maven static resolution | Merge profile properties, dependencyManagement, and dependencies; handle explicit `-P`, default, JDK, OS, property, and file activation, with warnings for unresolved conditions |
| **[Fixed]** | Go `replace`, preferred `vendor/modules.txt` input, and module root/direct dependency edges | Report replacement identities/versions, use vendored module inventories, and retain direct dependency relationships in the Go SBOM |
| **[Fixed]** | Standalone npm v1/v2/v3 `package-lock.json`, workspace graphs, installation locations, and development flags | Scan without root/member `package.json` files, preserve distinct transitive versions, and report malformed lockfiles or missing required references |
| **[Fixed]** | R / renv ecosystem corrected from `spm` to `cran` | Emit `pkg:cran/...` rather than identifying R packages as Swift packages |
| **[Changed]** | Fork build/release workflow; removal of some inherited workflows and issue templates | Linux / macOS release assets are `.tar.gz`, Windows assets are `.zip`, and `SHA256SUMS` is generated; check this fork's Releases for available builds |
| **[Added]** | New `sca` Go API | Go applications can resolve local dependencies and write SPDX 2.3; repository metadata resolution may use the network |

See the [CLI](cmd/murphy/internal/scan/), [Go API](sca/sca.go), [SPDX formatter](inspector/textual_formatter.go), [Maven](module/maven/), [Go](module/go_mod/), [npm](module/npm/), and [release workflow](.github/workflows/build.yml) implementations.

### Maven 解析与配置 / Maven resolution and configuration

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

#### English

Static resolution merges installation `conf/settings.xml` with user `~/.m2/settings.xml`, with user entries dominant; `--maven-settings` replaces only the default user file. Maven arguments `-gs`/`--global-settings`, `-is`/`--install-settings` and `-s`/`--settings` select their corresponding layers, with split or equals syntax and project-relative paths. Precedence follows command order: prepended arguments, explicit user configuration, then appended arguments. Missing, unreadable or malformed files produce incomplete-coverage diagnostics while independent valid layers and local dependency facts remain usable. Replaced default files and implicit public-registry recovery are not enabled. Installation discovery uses the configured command, `MAVEN_HOME`, `M2_HOME` or PATH without launching Maven.

Native Maven semantics use explicit CLI `--maven-version` or `toolver.Maven.MavenVersion` (environment configuration `maven_version`) before project Wrapper version evidence. Wrapper metadata is read without executing/downloading it. Installed Maven and POM modelVersion do not determine semantics. Without evidence, common dependency parsing continues, while version-specific configuration is excluded with diagnostics. An explicit major conflicting with Wrapper evidence wins with a warning.

Root and Profile `subprojects` reuse the existing `modules` traversal and Profile selection policy. Automatic discovery requires evidenced Maven 4 semantics, model 4.1.0, `pom` packaging and an empty root declaration list. It discovers direct subdirectories containing `pom.xml` before adding active Profile declarations; empty `<subprojects/>` does not disable discovery.

Evidenced Maven 4 semantics can complete missing parent coordinates from a local POM. Omitted `relativePath` defaults to `../pom.xml`; explicit `<relativePath/>` disables local lookup. Provided coordinates must match, and missing/conflicting/cyclic parents retain partial facts with diagnostics. Missing versions on ordinary 4.1.0 source dependencies use a unique discovered GA module's version expression, evaluated with the referring model's properties before dependencyManagement. Explicit dependency versions remain unchanged. Duplicate modules or unavailable properties never justify guessing; Profile-only version omission is not claimed supported. Inferred versions retain resolved provenance rather than a fabricated fixed declaration; complete 4.1.0 semantics remain a coverage boundary.

Maven 4 semantics load `.mvn/settings.xml` or its `-ps`/`--project-settings` replacement, merging user > project > installation. Project proxies, credentials and local-repository paths are stripped first. Maven 3 ignores automatic project settings and diagnoses explicit unsupported project options. Effective profiles/repositories feed the existing resolver; invalid explicit files retain partial results without reverting to replaced defaults. Maven 4 top-level dependency repositories are supported without executing plugins. Full POM 4.1.0 and new artifact-type semantics remain unsupported; recognized local inputs report `mvn_model_unsupported`, rather than claiming full Maven 4 support.

Parent and imported-BOM ranges select concrete native repository versions before inheritance/import. When model resolution fails, known dependencies without resolvable versions remain unversioned components with coverage diagnostics.

An explicitly injected `http.DefaultClient.Transport` or replaced `http.DefaultTransport` takes precedence over the first active, nonempty-host settings proxy. Without one, Go environment proxy behavior is preserved. Empty proxies do not change networking. Proxy authentication and `nonProxyHosts` patterns separated by `|` with `*` wildcards are supported. Failed proxies never fall back to direct access. Encrypted server/proxy passwords are diagnosed as unsupported, never decrypted or sent as ciphertext; use plaintext or environment-based credentials. This precedence applies to native static resolution; Maven controls networking when builds are enabled.

Regular modules and dependencies do not require profiles. Static resolution conservatively enables unknown activation conditions with diagnostics; explicit disable takes precedence. Build mode retains Maven's native activation behavior.

Static Maven graphs use nearest-definition and declaration-order preferences for ordinary versions. Hard pins such as `[2]`, intervals and interval unions are intersected, selecting the highest available matching version and rebuilding descendants from its POM. Catalog lookup reuses native repositories, mirrors, credentials, proxies, release/SNAPSHOT policies and local `maven-metadata*.xml` files. Literal interval endpoints are not guessed as selected versions.

Conflicting/invalid requirements or unavailable catalogs retain an unversioned component and declaration with `mvn_version_resolution`. Discarded POM descendants and constraints are removed. Repeated selection states or a limit of 64 passes leave affected versions unresolved with a diagnostic. SPDX evidence uses `resolved` / `unresolved`, which subsequent endpoint auditing preserves. Static graph selection does not prove an actual build or JAR contents.

Repository timeouts, 404s, authentication failures and invalid POMs advance to the next independently configured repository; cancellation stops lookup. Mirrors replace matched repositories and are never bypassed automatically. To configure failover, declare primary and backup repositories with distinct IDs in an active settings profile:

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

This is a fragment inside `<settings>`. If the existing mirror matches only `central`, its mirror is tried before `central-backup`. A `mirrorOf=*` rule also replaces the backup; explicitly exclude it when intended, for example `*,!central-backup`. Credentials remain scoped to each repository ID. Complete lookup failure retains known components with incomplete-coverage diagnostics. The SDK probes Maven using each scan's current configuration without caching commands, settings, JavaHome, arguments or probe failures across scans.

```bash
# Build-based scan: custom Maven and settings; may download plugins/dependencies
murphysec sbom /path/to/java-project --format spdx-json --out java.spdx.json --maven-command /opt/apache-maven/bin/mvn --maven-settings /path/to/settings.xml

# [Added] Static resolution: explicitly activate prod and supply a property
murphysec sbom /path/to/java-project --build off --format spdx-json --out java-prod.spdx.json --maven-arg=-Pprod --maven-arg=-Denv=prod
```

### npm 锁文件与 Go vendor / npm lockfiles and Go vendor

**[修复]** 扫描入口仍接收目录。npm 目录中可以只有 `package-lock.json`，不必补造 `package.json`。

```bash
murphysec sbom /path/to/lockfile-directory --build off --out npm.spdx.json
murphysec sbom /path/to/vendored-go-project --build off --out go.spdx.json
```

npm 支持 lockfileVersion 1/2/3；v2/v3 保留 workspace、安装位置和嵌套依赖信息。Go 在存在可读取的 `vendor/modules.txt` 时优先使用其中的模块清单，并结合 `go.mod` 判断直接/间接依赖。

#### English

**[Fixed]** The scan argument remains a directory. An npm directory can contain only `package-lock.json`; there is no need to fabricate `package.json`.

```bash
murphysec sbom /path/to/lockfile-directory --build off --out npm.spdx.json
murphysec sbom /path/to/vendored-go-project --build off --out go.spdx.json
```

lockfileVersion 1/2/3 are supported; v2/v3 retain workspace, installation location, and nested dependency information. Go prefers a readable `vendor/modules.txt` inventory when present and uses `go.mod` to classify direct and indirect dependencies.

### 远程审计入口移除 / Remote audit removal

CLI 平台命令、SDK Audit/NewClient、低层 api/codehash/chunkupload 上报包、token 文件和旧远程结果模型已删除。依赖元数据下载、本地许可证与代码片段扫描保留。

#### English

Platform commands, SDK Audit/NewClient, low-level api/codehash/chunkupload packages, token files and remote result models are removed. Dependency metadata networking, local license and code-fragment inspection remain.

### 生态与 PURL / Ecosystems and PURLs

当前解析器包含 Maven、Gradle、Ivy、SBT、npm、Yarn、pnpm、Go、Python / Poetry、NuGet、Composer、Cargo、Bundler、Pub、CocoaPods、Conan、LuaRocks、Perl、rebar3、R / renv 和 ArkTS / ohpm。具体支持范围取决于输入格式及工具环境，不能将“存在解析器”视为所有项目均已验证。

**[修改]** SPDX 导出的 ecosystem → PURL type 映射如下：

| ecosystem | PURL type |
| --- | --- |
| `maven` / `npm` / `pypi` / `nuget` | 同名类型 |
| `go` / `bundler` / `pubspec` / `composer` | `golang` / `gem` / `pub` / `composer` |
| `cargo` / `conan` / `cocoapods` / `luarocks` | 同名类型 |
| `cran` / `hex` / `rebar` / `perl` / `spm` | `cran` / `hex` / `hex` / `cpan` / `swift` |

映射表中的 `spm → swift` 只是输出映射，不代表新增 Swift 项目解析器；R / renv 实际输出已修正为 `cran`。没有映射的生态（如 `ohpm`）仍可保留组件信息，但不编造 PURL，SPDX annotation 会提示匹配缺口。

#### English

Current inspectors include Maven, Gradle, Ivy, SBT, npm, Yarn, pnpm, Go, Python / Poetry, NuGet, Composer, Cargo, Bundler, Pub, CocoaPods, Conan, LuaRocks, Perl, rebar3, R / renv, and ArkTS / ohpm. Support depends on the input format and tool environment; the existence of an inspector is not a claim that all projects have been validated.

**[Changed]** SPDX ecosystem-to-PURL-type mappings:

| ecosystem | PURL type |
| --- | --- |
| `maven` / `npm` / `pypi` / `nuget` | Same name |
| `go` / `bundler` / `pubspec` / `composer` | `golang` / `gem` / `pub` / `composer` |
| `cargo` / `conan` / `cocoapods` / `luarocks` | Same name |
| `cran` / `hex` / `rebar` / `perl` / `spm` | `cran` / `hex` / `hex` / `cpan` / `swift` |

`spm → swift` is an output mapping, not a newly added Swift project inspector. R / renv now emits `cran`. Packages from unmapped ecosystems such as `ohpm` can remain in the inventory without a fabricated PURL; an SPDX annotation reports the matching gap.

### 迁移与边界 / Migration and boundaries

| 旧用法 / 场景 | 当前行为与建议 |
| --- | --- |
| `sbom DIR --out out.json` | 命令保留；**[修改]** 复用统一导出流程，可增加过滤参数；交给 OSV 时建议改用 `.spdx.json` 后缀 |
| `sbom --type ...` | 旧命令隐藏的 `--type` 参数已移除；使用 `--format` 选择格式，默认 SPDX JSON |
| 用 `--json` 请求本地 SBOM | `--json` 已随平台审计入口删除；本地导出使用 `sbom` 或 `sbom --format ...` |
| 本地扫描退出非零但仍有 SBOM 文件 | **[修改]** inspector 失败时可能保留部分结果；检查 stderr、SPDX `annotations` 或 msdx `scan_warnings_codes`，勿将文件存在视为成功 |
| 扫描诊断 | 当前 CLI 将存在诊断且有可用组件的扫描标记为部分结果；自动化仍应检查输出中的告警 |
| Maven 构建法 profile | 使用 Maven 原生激活及调用方显式参数，不再强制启用全部 Profile；静态法对未知条件保守启用并诊断，两种方式可能存在范围差异 |
| Go 静态 / vendor 图 | 可识别直接/间接类别，但不能还原全部传递边；本地目录 `replace` 保留原 require 身份/版本，不能推断本地改动内容；静态法命中 `exclude` 会告警，不重算 MVS |
| npm v1 仅锁文件输入 | 缺少原清单时，以锁内顶层项为起点，直接/传递关系不能保证完全还原 |
| 开发依赖过滤 | 依赖解析器的标记；未标记的依赖不会自动当作开发依赖，不能据此证明最终部署包组成 |

#### English

| Previous usage / scenario | Current behavior and guidance |
| --- | --- |
| `sbom DIR --out out.json` | Still supported; **[Changed]** uses the shared pipeline and accepts filters; prefer `.spdx.json` when passing output to OSV |
| `sbom --type ...` | The old hidden `--type` option has been removed; use `--format`, defaulting to SPDX JSON |
| Expecting local SBOM output from `--json` | `--json` was removed with platform audit entry points; use `sbom` or `sbom --format ...` for local export |
| Nonzero local scan exit with an existing SBOM | **[Changed]** Inspector failures may leave partial results; inspect stderr, SPDX `annotations`, or msdx `scan_warnings_codes` rather than treating file existence as success |
| Scan diagnostics | The current CLI classifies scans with warnings and usable components as partial; automation should also inspect output warnings |
| Maven build-based profiles | Maven owns activation and receives only explicit caller arguments; all profiles are no longer forced on. Static resolution conservatively enables unknown conditions with diagnostics, so the scopes can differ |
| Go static / vendor graphs | Direct/indirect classification is available, but not every transitive edge; local directory replacements retain the original require identity/version and cannot describe local edits; static `exclude` matches warn without recomputing MVS |
| npm v1 standalone lockfile | Without the manifest, top-level lock entries are the starting points; original direct/transitive relationships cannot be guaranteed |
| Development dependency filtering | Depends on inspector flags; unmarked dependencies are retained, so this cannot prove the exact contents of a deployment |

### 外部构建策略 / External build policy

`--build=off|auto|on` 与 SDK `Options.Build` 使用引擎自有 `model.BuildMode`。CLI/SDK 默认 `auto`，保留生态解析与回退策略；`off` 禁止外部依赖工具，元数据联网不受影响；`on` 优先外部工具，失败通过现有扫描警告中的 `build_requirement_unmet` 标明要求未满足，并保留已解析数据。TanSpec 显式传入 `off`。删除旧 no-build 参数和 SDK NoBuild 字段，不保留兼容别名。进程环境的禁用构建限制仍优先。本批不新增全局 offline 开关。

#### English

`--build=off|auto|on` and SDK `Options.Build` use engine-owned `model.BuildMode`. Both defaults are `auto`, preserving ecosystem resolution/fallback strategies. `off` prohibits external dependency tools without disabling metadata networking. `on` prefers tools and reports unmet requirements through existing warnings (`build_requirement_unmet`), retaining parsed data. TanSpec explicitly selects `off`. The old no-build flag and SDK NoBuild field are removed without aliases. Process-level build restrictions remain authoritative. No global offline flag is introduced in this batch.
