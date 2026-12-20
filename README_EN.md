# MurphySec CLI · winezer0 fork

## Local entry-point cleanup (unreleased)

The two business commands are `sbom <DIR>` for source dependencies and `envscan` for installed components.
Both accept `--format spdx-json|msdx1.1+json` and `--out <PATH>`, defaulting to SPDX.
Source output defaults to `spdx.json`; environment output defaults to stdout. Use `--out -` explicitly for stdout.
`dfscan`, `internal scanner_scan`, both `machine-id` commands and the old remote support APIs are removed without aliases. SDK Options.AccessType and remote-only ScanTask fields are also removed.
`sbom` accepts the existing Maven/Gradle selection options. `--build=off|auto|on` defaults to auto, independently of metadata networking.
The old `--sbom-format` and `--sbom-output` flags are removed.


[中文](README.md) | English | [Original upstream Chinese README](https://github.com/murphysecurity/murphysec/blob/v3/README_ZH.md) | [Original upstream English README](https://github.com/murphysecurity/murphysec/blob/v3/README.md)

This project is based on [murphysecurity/murphysec](https://github.com/murphysecurity/murphysec). This fork focuses on local dependency resolution, SPDX 2.3 SBOM export, and integration with osv-scanner, providing local resolution and export entry points.

“Current version” here means the code in [winezer0/murphysec](https://github.com/winezer0/murphysec), not a new official upstream release. Changes below are compared with this repository's imported upstream snapshot, `f1ccb33`, and marked **[Added]**, **[Changed]**, or **[Fixed]**. The archived READMEs describe the original project.

## Contents

- [Changes from the original project](#changes-from-the-original-project)
- [Installation and quick start](#installation-and-quick-start)
- [Commands and options](#commands-and-options)
- [Usage examples](#usage-examples)
- [Ecosystems and PURLs](#ecosystems-and-purls)
- [Migration and known limitations](#migration-and-known-limitations)
- [Validation and license](#validation-and-license)

## Changes from the original project

| Type | Change | Effect / usage |
| --- | --- | --- |
| **[Added]** | `sbom --format spdx-json`, with `spdx` as a shorthand | Export local SPDX 2.3 with PURLs for external vulnerability scanners; the existing `msdx1.1+json` format remains supported |
| **[Added]** | `--exclude-dev` and `--direct-only` | Filter packages and relationships in either SBOM output format |
| **[Changed]** | More ecosystem PURLs, additional SPDX metadata, warning annotations, and stable relationship ordering | Package names no longer include their versions; missing PURL mappings are reported explicitly so an identification gap is visible |
| **[Fixed]** | SPDX marks direct dependencies with `SPDXRef-DOCUMENT DEPENDS_ON` and correctly links scanned transitive dependencies | Consumers can distinguish project dependencies from package-to-package dependency edges without broken chains |
| **[Added]** | `--maven-command` on `sbom` | Select a Maven executable; both local source commands accept this option |
| **[Fixed]** | Forward `--build off` to the SBOM scan task; reject `--out` without a format | Skip supported build paths; require an explicit SBOM format to avoid accidentally selecting a platform scan |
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

## Installation and quick start

### Install this fork

Choose a suitable build from [winezer0/murphysec Releases](https://github.com/winezer0/murphysec/releases). Linux / macOS assets are `.tar.gz` archives and Windows assets are `.zip`; extract the archive before running the binary. Build from source if there is no suitable release or you need changes in the current source. The upstream installers and Releases linked in the archived READMEs do not guarantee these fork changes.

Source builds require Git and **Go 1.24.0 or later**, as specified in [go.mod](go.mod).

Linux / macOS:

```bash
git clone https://github.com/winezer0/murphysec.git
cd murphysec
go build -o murphysec .
./murphysec --version
./murphysec --help
```

Windows PowerShell:

```powershell
git clone https://github.com/winezer0/murphysec.git
Set-Location murphysec
go build -o murphysec.exe .
.\murphysec.exe --version
.\murphysec.exe --help
```

The examples below assume `murphysec` is on `PATH`; otherwise use `./murphysec` or `.\murphysec.exe`. Build-based scans need ecosystem tools such as Maven/JDK, Go, or npm. Static resolution still needs sufficient manifests, lockfiles, or cached dependencies.

### Export your first local SBOM

```bash
murphysec sbom /path/to/project --build off --out project.spdx.json
```

This command needs no token, calls no MurphySec platform API, and does not upload the project. It produces a dependency inventory; **it does not query vulnerabilities itself**. Use osv-scanner for vulnerability results.

Local export without platform API calls does not guarantee a disconnected run: package managers may run by default, and `--build off` skips supported build paths but resolution can still read caches or contact package repositories. Prepare dependency data and inspect warnings before relying on a scan in an isolated network.

## Commands and options

| Command | Purpose | MurphySec platform API / token |
| --- | --- | --- |
| `sbom <DIR>` | Export local SPDX 2.3; default output is `spdx.json` in the working directory | No / not required |
| `sbom <DIR> --format spdx-json` | Export local SPDX with additional Maven options; default output is `spdx.json` | No / not required |
| `sbom <DIR> --format msdx1.1+json` | Export the existing private format locally; default output is `spdx.json` | No / not required |
| `envscan --format spdx-json --out -` | Export installed components; default stdout | No / not required |

Common options for local export follow. Each command's `--help` is the full reference.

| Option | Commands | Meaning |
| --- | --- | --- |
| `--out <FILE>` | `sbom` | Defaults to `spdx.json`; `-` selects stdout |
| `--format <FORMAT>` | `sbom` | `spdx-json` / `spdx` / `msdx1.1+json`; defaults to spdx-json |
| `--build off` | `sbom` | Skip supported build paths; completeness depends on available dependency data |
| `--exclude-dev` **[Added]** | `sbom` | Remove dependencies marked as non-runtime, including Maven test/provided/system and npm dev |
| `--direct-only` **[Added]** | `sbom` | Keep only direct dependencies; can be combined with `--exclude-dev` |
| `--maven-command <PATH>` **[Added]** | `sbom` | Select the Maven executable |
| `--maven-settings <FILE>` | `sbom` | Select a Maven settings file |
| `--maven-arg=<ARG>` / `--maven-prepend-arg=<ARG>` | `sbom` | Append / prepend one Maven argument; repeat as needed and use `=` for values starting with `-` |
| `--no-log-file` / `--log-level debug` | Global | Disable log files / enable diagnostic logging |

Create output directories first. Existing output files are overwritten. The two dependency filters affect the exported graph; they do not exclude filesystem directories.

## Usage examples

### Local SPDX and the original format

```bash
# Default SPDX output
murphysec sbom /path/to/project --build off --out project.spdx.json

# Explicit format selection
murphysec sbom /path/to/project --build off --format spdx-json --out project.spdx.json

# Original private format: modules, scan_warnings_codes, etc.
murphysec sbom /path/to/project --build off --format msdx1.1+json --out project.msdx.json

# stdout; sbom --out - also works
murphysec sbom /path/to/project --build off --format spdx-json --out -

# Runtime direct dependencies only
murphysec sbom /path/to/project --build off --exclude-dev --direct-only --out runtime-direct.spdx.json
```

### SBOM-only exit codes

These exit codes apply to local export through `sbom` and `envscan`. Argument parsing fails nonzero; scan and output errors use the statuses below.

| Exit code | Meaning |
| --- | --- |
| `0` | Scan completed and wrote a complete SBOM with dependency components |
| `1` | Scan is incomplete, but a partial SBOM with usable dependency components was written |
| `2` | Scan failed or no usable dependency SBOM was produced |
| `3` | Scan completed normally, but no dependencies were recognized; a valid empty SBOM was still written |

Older binaries may also return `1` for broader scan errors. When supporting them, treat `1` as partial only when the fresh SBOM contains usable dependency components. An empty inventory does not prove “no vulnerabilities.”

### Integrate with a Go application

Import `github.com/winezer0/murphysec/v3/sca` in your Go project. `sca.Scan` analyzes local dependencies without calling the platform API; export its result as SPDX 2.3 with `MarshalSPDX` or `WriteSPDX`. `Path` must be an existing project directory, and `Build: model.BuildOff` skips supported build paths.
The examples assume imports for the standard `context` and `os` packages and `github.com/winezer0/murphysec/v3/sca`.

```go
func exportSPDX(ctx context.Context, projectDir string) error {
    result, err := sca.Scan(ctx, sca.Options{Path: projectDir, Build: model.BuildOff})
    if err != nil {
        return err
    }
    return result.WriteSPDX(os.Stdout)
}
```

### Maven options and profiles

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


### Standalone npm lockfiles and Go vendor projects

**[Fixed]** The scan argument remains a directory. An npm directory can contain only `package-lock.json`; there is no need to fabricate `package.json`.

```bash
murphysec sbom /path/to/lockfile-directory --build off --out npm.spdx.json
murphysec sbom /path/to/vendored-go-project --build off --out go.spdx.json
```

lockfileVersion 1/2/3 are supported; v2/v3 retain workspace, installation location, and nested dependency information. Go prefers a readable `vendor/modules.txt` inventory when present and uses `go.mod` to classify direct and indirect dependencies.

### Use with osv-scanner

MurphySec resolves dependencies and exports the SBOM; osv-scanner matches vulnerabilities. With OSV-Scanner v2 installed, use the following flow. Keep the `.spdx.json` suffix for SPDX detection; see the [official OSV SBOM documentation](https://google.github.io/osv-scanner/usage/scan-source).

```bash
murphysec sbom /path/to/project --build off --out project.spdx.json
osv-scanner scan source --lockfile project.spdx.json --format json --output-file osv-results.json
```

The second command uses online vulnerability services by default. For offline matching, prepare a local database following the [official OSV offline instructions](https://google.github.io/osv-scanner/usage/offline-mode/) and use its `--offline` mode. A generated PURL does not guarantee that a vulnerability database covers its ecosystem or version.

The repository includes parser compatibility tests and fixed offline vulnerability fixtures. See the [compatibility record](OSV_SCANNER_COMPATIBILITY.md) for coverage; it does not establish complete dependency graphs for every possible input.

### Remote audit entry points removed

Platform commands, SDK Audit/NewClient, low-level api/codehash/chunkupload packages, token files and remote result models are removed. Dependency metadata networking, local license and code-fragment inspection remain.

## Ecosystems and PURLs

Current inspectors include Maven, Gradle, Ivy, SBT, npm, Yarn, pnpm, Go, Python / Poetry, NuGet, Composer, Cargo, Bundler, Pub, CocoaPods, Conan, LuaRocks, Perl, rebar3, R / renv, and ArkTS / ohpm. Support depends on the input format and tool environment; the existence of an inspector is not a claim that all projects have been validated.

**[Changed]** SPDX ecosystem-to-PURL-type mappings:

| ecosystem | PURL type |
| --- | --- |
| `maven` / `npm` / `pypi` / `nuget` | Same name |
| `go` / `bundler` / `pubspec` / `composer` | `golang` / `gem` / `pub` / `composer` |
| `cargo` / `conan` / `cocoapods` / `luarocks` | Same name |
| `cran` / `hex` / `rebar` / `perl` / `spm` | `cran` / `hex` / `hex` / `cpan` / `swift` |

`spm → swift` is an output mapping, not a newly added Swift project inspector. R / renv now emits `cran`. Packages from unmapped ecosystems such as `ohpm` can remain in the inventory without a fabricated PURL; an SPDX annotation reports the matching gap.

## Migration and known limitations

| Previous usage / scenario | Current behavior and guidance |
| --- | --- |
| `sbom DIR --out out.json` | Still supported; **[Changed]** uses the shared pipeline and accepts filters; prefer `.spdx.json` when passing output to OSV |
| `sbom --type ...` | The old hidden `--type` option has been removed; use `--format`, defaulting to SPDX JSON |
| Expecting local SBOM output from `--json` | `--json` was removed with platform audit entry points; use `sbom` or `sbom --format ...` for local export |
| Nonzero local scan exit with an existing SBOM | **[Changed]** Inspector failures may leave partial results; inspect stderr, SPDX `annotations`, or msdx `scan_warnings_codes` rather than treating file existence as success |
| Exit code 0 after degraded resolution | Warnings such as `mvn_not_found`, `mvn_failed`, or `mvn_profile_activation_unknown` may still exist; automation should inspect output warnings too |
| Maven build-based profiles | Maven owns activation and receives only explicit caller arguments; all profiles are no longer forced on. Static resolution conservatively enables unknown conditions with diagnostics, so the scopes can differ |
| Go static / vendor graphs | Direct/indirect classification is available, but not every transitive edge; local directory replacements retain the original require identity/version and cannot describe local edits; static `exclude` matches warn without recomputing MVS |
| npm v1 standalone lockfile | Without the manifest, top-level lock entries are the starting points; original direct/transitive relationships cannot be guaranteed |
| Development dependency filtering | Depends on inspector flags; unmarked dependencies are retained, so this cannot prove the exact contents of a deployment |

## Validation and license

Regression tests cover Maven profiles, Go replace/vendor, npm lockfiles/graphs, SPDX formatting, and warnings. Run the regular suite with:

```bash
go test ./...
```

OSV integration tests additionally require `OSV_SCANNER`; they are skipped when unset. See [OSV_SCANNER_COMPATIBILITY.md](OSV_SCANNER_COMPATIBILITY.md) for commands, verified inputs, and the distinction between online tests and offline fixtures.

Licensed under the [Apache License 2.0](LICENSE), retaining the original project's copyright and license notices.

## External build policy

`--build=off|auto|on` and SDK `Options.Build` use engine-owned `model.BuildMode`. Both defaults are `auto`, preserving ecosystem resolution/fallback strategies. `off` prohibits external dependency tools without disabling metadata networking. `on` prefers tools and reports unmet requirements through existing warnings (`build_requirement_unmet`), retaining parsed data. TanSpec explicitly selects `off`. The old no-build flag and SDK NoBuild field are removed without aliases. Process-level build restrictions remain authoritative. No global offline flag is introduced in this batch.
