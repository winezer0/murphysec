# MurphySec

[中文](README.md) | English | [Full change log](CHANGELOG.md)

MurphySec is a local dependency resolver and SBOM tool with a CLI and Go SDK. It exports SPDX 2.3 inventories with PURLs and dependency relationships. It does not require a platform token or call a remote vulnerability audit API; dependency resolution may still access repositories for metadata, according to the resolver and Maven settings.

## Features

- Parse project manifests, lockfiles and transitive dependencies, preserving project modules, relationships and coverage diagnostics.
- Support Maven, Gradle, Ivy, SBT, npm, Yarn, pnpm, Go, Python/Poetry, NuGet, Composer, Cargo, Bundler, Pub, CocoaPods, Conan, LuaRocks, Perl, rebar3, R/renv and ArkTS/ohpm. Results depend on the input files and available tools and metadata.
- Export SPDX 2.3 JSON with PURLs when an ecosystem mapping is available, or MurphySec `msdx1.1+json`, with development and transitive-dependency filters.
- Collect installed components through `envscan`, optionally including running processes.

## Installation

Download a platform artifact from this repository's [Releases](https://github.com/winezer0/murphysec/releases), or build from source with Go 1.25.5 or later:

```bash
git clone https://github.com/winezer0/murphysec.git
cd murphysec
go build -o murphysec .
./murphysec --help
```

On Windows PowerShell:

```powershell
go build -o murphysec.exe .
.\murphysec.exe --help
```

Main may contain changes absent from published binaries. See [go.mod](go.mod) for the required Go version.

## CLI usage

```bash
# Export source dependencies without running external build tools
murphysec sbom /path/to/project --build off --out project.spdx.json

# Write the SBOM to stdout
murphysec sbom /path/to/project --build off --out -

# Keep direct dependencies not marked as development-only
murphysec sbom /path/to/project --build off --exclude-dev --direct-only --out direct.spdx.json

# Export installed environment components
murphysec envscan --out environment.spdx.json
```

`sbom` accepts a project directory; `envscan` takes no positional arguments. The output directory must exist, and existing files are overwritten.

| Common option | Meaning |
| --- | --- |
| `--format spdx-json\|msdx1.1+json` | Output format; defaults to SPDX JSON, also accepts `spdx` |
| `--out <PATH>` | Output file; `-` selects stdout |
| `--exclude-dev` | Filter inspector-marked development dependencies; Maven test is excluded, provided/system are retained |
| `--direct-only` | Keep direct dependencies and filter their relationships accordingly |
| `--build off\|auto\|on` | External-tool policy for source scans; defaults to `auto` |
| `--maven-module-name <NAME>` | Keep selected Maven modules; repeatable |
| `--gradle-project-name <NAME>` | Keep selected Gradle projects; repeatable |
| `--maven-settings <FILE>` | Select a user settings file |
| `--maven-audit-public-fallback` | Explicit public release metadata fallback after native audit routes fail; disabled by default |
| `--maven-version <VERSION>` | Select native Maven semantics, such as `3` or `4` |
| `--maven-command <PATH>` | Select the Maven executable |
| `--maven-arg=<ARG>` | Append a repeatable Maven argument; use `--maven-prepend-arg` to prepend |

`--build` applies only to `sbom`: `off` prohibits external dependency tools, `auto` uses ecosystem-specific resolution and fallback strategies, and `on` prefers tools while diagnosing unmet requirements. It is not an offline switch; static resolution may still contact dependency repositories.

Maven dependency-graph builds use shared process ownership to clean up managed build groups on cancellation, timeout or host-process exit. `COMMAND_TIMEOUT` bounds output inactivity, including startup silence, and defaults to 25 seconds; nonpositive values disable this limit. `MVN_COMMAND_TIMEOUT` independently bounds total execution in seconds and adds no total limit by default. An SDK caller's context deadline always applies.

Maven example:

```bash
murphysec sbom /path/to/java-project --build off --maven-settings /path/to/settings.xml --maven-arg=-Pprod --maven-arg=-Denv=prod --out java.spdx.json
```

See `murphysec sbom --help` and `murphysec envscan --help` for the full option lists and module-selection options.

`sbom` defaults to SPDX JSON at `spdx.json` in the working directory; `envscan` defaults to stdout. Use `--out -` to select stdout explicitly. The output directory must exist, and an existing file is overwritten. `spdx-json` (also accepts `spdx`) writes SPDX 2.3; it includes PURLs where an ecosystem mapping exists and reports missing mappings as diagnostics. `msdx1.1+json` is MurphySec's format with scan diagnostics but without SPDX PURLs.

Maven audits retain DNS/dial failures for one scan and retry fresh in the next scan. Enable public fallback with `sca.Options.Maven.AuditPublicFallback` in the SDK or the CLI flag above. Fallback does not forward native credentials, expand successful native version catalogs, or add public release sources for snapshots. Unresolved private dependencies remain with incomplete-coverage diagnostics.

## Go SDK

Import `github.com/winezer0/murphysec/v4/sca` and call `sca.Scan` with an existing project directory. This example preserves usable partial results and returns scanning or export errors:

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

The SDK also defaults to `auto`. Callers should inspect `Result.Warnings`; diagnostics are included in SPDX annotations. See [toolver](toolver/) for configuration and [sca](sca/) for the public API.

Set `sca.Options.Proxy` to a `*proxy.Policy` from `github.com/winezer0/processkit/proxy` to route built-in HTTP requests independently for each scan. Supported effective modes are `ModeCustom`, `ModeSystem` and `ModeDirect`; callers must resolve inheritance first. Nil preserves native environment and Maven settings behavior. An explicit task route overrides Maven settings proxies, while offline restrictions still take priority. Each scan owns and cleans up cloned HTTP transports, preserving client TLS, timeout and redirect settings without changing process globals. External build tools retain their own network settings.

## Results and limitations

| CLI exit code | Meaning |
| --- | --- |
| `0` | Completed with a complete SBOM containing dependency components |
| `1` | Usable components exist, but errors or diagnostics make the result partial |
| `2` | Scan or output failure; no usable result |
| `3` | Completed without recognized dependencies; a valid empty SBOM is still written |

Missing POMs, caches or repository access can limit transitive resolution; known dependency facts are retained where possible and partial results are reported through exit codes and output diagnostics. Maven 4 semantics require an explicit version or project Wrapper evidence, rather than a guess based on the installed Maven. Complete 4.1.0 models remain unsupported. A resolved version means the static dependency graph selected it; it does not prove a build or inspect JAR contents.

An empty SBOM does not mean there are no vulnerabilities. See the [full change log](CHANGELOG.md) for Maven configuration, parser boundaries and migration notes, and the [OSV compatibility record](osv-scanner%20%E5%85%BC%E5%AE%B9%E6%80%A7%E8%AE%B0%E5%BD%95.md) for external scanner integration.

## Development and license

```bash
go test ./module/maven ./inspector ./sca ./cmd/murphy/internal/scan ./toolver
```

OSV integration tests additionally require `OSV_SCANNER`; see the compatibility record for environment requirements. Engineering decisions and acceptance boundaries are recorded in [implementation-notes.md](implementation-notes.md).

Licensed under the [Apache License 2.0](LICENSE), retaining the original project's copyright and license notices.
