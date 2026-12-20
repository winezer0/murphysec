# MurphySec

[中文](README.md) | English | [Change log](changlog.md)

A local dependency resolver based on [murphysecurity/murphysec](https://github.com/murphysecurity/murphysec), with a CLI and Go SDK. It exports SPDX 2.3 SBOMs containing PURLs and dependency relationships. No platform token or remote vulnerability audit API is required; other scanners can consume the SBOM for vulnerability matching.

## Features

- Parse source manifests, lockfiles and transitive dependencies, preserving modules, relationships and diagnostics.
- Support Maven, Gradle, npm, Yarn, pnpm, Go, Python, NuGet, Composer, Cargo and other ecosystems.
- Export SPDX JSON or `msdx1.1+json`, with development and direct-dependency filters.
- Collect installed components through `envscan`.

## Installation

Download a platform artifact from this repository's [Releases](https://github.com/winezer0/murphysec/releases), or build from source with Go 1.24.0 or later:

```bash
git clone https://github.com/winezer0/murphysec.git
cd murphysec
go build -o murphysec .
./murphysec --help
```

On Windows, build with `go build -o murphysec.exe .` and run `.\murphysec.exe`. Main may contain changes absent from published binaries. See [go.mod](go.mod) for build requirements.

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

`sbom` accepts a project directory and defaults to `spdx.json` in the working directory; `envscan` defaults to stdout. Output directories must exist. Existing files are overwritten.

| Common option | Meaning |
| --- | --- |
| `--format spdx-json\|msdx1.1+json` | Output format; defaults to SPDX JSON, also accepts `spdx` |
| `--out <PATH>` | Output file; `-` selects stdout |
| `--exclude-dev` | Filter inspector-marked development dependencies; Maven test is excluded, provided/system are retained |
| `--direct-only` | Keep direct dependencies and filter their relationships accordingly |
| `--build off\|auto\|on` | External-tool policy for source scans; defaults to `auto` |
| `--maven-settings <FILE>` | Select a user settings file |
| `--maven-version <VERSION>` | Select native Maven semantics, such as `3` or `4` |
| `--maven-command <PATH>` | Select the Maven executable |
| `--maven-arg=<ARG>` | Append a repeatable Maven argument; use `--maven-prepend-arg` to prepend |

`--build` applies only to `sbom`: `off` prohibits external dependency tools, `auto` uses ecosystem-specific resolution and fallback strategies, and `on` prefers tools while diagnosing unmet requirements. Build policy does not control network access; static resolution may still contact dependency repositories.

Maven example:

```bash
murphysec sbom /path/to/java-project --build off --maven-settings /path/to/settings.xml --maven-arg=-Pprod --maven-arg=-Denv=prod --out java.spdx.json
```

See `murphysec sbom --help` and `murphysec envscan --help` for the full option lists and module-selection options.

## Go SDK

Import `github.com/winezer0/murphysec/v3/sca` and call `sca.Scan` with an existing project directory. This example preserves usable partial results and returns scanning or export errors:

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

The SDK also defaults to `auto`. Callers should inspect `Result.Warnings`; diagnostics are included in SPDX annotations. See [toolver](toolver/) for configuration and [sca](sca/) for the public API.

## Results and limitations

| CLI exit code | Meaning |
| --- | --- |
| `0` | Completed with a complete SBOM containing dependency components |
| `1` | Usable components exist, but errors or diagnostics make the result partial |
| `2` | Scan or output failure; no usable result |
| `3` | Completed without recognized dependencies; a valid empty SBOM is still written |

Missing POMs, caches or repository access can limit transitive resolution. Maven 4 semantics require an explicit version or project Wrapper evidence, rather than a guess based on the installed Maven. Complete 4.1.0 models remain unsupported. Unresolved versions and unsupported features retain known facts with diagnostics.

Dependency resolution and filtering do not prove actual build or JAR contents. An empty inventory does not mean there are no vulnerabilities. See the [detailed change log](changlog.md) for Maven configuration, migration and parser boundaries, and the [OSV compatibility record](osv-scanner%20%E5%85%BC%E5%AE%B9%E6%80%A7%E8%AE%B0%E5%BD%95.md) for external scanner integration.

## Development and license

```bash
go test ./module/maven ./inspector ./sca ./cmd/murphy/internal/scan ./toolver
```

OSV integration tests additionally require `OSV_SCANNER`; see the compatibility record for environment requirements. Engineering decisions and acceptance boundaries are recorded in [implementation-notes.md](implementation-notes.md).

Licensed under the [Apache License 2.0](LICENSE), retaining the original project's copyright and license notices.


### Maven repository network diagnostics

Maven POM and metadata requests share a 30-second budget, including retry waits; shorter caller deadlines take precedence. TLS/connection timeouts, interrupted or truncated responses, and HTTP 408/429/502/503/504 receive at most one retry, waiting at least 250ms and respecting Retry-After. Certificate failures, authentication failures, 404, invalid documents and oversized responses are not retried. Cancellation stops waits and further requests. Configured repository and mirror routing remains authoritative. Debug logs report connection wait, DNS, TCP, TLS, first-byte, read and total durations without endpoint user information, queries or fragments.
