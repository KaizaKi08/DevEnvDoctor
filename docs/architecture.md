# Architecture

The application separates the PySide6 GUI, supervised scan control, diagnostic orchestration and rules, read-only collectors, privacy filtering, and report exporters.

```text
PySide6 GUI -> ScanWorker/QThread -> supervised scan (parent)
                                      |
                                      +-> isolated Worker process + Windows Job
                                      |      |
                                      |      +-> read-only collectors -> rules
                                      |      +-> bounded IPC candidate
                                      |
                                      +-> cleanup evidence + report validation
                                      |
                                      +-> GUI rendering / privacy redaction
```

## Scan lifecycle

The GUI starts one supervised scan at a time. The parent captures the diagnostic PATH (or receives the environment-probe mode), starts the Worker in an owned Windows Job, and exchanges bounded READY/START/STOP/RESULT_CANDIDATE frames. Cancellation, timeout, close-while-running, process-exit, Job emptiness, and IPC/helper cleanup remain separate evidence. Report data is accepted only after parent-side validation. If cleanup cannot be confirmed, the GUI blocks further scans and automatic closing.

The v0.2.0 START message can also carry one validated project-root path. It is optional, bounded, and local drive-absolute. The Worker validates it again; project configuration is read only from the exact selected directory.

## Collectors and rules

- The command collector looks up a fixed allowlist and runs only fixed version arguments with a timeout and `shell=False`. Discovery is separate from version verification. Untrusted executables and batch launchers remain lookup-only.
- The PATH collector accepts a supplied PATH value for deterministic tests or reads only the current process PATH.
- The Codex configuration collector provides a metadata-only safety check for the default config path.
- The MCP collector reads a fixed set of Codex/Claude configuration files through a reviewed local-file reader, extracts allowlisted fields, and returns deterministic findings. It never executes configured commands, starts servers, or contacts remote URLs.
- Rules produce `DiagnosticResult` values with category, confidence, evidence, possible causes, impact, repair steps, and optionally an allowlisted documentation link.

## Report boundary

The JSON/HTML payload builder exports only the reviewed schema and applies shared redaction before serialization. JSON uses the standard encoder. HTML inserts escaped values only into text nodes in a bundled static template with fixed inline CSS, no script, and no remote resources. Both renderers return strings; they do not write files. Export file writing remains behind an independent approval gate and is disabled by default.

The scan protocol and report boundary validate lengths, field names, rule allowlists, category/confidence values, documentation URL allowlists, and static evidence formats. The v0.2.0 additions keep those boundaries explicit; raw configuration is not serialized.
