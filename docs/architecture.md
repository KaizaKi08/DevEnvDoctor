# Architecture

The planned application separates the PySide6 GUI, diagnostic orchestration and rules, read-only collectors, privacy filtering, and JSON/HTML report exporters.

```text
GUI -> scan runner -> rules -> read-only collectors
                       |
                       +-> privacy policy/redaction -> JSON or HTML exporter
```

Collectors provide bounded inputs to rules. The command collector looks up a fixed tool allowlist and runs only fixed version arguments with a timeout and `shell=False`; Codex is lookup-only, and Windows batch launchers are not executed. The PATH collector accepts a supplied PATH value for deterministic tests or reads only the current process PATH. It returns `DiagnosticResult` values without including raw PATH entries. UNC and remote-drive paths are not checked for existence.

The report renderers share an explicit payload builder that exports only the
reviewed schema and applies text redaction before serialization. JSON uses the
standard encoder. HTML inserts escaped values only into text nodes in a bundled
static template with fixed inline CSS, no script, and no remote resources. Both
renderers return strings; they do not write files.

The data models, privacy redaction helpers, command lookup/version probe, PATH
diagnostics, and JSON/HTML rendering are implemented. GUI, full scan
orchestration, Codex configuration audit, and user-selected report file export
remain pending.

