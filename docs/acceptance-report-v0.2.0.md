# DevEnv Doctor v0.2.0 — final validation and acceptance evidence

Date: 2026-12-24 (Asia/Shanghai)

- Repository: `D:\Projects\DevEnvDoctor-v0.2.0`
- Branch: `feature/v0.2.0-ai-coding-doctor`
- Baseline: `fe1f194fdec7248b62ce461566bda07486ce7b4a` (v0.1.1 tag peeled commit)
- Implementation commit: `e3181bde962d678a4e1eff9f99d6d88ccfa5163f`
- Release tag commit: `cf19a43fe7e9a85ee3870acc0a3d585bf0695e08` (annotated tag `v0.2.0`, tag object `727f959e42169decf6034f80bf4771fe68157198`)
- Main has post-release documentation verification commits after the tag; the release assets and tag are immutable.
- Release staging: `D:\Projects\DevEnvDoctor-v0.2.0-release-20261224`
- Release: https://github.com/KaizaKi08/DevEnvDoctor/releases/tag/v0.2.0
- Package: `DevEnvDoctor-v0.2.0-windows-x64.zip`
  - SHA-256: `c3ed9353c983f45a531688ec86171a4105bd27929726ba39ecb23f8fb646bd69`
  - Size: 54,843,996 bytes
  - Files: 690
- Companion source: `DevEnvDoctor-v0.2.0-third-party-sources.zip`
  - SHA-256: `d212f6afe35e3371c8ae83b29301baefdaf02c39c290bf43acb0f8dcce92c509`
  - Size: 173,966,706 bytes
- Release notes: `RELEASE-NOTES.md`
  - SHA-256: `708bd530073a777cf512a9c4c9197acc653b3c228a8388cbfae36ca295b3ba6e`
- Release type: GitHub Pre-release (public beta), not the Latest stable release.

```text
NATIVE_INTEGRATION=PASS (filtered administrator token; 14 native tests passed; not a true standard-user account)
STANDARD_USER=NOT_VERIFIED
CLEAN_WINDOWS=NOT_VERIFIED
SECURITY_REGRESSION=PASS
PRIVACY_VALIDATION=PASS
LICENSE_COMPLIANCE=PASS
PACKAGE_INTEGRITY=PASS
GITHUB_RELEASE=PASS
RELEASE_TYPE=PRERELEASE
REMOTE_SHA256=PASS
RELEASE_URL=https://github.com/KaizaKi08/DevEnvDoctor/releases/tag/v0.2.0
GITHUB_TOPICS=PASS
PROJECT_STATUS=COMPLETED
REMAINING_BLOCKERS=True standard-user and clean Windows guest validation remain NOT_VERIFIED; this is a GitHub Pre-release, not the Latest stable release; MCP diagnostics are static only; diagnostic rule text is mainly English; no automatic system repair; A+C TOCTOU residual risk remains accepted.
```

## GitHub publication verification

- Tag `v0.2.0` points to release commit `cf19a43fe7e9a85ee3870acc0a3d585bf0695e08`; the release is public and marked `prerelease=true` / `draft=false`.
- The Latest release remains `v0.1.1`; v0.2.0 is not the Latest stable release.
- Remote assets were downloaded and SHA-256 verified against the local release:
  - `DevEnvDoctor-v0.2.0-windows-x64.zip`: `c3ed9353c983f45a531688ec86171a4105bd27929726ba39ecb23f8fb646bd69`
  - `DevEnvDoctor-v0.2.0-third-party-sources.zip`: `d212f6afe35e3371c8ae83b29301baefdaf02c39c290bf43acb0f8dcce92c509`
  - `SHA256SUMS.txt`: `de8db522aa3a9e1ed8db857ad95db9e7355f35404cba360556d12554c6f53c8c`
- Repository description and topics were updated. The GitHub README contains the public-beta disclosure and the v0.2.0 release link.

## Validation performed

- Inherited, unchanged passing results: 1854 unit tests passed, 4 skipped; Ruff check and format passed; Windows x64 PyInstaller build passed.
- Native Windows IPC/Job integration tests were run under a medium-integrity, filtered administrator token (TokenElevation=0, administrator SID deny-only): 14 passed. This is a filtered administrator token, not a true standard-user account.
- Targeted MCP/project-path/IPC/privacy tests were run under the same filtered token: 281 passed, 1 skipped. The skip is an explicit opt-in IPC integration test; the separate native integration run above covers the opted-in suite.
- Synthetic MCP fault and privacy checks include command-not-executed markers and blocked network entry points. The targeted tests passed.
- A UNC-targeted check with synthetic Codex configuration and a UNC project root reported `MCP_COMMAND_PATH_UNSAFE` and `MCP_CWD_UNSAFE`, made zero Python network calls, and did not execute the configured command.
- The definitive package was extracted and run under the filtered token: normal scan completed with 19 diagnostics; cancellation reported "扫描已取消" and confirmed process/resource cleanup; the application exited; zero DevEnvDoctor/Worker processes remained.
- Package integrity: 690 files; internal SHA-256 list 690/690 matched; license manifest 690/690 rows matched; no `0.1.1` strings in the manifest.
- Source archive: 116 entries; contains `source-materials/openssl-3.0.18.tar.gz` with SHA-256 `d80c34f5cf902dccf1f1b5df5ebb86d0392e37049e5d73df1b3abae72e4ffe8b`, matching the official OpenSSL checksum. The archive retains the v0.1.1 Qt/PySide/Shiboken, Mesa/LLVM and pydantic-core source payload and adds the OpenSSL source.
- OpenSSL license: `licenses/OpenSSL/LICENSE.txt` (Apache-2.0), manifest rows for both `-x64` and existing OpenSSL DLLs, and an `EMBEDDED_COMPONENTS.csv` OpenSSL row are present.
- The v0.2.0 source archive justification: reuse of the v0.1.1 payload is reasonable for the unchanged Qt/PySide/Shiboken, Mesa/LLVM and pydantic-core components; the new OpenSSL runtime DLLs are covered by the added official OpenSSL 3.0.18 source and Apache-2.0 license text. CPython 3.13.9 remains documented through its official binary correspondence and aggregate license/notices.

## Explicitly not verified

True standard-user validation and clean Windows guest validation were not completed for v0.2.0. They remain `NOT_VERIFIED`. The v0.1.1 clean-guest validation does not establish v0.2.0 behavior. The filtered administrator token and current Windows host are not substitutes for a genuine standard-user account or a clean Windows guest.

The existing Windows Job/IPC integration fixture deliberately rejects elevated tokens; the filtered token above satisfies its non-elevated check but is not a standard user. No account, system security policy, VM, or test environment was created or modified for this acceptance.

## Scope and safety notes

- MCP checks are static; no server startup, configured-command execution, npx/uvx install, or remote connectivity check is performed.
- Diagnostic rule text is mainly English; core window labels are Chinese/English.
- No automatic system repair is implemented.
- The accepted A+C TOCTOU residual-risk policy from v0.1.1 is unchanged.
- Publication is a GitHub Pre-release with these limitations disclosed; promotion to a Latest stable release requires true standard-user and clean Windows guest validation.
