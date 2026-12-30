# mcp-scan

**Free, client-side security audit for MCP configs and tool definitions.**

## Scope & invariant
Static, browser-only pattern audit for MCP config/tool-definition JSON. Core invariant: analysis runs locally in the browser over pasted input and reports rule matches (score + findings + suggested fixes); it does **not** prove a config is safe.

## Assumes / Guarantees / Non-Goals
| | |
|---|---|
| **Assumes** | Input is JSON-like MCP config/tool data (supports shapes such as `mcpServers`, `servers`, VS Code `mcp.servers`, single server objects, and `tools`/`tools/list`). User reviews findings manually. |
| **Guarantees** | Deterministic rule-based scan in client-side JS (no build, no backend). Produces score/grade, findings with evidence, and export/copy actions. Rule set in `app.js` includes R001-R013 (13 rules) covering unpinned execution, shell/inline exec, plaintext secrets, insecure HTTP, prompt-injection smells in descriptions, mutable remote sources, broad tool capability, floating `latest`, secrets-in-args, permissive flags, remote-no-auth, and unrecognized shape. |
| **Non-goals** | No proof of safety. No sandbox/runtime execution of servers. No package integrity verification. No network/config exfiltration by the app (no `fetch`/XHR/beacon calls found in `app.js`). No replacement for code review, sandboxing, or runtime policy. |

## Verification & how to reproduce
No automated test suite or CI workflow is present in this repo.

Manual/local verification:
```bash
# open the static site locally
# (Windows) double-click index.html, or serve the folder:
python -m http.server 8000
# then open http://localhost:8000
```

Evidence checked in this pass: `index.html`, `app.js`, `styles.css`, `samples/risky-config.json`, `LICENSE`, `README.md`. Rule count verified by scanning `app.js` for `R0xx` rule IDs (13).

## Known failure modes & what still breaks
- Static pattern matching only: false positives and false negatives are expected.
- Unrecognized config shapes may produce limited/no findings (R013).
- Score is a heuristic (weighted/diminishing penalties), not a security certification.
- Browser-only UI means no CLI/CI integration in this repo.

## Status & license
- **Status:** Alpha/static prototype (GitHub Pages demo).
- **License:** MIT (`LICENSE`).
- **Proof:** [source](https://github.com/M-2000-0/mcp-scan) · [live demo](https://m-2000-0.github.io/mcp-scan/) · [sample](https://github.com/M-2000-0/mcp-scan/blob/main/samples/risky-config.json)
