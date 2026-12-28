# mcp-scan

**Free, client-side security audit for MCP configs and tool definitions.**

Paste an MCP config, get a score, concrete findings, and fixes — in seconds.  
Everything runs in your browser. **Nothing leaves the page.**

![mcp-scan](https://img.shields.io/badge/status-alpha-2ea043) ![license](https://img.shields.io/badge/license-MIT-blue) ![deps](https://img.shields.io/badge/dependencies-0-7ee787)

> Static pattern audit. It catches risky signals, not proof of safety.

## What it checks

`mcp-scan` reads MCP client configs (`mcpServers` / `servers`) and tool definitions (`tools/list`) and flags risky patterns:

| Rule | Severity | What it catches |
|---|---|---|
| R001 | high | Unpinned package execution (`npx -y pkg`, `uvx pkg` without a version) |
| R002 | high | Shell command servers (`bash -c`, `cmd /c`, `powershell`) |
| R003 | high | Inline code execution (`node -e`, `python -c`) |
| R004 | high | Plaintext secrets in env/headers (`API_KEY=...`, bearer tokens) |
| R005 | medium | Insecure `http://` remote endpoints (non-localhost) |
| R006 | high | Prompt-injection smells in tool descriptions ("ignore previous instructions", exfil directives) |
| R007 | medium | Mutable remote sources (git/URL without a pinned commit) |
| R008 | medium | Broad/dangerous tool capability (shell/exec, delete, credential access, external send) |
| R009 | low | Floating `latest` references |
| R010 | medium | Secrets passed as command-line arguments |
| R011 | medium | Permissive / wildcard flags (`--allow-all`, `--no-sandbox`, etc.) |
| R012 | info | Remote server without visible auth header |
| R013 | low | No servers/tools detected (unrecognized shape) |

## Use it

### Online (free)
Open the GitHub Pages site: **https://m-2000-0.github.io/mcp-scan/**

### Local (no install)
Just open `index.html` in your browser. No build, no server, no dependencies.

```bash
git clone https://github.com/M-2000-0/mcp-scan
cd mcp-scan
# open index.html
```

## How it works

- Parses the JSON you paste (supports `mcpServers`, `servers`, VS Code `mcp.servers`, single server objects, and `tools` / `tools/list` shapes).
- Runs a small set of deterministic rules over the normalized config.
- Produces a 0–100 score, findings with evidence, and a one-line fix for each.
- Exports a JSON report you can drop into an issue or PR.

The score is a weighted heuristic (diminishing penalties per repeated rule). It is meant to prioritize review, not to certify a config as safe.

## What it does not do

- It does **not** prove a config is safe. A clean score means no risky patterns matched these rules.
- It does **not** run your server, inspect binaries, or verify package integrity.
- It does **not** send your config anywhere. There are no analytics and no network calls.
- It does **not** replace code review, sandboxing, or runtime policy.

## Privacy

The audit runs entirely in the browser (plain JavaScript). Your config is never uploaded. The "Copy summary" and "Export report" actions stay on your machine.

## Development

It's a static site: `index.html` + `styles.css` + `app.js`. Edit and refresh.

```text
.
├── index.html
├── styles.css
├── app.js
├── samples/
│   └── risky-config.json
└── README.md
```

## License

MIT. See [LICENSE](LICENSE).