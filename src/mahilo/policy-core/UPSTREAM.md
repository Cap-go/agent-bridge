# Upstream Attribution: `@mahilo/policy-core`

- **Source repository**: <https://github.com/wjayesh/mahilo-2>
- **Package path**: `packages/policy-core/src/`
- **Pinned commit**: `d971a0689af6d43eeeabcc743a5be8b8e1bffeb6`
- **License**: MIT (see `LICENSE` in this directory)

Vendored verbatim so `Agent Bridge` reuses the upstream Mahilo policy resolution,
selector normalization, specificity precedence (`user > role > global`,
constrained by `group`), and LLM evaluator adapter without re-implementing it.
In `Agent Bridge`, only `structured` (explicit business rules) and `llm` (evaluated
via Cloudflare Workers AI) evaluators are exposed; `heuristic` regex evaluation
is disabled at the API boundary by the API.
