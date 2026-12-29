# Skills

A collection of reusable AI coding-agent skills.

## Available Skills

### [`route-security-audit`](route-security-audit/SKILL.md)

A focused, read-only security audit skill for **web routes, API routes, and HTTP middleware**.

Adapted from the highest-signal mechanics of Cloudflare's [`security-audit-skill`](https://github.com/cloudflare/security-audit-skill), distilled into a fast 4-step workflow:

1. **Scope & Surface Discovery** — locates route files, middleware stacks, policies/guards, request validators, and HTTP/auth configuration.
2. **Entry-Point Control Matrix & Outlier Detection** — groups routes by peer kind, maps 8 core controls (`authentication`, `authorization`, `tenant_scope`, `csrf_origin`, `rate_limit`, `input_bounds`, `replay`, `state_guard`), and flags peer outliers and router/middleware parsing mismatches.
3. **Focused Two-Pass Hunt** — traces untrusted inputs to sinks and verifies expected vs. missing/bypassed controls.
4. **Independent Adversarial Second Check** — a fresh subagent tries to disprove every candidate before it enters the report, separating `confirmed`, `primitive`, `needs_validation`, and `refuted` items.

Includes:
- [route-security-audit/SKILL.md](route-security-audit/SKILL.md) — core workflow, rules, severity calibration, and report format
- [route-security-audit/references/http-auth-classes.md](route-security-audit/references/http-auth-classes.md) — HTTP, routing, middleware, auth/authz, CSRF/CORS, and webhook attack classes
- [route-security-audit/references/laravel.md](route-security-audit/references/laravel.md) — Laravel-specific route, middleware, guard, policy, and config defaults

## Installation

Copy (or symlink) any skill directory into your coding agent's skills folder:

| Agent / Harness | Skills directory |
|-----------------|------------------|
| Codex | `~/.codex/skills/` |
| Shared agents dir | `~/.agents/skills/` |
| Claude Code | `~/.claude/skills/` |
| OpenCode | `~/.config/opencode/skills/` |
| Antigravity (`agy`) | `~/.gemini/config/skills/` |

Example (Codex):

```bash
cp -r route-security-audit ~/.codex/skills/route-security-audit
```

Then start a new session and run `/skills` (or invoke `$route-security-audit` in Codex).
