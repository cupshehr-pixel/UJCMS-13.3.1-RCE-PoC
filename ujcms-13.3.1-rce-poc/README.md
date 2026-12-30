# UJCMS 13.3.1 — Site-level Static Page Path Validation Bypass → Error Page Template Injection → FreeMarker Sandbox Escape RCE

Proof-of-concept and vulnerability report for a remote code execution vulnerability in **Dromara UJCMS 13.3.1**.

| | |
|---|---|
| Vendor | Dromara |
| Product | UJCMS |
| Affected version | 13.3.1 (13.3.0 has the same code path) |
| Vulnerability class | CWE-1336 (Template Injection / SSTI), precondition CWE-22 / CWE-73 |
| CVSS 3.1 | `AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H` = **7.2 (High)** |
| Status | Reported 2026-12-30 (CVE pending) |

## Summary

A deep-dive source-code audit of UJCMS 13.3.1 found a remote code execution chain made of three defects:

1. **Site-level static page path has no StaticPathGuard validation.** `Site.Html.channel` / `Site.Html.article` (saved via `PUT /api/backend/core/site-settings/html`, permission `siteSettings:html:update`) only carry `@Pattern("^(?!.*\\.\\.)[\\w-{}/]*$")`. The `StaticPathGuard` reserved-directory check exists but is only called for per-channel / per-article static paths (`ChannelService:285/408`, `ArticleService:242/765`); `SiteService.updateHtml` never calls it. An authenticated console user can point the channel static path to a theme template file (`/themes/1/default/templates/index`) or to the 500 error view (`/themes/error/{channel_slug}`).
2. **Default theme JSON-LD breadcrumb prints channel names unescaped.** `channel.html` → `snippets/jsonld.html` `breadcrumbJsonLd` prints every `channel.paths` name via `${c.name?json_string}` inside `[#noescape]` (`?json_string` does not escape `[ ] $ { } = '`). The 50-character `Channel.name` limit is bypassed with a 26-level channel chain: one <=50-char FreeMarker fragment per channel name; the rendered channel page becomes an executable `/themes/error/500.html` error page template.
3. **Error dispatch request attribute → FreeMarker sandbox escape.** An anonymous `GET /` on the poisoned template raises a `TemplateException` (`${noSuchVar}`); the Tomcat ERROR dispatch request attribute `jakarta.servlet.error.exception` is reachable via `HardenedFreeMarkerView.RequestScopesHashModel.get()`'s fallback to `request.getAttribute(key)` (`.data_model[...]`). `SecureMemberAccessPolicy` does not block the FreeMarker classes `TemplateException/Environment/Configuration/BeansWrapper/TemplateClassResolver`; the chain reaches `TemplateClassResolver.UNRESTRICTED_RESOLVER → setNewBuiltinClassResolver → freemarker.template.utility.Execute → Runtime.exec`.

Result: command execution as the UJCMS process account (`id` → `uid=0(root) gid=0(root) groups=0(root)` in the tested deployment). No `webFileTemplate:update` (template editing) permission is needed.

## Prerequisites

- An authenticated UJCMS console account holding `siteSettings:html:update` plus `channel:create` / `channel:update`
- Default single-site installation, default theme, default local storage (`htmlStorage path=""`, `templateStorage /themes`)
- GEO JSON-LD enabled in the default theme (default true)

## Quick start

```bash
pip install requests
python ujcms_rce_poc.py --url http://TARGET:18088 --user admin --password 'YOUR_PASSWORD' --cmd id
```

Options: `--url`, `--user`, `--password`, `--cmd` (default `whoami`), `--no-restore`, `--force`, `--verbose`.
By default the script prints only the final result line (`[SUCCESS] RCE 成功 | 命令: id | 输出: uid=0(root) ...`, or `[FAIL] ...` on error); `--verbose` prints the full step-by-step log. It checks preconditions, runs the whole chain, then **auto-restores** the environment (temporary channels, template, settings, member-access policy, resolver) and logs out.

## What the script does

1. SM2-encrypted console login (`GET /api/env/client-public-key` → `POST /api/auth/console/login`).
2. Read `site-settings/html`; verify defaults; back up `templates/index.html`.
3. Phase A: disable static generation → create a 26-level channel chain (each name = one <=50-char FTL fragment) → set `channel=/themes/error/{channel_slug}` → `PUT /api/backend/core/channel/nav` to trigger generation → verify `/themes/error/500.html`.
4. Phase B: clear the static home page → set `channel=/themes/1/default/templates/index` → create channel `name=${noSuchVar}` → anonymous `GET /` with `Accept: text/html` → HTTP 500 response contains the command output.
5. Restore and logout.

## Files

- `ujcms_rce_poc.py` — the one-click PoC script (Python 3, stdlib + requests only; pure-Python SM2)
- `UJCMS-13.3.1-RCE-Vulnerability-Report.pdf` — the full 22-page source-audit report (18 source code screenshots, 10 request-packet screenshots, 3 browser screenshots, 1 root terminal screenshot)
- `screenshots/` — the report figures as individual PNG files

## Disclaimer

This proof of concept is provided for authorised security testing, vulnerability reporting (VulDB/CVE) and defensive research only.
Do not use it against systems you do not own or have explicit permission to test.
