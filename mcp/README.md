# DarkRadar OSINT MCP Server

An MCP tool for **data-breach / infostealer intelligence**, for Claude and other MCP clients.
Query a domain, email, username, IP or HWID against DarkRadar's infostealer dataset.

- **Runs locally (stdio).** Requests reach the DarkRadar API from **your own IP**, so the API's
  existing **per-IP rate limiting**, **target blocking** (including public institutions) and
  **redaction** apply as-is.
- **Sensitive data is masked:** passwords, full usernames, URL paths, IP octets and HWIDs are
  masked server-side; this client **never** receives raw credentials.

## Tools

| Tool | Free (no key) | With `DARKRADAR_API_KEY` |
|---|---|---|
| `search_domain` | Exact counts of employee / user / third-party credentials, last compromise dates, top stealer families, yearly trend | Exact counts, stealer families, antivirus coverage, affected apps, third-party exposure |
| `search_email` | Found or not, last seen month, range of saved logins on the device, stealer family | Masked records |
| `search_username` | Found or not, last seen month, stealer family | Masked details |
| `search_ip` | — | Events associated with an IP: OS, antivirus, stealer family, first-seen, service count |
| `search_hwid` | — | Events associated with an infected machine's hardware ID (HWID) |

Free answers never include computer names, hardware IDs, operating systems, exact dates or passwords. Each answer
includes `source` (Dark Radar) so tools that show the result can credit it.

## Learning tools (free, no key) — v0.6.0+

Read Dark Radar's public content: the threat intelligence glossary, infostealer family profiles, case studies, threat
actors, vulnerabilities, integrations, published reports and product overviews.
Every tool takes an optional `lang` (`en` default, `tr`, `az`). These do not count toward the search limit.

| Tool | What it does |
|---|---|
| `glossary_search` / `glossary_get_term` | Find a term, then read its definition, how it works, examples, detection, defense, MITRE ATT&CK mapping and sources |
| `malware_list_families` / `malware_get_family` | List infostealer families, then read a full profile: timeline, capabilities, targeted apps, infection stages, MITRE techniques, indicators, defense and infections observed in Dark Radar's data |
| `academy_list_cases` / `academy_get_case` | List case studies, then read one: how it spread, timeline, attack chain and how each step is stopped today, impact and sources |
| `threat_actor_search` / `threat_actor_get` | Find ransomware groups, APTs, cybercrime and hacktivist groups, then read a profile: aliases, origin, targeted sectors, related malware and activity counts |
| `vulnerability_list` / `vulnerability_get` | Latest, known-exploited (CISA KEV) or critical CVEs; one CVE with CVSS, EPSS, KEV status, affected versions, and a check of whether your version is affected |
| `integrations_list` | Which SIEM, identity, ITSM, on-call and messaging systems Dark Radar works with, and what each integration does |
| `reports_list` / `report_get` | Published monthly infostealer reports, global or by country, with their key figures |
| `products_list` / `product_get` | Dark Radar products, what each includes and its frequently asked questions |

## Product tools (with an API key) — v0.5.0+

With `DARKRADAR_API_KEY` set, the server reads `GET /public/v1/me` at startup and registers **only** the tools of
DarkRadar Intelligence products enabled for your key's firm. The key's scopes are still enforced by the API.

| Product | Tools |
|---|---|
| Corporate | Reports, leak events, inventory, CTI case analyses, protected resources and groups, webhook delivery history, supplier risk (`corporate_list_reports`, `corporate_get_report`, `corporate_list_leak_events`, `corporate_get_leak_event`, `corporate_list_inventory`, `corporate_list_analyses`, `corporate_get_analysis`, `corporate_list_protection_resources`, `corporate_list_protection_resource_groups`, `corporate_create_protection_resource_group`, `corporate_update_protection_resource_group`, `corporate_delete_protection_resource_group`, `corporate_bulk_create_protection_resources`, `corporate_bulk_delete_protection_resources`, `corporate_list_webhook_deliveries`, `corporate_list_supply_chain_inbound`, `corporate_assess_suppliers`) |
| 360 | `x360_list_customer_leaks` |
| Watch | `watch_list_assets`, `watch_add_asset`, `watch_remove_asset`, `watch_list_findings` (add/remove change data) |
| Threat Investigation | `hunter_search`, `hunter_domain`, `hunter_product`, `hunter_usage`, `hunter_targets_list`, `hunter_findings_list`, `search_ioc` — searching spends no credits, results are masked; do not retry automatically |

Create a key in the Intelligence panel under Organisation → API keys and grant only the scopes you need
(e.g. `leaks:read`, `watch:read`). Without a key, or with an invalid key, only the free search tools above are available.
Full reference: https://darkradar.com/docs/mcp

## Installation

Requires Node.js 18+.

### Claude Desktop
Add to `claude_desktop_config.json`:

```json
{
  "mcpServers": {
    "darkradar": {
      "command": "npx",
      "args": ["-y", "darkradar-mcp"]
    }
  }
}
```

### Claude Code (CLI)

```bash
claude mcp add darkradar -- npx -y darkradar-mcp

# with product tools (Corporate / 360 / Watch / Hunter):
claude mcp add darkradar -e DARKRADAR_API_KEY=<your-key> -- npx -y darkradar-mcp
```

### Local (development)

```bash
git clone <repo> && cd darkradar-mcp
npm install
node src/index.mjs
```

Point Claude Desktop to the local path:

```json
{
  "mcpServers": {
    "darkradar": { "command": "node", "args": ["/absolute/path/darkradar-mcp/src/index.mjs"] }
  }
}
```

## Environment variables

| Variable | Default | Description |
|---|---|---|
| `DARKRADAR_API_BASE` | `https://api.darkradar.com/api` | API base URL |
| `DARKRADAR_API_KEY` | — | Optional; enables product tools for your firm (sent as `x-api-key`; never printed) |

## Example prompts (ask Claude)

- "What do you know about example.com?"
- "Search the IP address 186.22.13.118."
- "Has user@example.com been compromised?"
- "Look up the username johndoe."
- "What is a session cookie and how do infostealers abuse it?"
- "Compare Lumma and StealC: what do they steal and how do I defend against them?"
- "Summarize the ILOVEYOU case and what would stop it today."
- "Is version 10.2.9 affected by CVE-2024-3400?"
- "Which Dark Radar product fits executive account monitoring, and does it work with Microsoft Sentinel?"
- "List this month's open high-severity leak events." (Corporate)
- "Add cfo@example.com to our watchlist and show new findings." (Watch)

## Responsibility & privacy

This tool is for **defensive** use: helping organizations and individuals see **their own**
exposure. Sensitive fields are masked, blocked targets (e.g. public institutions) cannot be
queried, and raw credentials are never shared. Query only assets you are authorized to check.

— DarkRadar · https://darkradar.com
