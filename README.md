# Dark Radar OSINT

Infostealer leak lookups for domains, email addresses and usernames — as a free HTTP API and an MCP server.

Dark Radar is a cyber threat intelligence platform focused on infostealer logs: credentials, cookies and system
details stolen from infected machines. This repository contains the MCP server and examples for the free search API.

- Website: https://darkradar.com
- Free search API docs: https://darkradar.com/docs/free-api
- MCP docs: https://darkradar.com/docs/mcp
- Glama: https://glama.ai/mcp/servers/hibrocoding/darkradar-osint

[![Dark Radar MCP server on Glama](https://glama.ai/mcp/servers/hibrocoding/darkradar-osint/badges/card.svg)](https://glama.ai/mcp/servers/hibrocoding/darkradar-osint)

## Free search API

No key and no sign-up. Results are masked summaries.

```bash
curl "https://api.darkradar.com/api/data?searchType=email&searchValue=user@example.com"
curl "https://api.darkradar.com/api/data?searchType=domain&searchValue=example.com"
curl "https://api.darkradar.com/api/data?searchType=username&searchValue=johndoe"
```

```json
{
  "success": true,
  "data": {
    "level": "teaser",
    "searchType": "email",
    "found": true,
    "lastSeen": "2026-10",
    "services": "100-999",
    "stealerFamily": "Lumma",
    "source": { "name": "Dark Radar", "url": "https://darkradar.com", "details": "https://darkradar.com/register" }
  }
}
```

| Field | Search type | Description |
|---|---|---|
| `found` | all | Whether the value appears in leak records |
| `lastSeen` | all | Month it was last seen (`YYYY-MM`) |
| `services` | email, username | Range of saved logins on the infected device |
| `stealerFamily` | email, username | Malware family, or `null` |
| `range` | domain | Range of records: `1-9`, `10-99`, `100-999`, `1000+` |
| `counts` | domain | Exact counts: total, employee, user and third-party-site accounts |
| `lastEmployee`, `lastUser` | domain | Last compromise day for employee and user accounts (`YYYY-MM-DD`) |
| `families` | domain | Most common malware families and their percentage share |
| `categories` | domain | Percentage share of employee, user and third-party accounts |
| `trend` | domain | Record counts by year and month |
| `source` | all | Source name, address and details link |

Responses contain no computer names, hardware IDs, operating systems, exact dates or passwords.
When you display a result, credit it with `source.name` and `source.url`.

| Status | Meaning |
|---|---|
| `200` | Summary returned; `found: false` when there is no record |
| `403 LOGIN_REQUIRED` | This search type needs an API key (IP, hardware ID) |
| `403` | This value cannot be searched |
| `429` | Daily limit for your IP address reached; `error.details.resetAt` gives the reset time, `error.details.signupUrl` the sign-up address |

Examples: [`examples/check.py`](examples/check.py) · [`examples/check.mjs`](examples/check.mjs)

## MCP server

Use the same searches as tools in Claude, Cursor and other MCP clients. Runs locally over stdio.

```bash
claude mcp add darkradar -- npx -y darkradar-mcp
```

```json
{
  "mcpServers": {
    "darkradar": { "command": "npx", "args": ["-y", "darkradar-mcp"] }
  }
}
```

Without a key: `search_domain`, `search_email`, `search_username` (summaries) and the learning tools (glossary,
infostealer family profiles, case studies, threat actors, vulnerabilities, reports).
With `DARKRADAR_API_KEY`: exact counts, masked records, `search_ip`, `search_hwid` and the product tools enabled for
your organisation. Source: [`mcp/`](mcp/).

## Responsible use

Query only assets you own or are authorised to assess.

## License

MIT
