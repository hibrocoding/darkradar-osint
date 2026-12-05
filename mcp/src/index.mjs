#!/usr/bin/env node
/**
 * DarkRadar OSINT MCP server.
 *
 * Wraps DarkRadar's public data-breach / infostealer intelligence API as MCP tools.
 * Runs LOCALLY (stdio), so requests reach the DarkRadar API from the user's own IP —
 * the API's existing per-IP rate limiting, target blocking and redaction apply as-is.
 * Sensitive fields (passwords, full usernames, URL paths, IP octets, HWIDs) are masked
 * server-side; this client never receives raw credentials.
 *
 * Env:
 *   DARKRADAR_API_BASE  (default https://api.darkradar.com/api)
 *   DARKRADAR_API_KEY   (optional; sent as x-api-key for keyed/paid access)
 *
 * Product tools: with an API key, the server asks `GET /public/v1/me` at startup and
 * registers ONLY the tools of products enabled for the key's firm (Corporate · 360 · Watch · Attack Surface · Brand ·
 * Threat Intelligence · Hunter). The key's
 * scopes still apply server-side; a tool the key cannot use returns a clear "not permitted" message.
 * The key is never written to stdout/stderr or returned in tool output.
 */
import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import { z } from 'zod';

const API_BASE = (process.env.DARKRADAR_API_BASE || 'https://api.darkradar.com/api').replace(/\/+$/, '');
const API_KEY = process.env.DARKRADAR_API_KEY || '';
const REDACT_NOTE =
  '\n\n_Note: sensitive fields (passwords, full usernames, URL paths, IP octets, HWIDs) are masked server-side; raw credentials are never returned. Query only assets you are authorized to check._';

/**
 * Free search uses DarkRadar's public endpoint, which accepts only SYSTEM keys (`drs_…`, premium/paid tiers).
 * A product key (`dr_…`, for the product tools) must NOT be sent there — it was rejected (401) and broke the free
 * tools as soon as a product key was configured. Product calls always send the key (see apiCall).
 */
function headers({ product = false } = {}) {
  const h = {
    'User-Agent': 'darkradar-mcp/0.8.3',
    Accept: 'application/json',
    'Accept-Language': process.env.DARKRADAR_LANG || 'en',
  };
  if (API_KEY && (product || API_KEY.startsWith('drs_'))) h['x-api-key'] = API_KEY;
  return h;
}

function msg(body) {
  if (!body) return '';
  if (typeof body.message === 'string') return body.message;
  const r = body.message || body.error;
  if (r && typeof r === 'object') return r.en || r.tr || JSON.stringify(r);
  return r ? String(r) : '';
}

async function apiGet(path) {
  const controller = new AbortController();
  const timeoutMs = Number(process.env.DARKRADAR_TIMEOUT_MS || 30000);
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  let res;
  try {
    res = await fetch(`${API_BASE}${path}`, { headers: headers(), signal: controller.signal });
  } catch (e) {
    clearTimeout(timer);
    if (e.name === 'AbortError') {
      return { error: `Request timed out after ${Math.round(timeoutMs / 1000)}s. The Dark Radar API did not respond in time.` };
    }
    return { error: `Could not reach the Dark Radar API: ${e.message}` };
  }
  clearTimeout(timer);
  const body = await res.json().catch(() => ({}));
  if (res.status === 403) {
    if (body.error?.errorCode === 'LOGIN_REQUIRED') return { keyRequired: true };
    if (body.error?.errorCode === 'TRIAL_NOT_ALLOWED') return { keyRequired: true, trial: true };
    return { blocked: true, reason: msg(body) };
  }
  if (res.status === 429) return { rateLimited: true, rate: body.error?.details || {} };
  if (!res.ok || body.success === false) return { error: `Request failed (HTTP ${res.status}). ${msg(body)}` };
  return { data: body.data };
}

// Trim large arrays / long strings into an LLM-friendly compact JSON.
function capDeep(v) {
  if (Array.isArray(v)) {
    const capped = v.slice(0, 20).map((x) => capDeep(x));
    if (v.length > 20) capped.push(`… (+${v.length - 20} more)`);
    return capped;
  }
  if (v && typeof v === 'object') {
    const o = {};
    for (const [k, val] of Object.entries(v)) o[k] = capDeep(val);
    return o;
  }
  if (typeof v === 'string' && v.length > 400) return v.slice(0, 400) + '…';
  return v;
}

function num(x) {
  return typeof x === 'number' ? x.toLocaleString('en-US') : (x ?? '-');
}

function summarizeDomain(domain, d) {
  const s = d.stats || {};
  const st = d.stealerData || {};
  const av = d.antivirusData || {};
  const families = (st.families || [])
    .slice(0, 6)
    .map((f) => `${f.name || f.family || f.stealer || 'unknown'} (${num(f.count ?? f.total ?? f.infections ?? f.machines)})`)
    .join(', ');
  const lines = [
    `# ${domain} — Dark Radar Infostealer Intelligence`,
    '',
    `- **Total compromised credentials:** ${num(d.totalCredentialCount)}`,
    `- **Affected:** ${num(s.employees)} employees · ${num(s.users)} users · ${num(s.thirdParties)} third parties`,
    `- **Total infections (machines):** ${num(st.totalInfections)} (analyzed: ${num(st.analyzedInfections)})`,
    `- **Top stealer families:** ${families || '-'}`,
    `- **Antivirus protection:** ${num(av.protectedPercentage)}% protected, ${num(av.unprotectedPercentage)}% unprotected (${num(av.totalMachines)} machines)`,
    `- **Affected apps/services:** ${num(d.infectedApps?.totalApps)}`,
    `- **Third-party exposed domains:** ${num(d.thirdPartyData?.totalDomains)}`,
  ];
  return lines.join('\n') + REDACT_NOTE;
}

const REMEDIATION =
  '\n\n**If this asset is yours:** change the passwords of the affected accounts (email, banking and social media first), enable two-factor authentication (2FA), and run a malware scan on — or reimage — the device.';

function fmtDate(d) {
  if (!d) return '-';
  try {
    return new Date(d).toISOString().slice(0, 10);
  } catch {
    return String(d);
  }
}

function uniq(arr) {
  return [...new Set((arr || []).filter((x) => x && x !== 'N/A'))];
}

function summarizeEntity(searchType, value, data) {
  const label = { email: 'Email', username: 'Username', ip: 'IP', hwid: 'HWID' }[searchType] || searchType;
  const header = `# ${label}: ${value} — Dark Radar Infostealer Intelligence\n`;

  // Shape A — machine-level events (email / ip / hwid): data.infections[].machineInfo
  if (Array.isArray(data.infections) && data.infections.length) {
    const mis = data.infections.map((x) => x.machineInfo || x).filter(Boolean);
    const dates = mis.map((m) => m.detectionDate).filter(Boolean).sort();
    const lines = [
      header,
      `- **Status:** Compromised — ${num(data.totalInfections ?? mis.length)} infostealer event(s)`,
      `- **Latest compromise:** ${fmtDate(dates[dates.length - 1])}${dates.length > 1 ? ` (earliest: ${fmtDate(dates[0])})` : ''}`,
      `- **Stealer families:** ${uniq(mis.map((m) => m.malwareFamily)).join(', ') || '-'}`,
      `- **Operating system:** ${uniq(mis.map((m) => m.os)).join(', ') || '-'}`,
      `- **Antivirus:** ${uniq(mis.flatMap((m) => m.antiviruses || [])).join(', ') || 'none detected'}`,
      `- **Country:** ${uniq(mis.map((m) => m.country || m.countryCode)).join(', ') || '-'}`,
      `- **Computer name:** ${uniq(mis.map((m) => m.computerName)).join(', ') || '-'}`,
    ];
    return lines.join('\n') + REMEDIATION + REDACT_NOTE;
  }

  // Shape B — summary (username): top-level fields + infectionDetails
  if (data.dateCompromised || data.infectionDetails) {
    const id = data.infectionDetails || {};
    const clean = (x) => (x && x !== 'N/A' ? x : '-');
    const lines = [
      header,
      `- **Status:** Compromised`,
      `- **Compromise date:** ${fmtDate(data.dateCompromised)}${data.daysAgo != null ? ` (${data.daysAgo} days ago)` : ''}`,
      `- **Stealer family:** ${clean(id.stealerFamily)}`,
      `- **Operating system:** ${clean(id.operatingSystem)}`,
      `- **Antivirus:** ${id.antivirus || 'none detected'}`,
      `- **Computer name:** ${clean(data.computerName)}`,
      `- **Country:** ${clean(id.country)}`,
      `- **Affected services:** ${num(data.totalServices)} (user: ${num(data.userServicesCount)}, corporate: ${num(data.corporateServicesCount)})`,
    ];
    return lines.join('\n') + REMEDIATION + REDACT_NOTE;
  }

  // Fallback — compact JSON
  return header + '\n```json\n' + JSON.stringify(capDeep(data), null, 2) + '\n```' + REDACT_NOTE;
}

// Free (no-key) answers are summaries (`level: "teaser"`): ranges and months, no machine details.
function summarizeTeaser(searchType, value, d) {
  const label = { domain: 'Domain', email: 'Email', username: 'Username' }[searchType] || searchType;
  const lines = [`# ${label}: ${value} — Dark Radar Infostealer Intelligence (free summary)`, ''];
  if (searchType === 'domain') {
    const c = d.categories || {};
    const k = d.counts;
    lines.push(
      k
        ? `- **Compromised credentials:** ${num(k.total)} — employees ${num(k.employees)} · users ${num(k.users)} · on third-party sites ${num(k.thirdParties)}`
        : `- **Status:** Compromised credentials found — ${d.range || '-'} records`,
      `- **Share by category:** employees ${num(c.employee)}% · users ${num(c.user)}% · third-party sites ${num(c.thirdParty)}%`,
      d.lastEmployee || d.lastUser
        ? `- **Last compromise:** employees ${d.lastEmployee || '-'} · users ${d.lastUser || '-'}`
        : `- **Last seen:** ${d.lastSeen || '-'}`,
    );
    if (Array.isArray(d.families) && d.families.length) {
      lines.push(`- **Stealer families:** ${d.families.map((f) => `${f.name} (${f.share}%)`).join(', ')}`);
    }
    const years = (d.trend?.yillar || []).filter((y) => y.adet > 0);
    if (years.length) lines.push(`- **Records by year:** ${years.map((y) => `${y.yil}: ${num(y.adet)}`).join(' · ')}`);
    if (d.sample?.identity) lines.push(`- **Sample (masked):** ${d.sample.identity}`);
  } else {
    lines.push(
      `- **Status:** Found in infostealer data`,
      `- **Last seen:** ${d.lastSeen || '-'}`,
      `- **Saved logins on the infected device:** ${d.services || '-'}`,
      `- **Stealer family:** ${d.stealerFamily || '-'}`,
    );
  }
  const details = d.source?.details || 'https://darkradar.com/register';
  lines.push(
    '',
    `Exact counts, dates and records: create a free account at ${details}, or set DARKRADAR_API_KEY.`,
  );
  return lines.join('\n') + (searchType === 'domain' ? '' : REMEDIATION) + REDACT_NOTE;
}

// Trial key answers (`level: "trial"`): domain → exact counts + last 10 records; email/username → summary + exact day/count.
function summarizeTrial(searchType, value, d) {
  if (searchType !== 'domain') {
    const base = summarizeTeaser(searchType, value, d);
    const extra = [
      d.lastSeenDate ? `- **Last compromise:** ${d.lastSeenDate}` : null,
      d.servicesCount != null ? `- **Saved logins on the infected device:** ${num(d.servicesCount)}` : null,
    ].filter(Boolean);
    return base.replace(/(\n- \*\*Stealer family:\*\*[^\n]*)/, `$1\n${extra.join('\n')}`).replace(' (free summary)', ' (trial)');
  }
  const s = d.stats || {};
  const lines = [
    `# Domain: ${value} — Dark Radar Infostealer Intelligence (trial)`,
    '',
    `- **Compromised credentials:** ${num(s.totalCompromised)} — employees ${num(s.employees)} · users ${num(s.users)} · on third-party sites ${num(s.thirdParties)}`,
  ];
  if (d.lastEmployee || d.lastUser) lines.push(`- **Last compromise:** employees ${d.lastEmployee || '-'} · users ${d.lastUser || '-'}`);
  if (Array.isArray(d.families) && d.families.length) lines.push(`- **Stealer families:** ${d.families.map((f) => `${f.name} (${f.share}%)`).join(', ')}`);
  if (Array.isArray(d.recent) && d.recent.length) {
    lines.push('', '**Latest records (masked):**');
    for (const r of d.recent) lines.push(`- ${r.date} · ${r.category} · ${r.source || '-'}`);
  }
  return lines.join('\n') + REDACT_NOTE;
}

function summarize(searchType, value, data) {
  if (!data || (typeof data === 'object' && (data.found === false || Object.keys(data).length === 0))) {
    return `No records found for "${value}" in the Dark Radar database.`;
  }
  if (data.level === 'teaser') return summarizeTeaser(searchType, value, data);
  if (data.level === 'trial') return summarizeTrial(searchType, value, data);
  if (searchType === 'domain') return summarizeDomain(value, data);
  return summarizeEntity(searchType, value, data);
}

function rateLimitText(rate = {}) {
  if (rate.scope === 'target') {
    return '⏳ This target has been queried too many times recently. Please try again later.';
  }
  let when = '';
  if (rate.resetAt) {
    const mins = Math.max(1, Math.round((new Date(rate.resetAt).getTime() - Date.now()) / 60000));
    const h = Math.floor(mins / 60);
    when = h > 0 ? ` Resets in ~${h}h ${mins % 60}m.` : ` Resets in ~${mins}m.`;
  }
  const quota = rate.limit ? ` (${rate.limit} queries per IP / 24h)` : '';
  const signup = rate.signupUrl ? ` Create an account to keep searching: ${rate.signupUrl}` : ' For a higher limit, use an API key.';
  return `⏳ Daily free search limit reached${quota}.${when}${signup}`;
}

function toText(searchType, value, r) {
  if (r.keyRequired) {
    if (r.trial) return `🔑 ${searchType.toUpperCase()} search is not included in the trial key. Domain, email and username searches are.`;
    return `🔑 ${searchType.toUpperCase()} search needs a Dark Radar API key (set DARKRADAR_API_KEY). Free searches without a key: domain, email, username.`;
  }
  if (r.blocked) return `⛔ This target cannot be queried (blocked by policy).${r.reason ? ' Reason: ' + r.reason : ''}`;
  if (r.rateLimited) return rateLimitText(r.rate);
  if (r.error) return `⚠️ ${r.error}`;
  return summarize(searchType, value, r.data);
}

async function entityQuery(searchType, value) {
  const r = await apiGet(`/data?searchType=${encodeURIComponent(searchType)}&searchValue=${encodeURIComponent(value)}`);
  return { content: [{ type: 'text', text: toText(searchType, value, r) }] };
}

// --- Product API (API key) --------------------------------------------------
const PUBLIC_BASE = `${API_BASE}/public/v1`;

const scrub = (text) => (API_KEY ? String(text).split(API_KEY).join('[key]') : String(text));

async function apiCall(method, path, { query, body } = {}) {
  const qs = query
    ? '?' + Object.entries(query).filter(([, v]) => v !== undefined && v !== null && v !== '').map(([k, v]) => `${k}=${encodeURIComponent(String(v))}`).join('&')
    : '';
  const controller = new AbortController();
  const timeoutMs = Number(process.env.DARKRADAR_TIMEOUT_MS || 30000);
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  let res;
  try {
    res = await fetch(`${PUBLIC_BASE}${path}${qs === '?' ? '' : qs}`, {
      method,
      headers: { ...headers({ product: true }), ...(body ? { 'Content-Type': 'application/json' } : {}) },
      body: body ? JSON.stringify(body) : undefined,
      signal: controller.signal,
    });
  } catch (e) {
    clearTimeout(timer);
    return { error: e.name === 'AbortError' ? 'The Dark Radar API did not respond in time.' : 'Could not reach the Dark Radar API.' };
  }
  clearTimeout(timer);
  const b = await res.json().catch(() => ({}));
  const why = scrub(msg(b));
  if (res.status === 401) return { error: 'The API key is missing, invalid, expired or revoked.' };
  if (res.status === 402) return { error: 'Not enough Threat Investigation credits, or the target limit of your tier is reached.' };
  if (res.status === 403) return { error: `Not permitted for this key (scope, plan or product).${why ? ' ' + why : ''}` };
  if (res.status === 404) return { error: 'Not found (or not owned by this key’s firm).' };
  if (res.status === 429) return { error: 'Rate limit reached; try again in a minute.' };
  if (!res.ok || b.success === false) return { error: `Request failed (HTTP ${res.status}).${why ? ' ' + why : ''}` };
  return { data: b.data };
}

function asText(title, r, note = '') {
  if (r.error) return { content: [{ type: 'text', text: `⚠️ ${r.error}` }] };
  const json = JSON.stringify(capDeep(r.data), null, 2);
  return { content: [{ type: 'text', text: `# ${title}\n\n\`\`\`json\n${scrub(json)}\n\`\`\`${note}` }] };
}

const page = { page: z.number().int().min(1).optional().describe('Page number (from 1)'), limit: z.number().int().min(1).max(100).optional().describe('Results per page (max 100)') };
const hexId = (what) => z.string().regex(/^[a-f0-9]{24}$/i).describe(`${what} id (24 hex chars)`);

function registerProductTools(products) {
  if (products.corporate) {
    server.tool('corporate_list_reports', 'Corporate: list your firm’s periodic leak reports (summary stats).', { status: z.string().optional(), ...page },
      async (a) => asText('Leak reports', await apiCall('GET', '/leaks', { query: a })));
    server.tool('corporate_get_report', 'Corporate: one leak report with its statistics.', { reportId: hexId('Report') },
      async ({ reportId }) => asText('Leak report', await apiCall('GET', `/leaks/${reportId}`)));
    server.tool('corporate_list_leak_events', 'Corporate: leak events for your firm (employee and third-party). Filter by type/status/text.',
      { type: z.enum(['employee', 'third-party']).optional(), status: z.enum(['open', 'ack', 'solved', 'closed', 're-open', 'blocked']).optional(), search: z.string().max(200).optional(), ...page },
      async (a) => asText('Leak events', await apiCall('GET', '/leak-events', { query: a }), REDACT_NOTE));
    server.tool('corporate_get_leak_event', 'Corporate: one leak event with occurrences and history.', { eventId: hexId('Leak event') },
      async ({ eventId }) => asText('Leak event', await apiCall('GET', `/leak-events/${eventId}`), REDACT_NOTE));
    server.tool('corporate_list_inventory', 'Corporate: inventory files behind the findings (open date, source IP, event type).', { ...page },
      async (a) => asText('Inventory', await apiCall('GET', '/inventory', { query: a })));
    // CTI vaka analizleri: panel içindeki sohbet kaldırıldı (2026-09-27), analist kendi ajanıyla buradan devam ediyor.
    server.tool('corporate_list_analyses', 'Corporate: CTI case analyses produced for your firm — event id, case number, stealer family, protected asset and risk.', { search: z.string().max(120).optional(), ...page },
      async (a) => asText('CTI case analyses', await apiCall('GET', '/analyses', { query: a })));
    server.tool('corporate_get_analysis', 'Corporate: one CTI case analysis in full — context, deterministic findings with file and line evidence, the analyst report and its evidence review, and the archive file list. File contents are not included; use corporate_list_inventory for those.', { analysisId: hexId('Analysis') },
      async ({ analysisId }) => asText('CTI case analysis', await apiCall('GET', `/analyses/${analysisId}`), REDACT_NOTE));
    server.tool('corporate_list_protection_resources', 'Corporate: protected resources (domains, IPs, hardware ids, emails, usernames, applications) being monitored.', { ...page },
      async (a) => asText('Protection resources', await apiCall('GET', '/protection-resources', { query: a })));
    server.tool('corporate_list_protection_resource_groups', 'Corporate: list protection resource groups used to organise monitored assets.', {},
      async () => asText('Protection resource groups', await apiCall('GET', '/protection-resources/groups')));
    server.tool('corporate_create_protection_resource_group', 'Corporate: create a protection resource group. Changes data; needs protection-resources:write.',
      { name: z.string().min(1).max(120), description: z.string().max(1000).optional() },
      async (a) => asText('Protection resource group created', await apiCall('POST', '/protection-resources/groups', { body: a })));
    server.tool('corporate_update_protection_resource_group', 'Corporate: update a protection resource group. Changes data; needs protection-resources:write.',
      { id: hexId('Protection resource group'), name: z.string().min(1).max(120).optional(), description: z.string().max(1000).optional(), isActive: z.boolean().optional() },
      async ({ id, ...body }) => asText('Protection resource group updated', await apiCall('PUT', `/protection-resources/groups/${id}`, { body })));
    server.tool('corporate_delete_protection_resource_group', 'Corporate: delete an empty protection resource group. Changes data; needs protection-resources:write.',
      { id: hexId('Protection resource group') },
      async ({ id }) => asText('Protection resource group deleted', await apiCall('DELETE', `/protection-resources/groups/${id}`)));
    server.tool('corporate_bulk_create_protection_resources', 'Corporate: create up to 100 monitored resources. Changes data; each item has its own result.',
      { resources: z.array(z.object({ groupId: hexId('Protection resource group'), resourceType: z.enum(['domain', 'ip', 'hwid', 'email', 'username', 'application']), targetValue: z.string().min(1), description: z.string().optional(), isActive: z.boolean().optional(), thirdPartyInclude: z.boolean().optional(), matchMode: z.enum(['machine', 'credential']).optional(), metadata: z.record(z.string(), z.unknown()).optional() })).min(1).max(100) },
      async (body) => asText('Protection resources processed', await apiCall('POST', '/protection-resources/bulk', { body })));
    server.tool('corporate_bulk_delete_protection_resources', 'Corporate: delete up to 100 monitored resources. Changes data; each id has its own result.',
      { ids: z.array(hexId('Protection resource')).min(1).max(100) },
      async (body) => asText('Protection resources deleted', await apiCall('DELETE', '/protection-resources/bulk', { body })));
    // Uzak MCP ile eşit: vaka istatistiği/geçmişi, sızıntı taraması, vaka durumu. Anahtarın kapsamı yoksa
    // `/v1` 403 döner (yerel pakette araç listesi kapsamla süzülmez).
    server.tool('corporate_leak_event_statistics', 'Corporate: leak event counts by status and type.', {},
      async () => asText('Leak event statistics', await apiCall('GET', '/leak-events/statistics')));
    server.tool('corporate_get_leak_event_history', 'Corporate: status history of one leak event (who changed what, when).', { eventId: hexId('Leak event') },
      async ({ eventId }) => asText('Leak event history', await apiCall('GET', `/leak-events/${eventId}/history`)));
    server.tool('corporate_list_scans', 'Corporate: leak scans of your monitored resources (status, start and end time).', { ...page },
      async (a) => asText('Scans', await apiCall('GET', '/scans', { query: a })));
    server.tool('corporate_get_scan', 'Corporate: one leak scan with its findings.', { scanId: hexId('Scan') },
      async ({ scanId }) => asText('Scan', await apiCall('GET', `/scans/${scanId}/findings`), REDACT_NOTE));
    server.tool('corporate_update_leak_event', "Corporate: change a leak event's status. acknowledge = under review, resolve = fixed/closed, false-positive = not a real leak, reopen, block, alert = escalate. Changes data; needs leak-events:write.",
      { eventId: hexId('Leak event'), action: z.enum(['acknowledge', 'resolve', 'false-positive', 'reopen', 'block', 'alert']), note: z.string().max(1000).optional() },
      async ({ eventId, action, note }) => asText('Leak event updated', await apiCall('POST', `/leak-events/${eventId}/actions`, { body: { actionType: action, notes: note } })));
    server.tool('corporate_start_scan', 'Corporate: start a leak scan for all monitored resources or one protection resource group. Only one scan runs at a time. Needs scans:write.',
      { groupId: hexId('Protection resource group').optional() },
      async ({ groupId }) => asText('Scan started', await apiCall('POST', '/scans', { body: groupId ? { groupId } : {} })));
    server.tool('corporate_cancel_scan', 'Corporate: cancel a running leak scan. Needs scans:write.', { scanId: hexId('Scan') },
      async ({ scanId }) => asText('Scan cancelled', await apiCall('POST', `/scans/${scanId}/cancel`, { body: {} })));
    // Uzak MCP ile eşit: rapor PDF'i hazırla ve 15 dakikalık indirme bağlantısı.
    server.tool('corporate_prepare_report_pdf', 'Corporate: prepare the PDF of a report (runs in the background) and return its status: hazir (ready), hazirlaniyor (preparing), hata (failed), yok (not prepared). Call again to check.',
      { reportId: hexId('Report'), theme: z.enum(['light', 'dark']).optional() },
      async ({ reportId, theme }) => {
        const d = await apiCall('GET', `/reports/${reportId}/pdf-status`, { query: theme ? { theme } : {} });
        if (d.error || d.data?.status === 'hazir' || d.data?.status === 'hazirlaniyor') return asText('Report PDF status', d);
        return asText('Report PDF status', await apiCall('POST', `/reports/${reportId}/pdf`, { query: theme ? { theme } : {}, body: {} }));
      });
    server.tool('corporate_get_report_download_link', 'Corporate: a download link for a ready report PDF, valid for 15 minutes. Give the link only to the person you are working for; do not post it anywhere.',
      { reportId: hexId('Report'), theme: z.enum(['light', 'dark']).optional() },
      async ({ reportId, theme }) => {
        const r = await apiCall('POST', `/reports/${reportId}/download-link`, { query: theme ? { theme } : {}, body: {} });
        return asText('Report download link', r.error ? r : { data: { url: `${PUBLIC_BASE}${r.data.path.replace(/^\/v1/, '')}`, expiresAt: r.data.expiresAt } });
      });
    // Yalnız okur (adres ayarlama/silme MCP'de yok: dış sisteme veri akışını değiştirir).
    server.tool('corporate_list_webhook_deliveries', 'Corporate: recent webhook deliveries for a protection resource group (event type, result, HTTP status, attempts). Read-only; needs webhooks:read.',
      { groupId: hexId('Protection resource group'), limit: z.number().int().min(1).max(100).optional().describe('Max deliveries (1–100)') },
      async ({ groupId, limit }) => asText('Webhook deliveries', await apiCall('GET', `/webhooks/${groupId}/deliveries`, { query: limit ? { limit } : {} })));
    // Uzak MCP ile eşit (server/mcp-service, 0.5.0): tedarikçi riski.
    server.tool('corporate_list_supply_chain_inbound', 'List supplier and SaaS risks observed through employee third-party leak events.', {},
      async () => asText('Supply chain (inbound)', await apiCall('GET', '/supply-chain/inbound')));
    server.tool('corporate_assess_suppliers', 'Assess up to 50 supplier domains and return deterministic A–F risk grades. Spends one supplier assessment credit per call.',
      { domains: z.array(z.string()).min(1).max(50) },
      async (body) => asText('Supplier assessment', await apiCall('POST', '/supply-chain/assess', { body })));
  }
  if (products.x360) {
    server.tool('x360_list_customer_leaks', '360: leaked accounts of your end users (customers). Available only when 360 is enabled.',
      { status: z.enum(['open', 'ack', 'solved', 'closed', 're-open', 'blocked']).optional(), search: z.string().max(200).optional(), ...page },
      async (a) => asText('Customer leak events', await apiCall('GET', '/leak-events', { query: { ...a, type: 'customer' } }), REDACT_NOTE));
    server.tool('x360_update_customer_leak', "360: change a customer leak event's status. acknowledge = under review, resolve = fixed/closed, false-positive = not a real leak, reopen, block, alert = escalate. Changes data; needs leak-events:write.",
      { eventId: hexId('Leak event'), action: z.enum(['acknowledge', 'resolve', 'false-positive', 'reopen', 'block', 'alert']), note: z.string().max(1000).optional() },
      async ({ eventId, action, note }) => asText('Customer leak event updated', await apiCall('POST', `/leak-events/${eventId}/actions`, { body: { actionType: action, notes: note } })));
  }
  if (products.watch) {
    server.tool('watch_list_assets', 'Watch: assets on your watchlist with last check and finding count.', { q: z.string().max(200).optional(), page: page.page, pageSize: z.number().int().min(1).max(100).optional() },
      async (a) => asText('Watched assets', await apiCall('GET', '/watch/assets', { query: a })));
    server.tool('watch_add_asset', 'Watch: add an asset (email, phone, username, tc, taxid, domain) to the watchlist. Changes data.',
      { type: z.enum(['email', 'phone', 'username', 'tc', 'taxid', 'domain']), value: z.string().min(1).max(512), label: z.string().max(120).optional() },
      async (a) => asText('Asset added', await apiCall('POST', '/watch/assets', { body: a })));
    server.tool('watch_remove_asset', 'Watch: remove an asset from the watchlist (past findings are kept). Changes data.', { id: hexId('Asset') },
      async ({ id }) => asText('Asset removed', await apiCall('DELETE', `/watch/assets/${id}`)));
    server.tool('watch_list_findings', 'Watch: leak findings for watched assets (secrets masked).', { status: z.enum(['new', 'reviewing', 'resolved', 'closed']).optional(), page: page.page, pageSize: z.number().int().min(1).max(100).optional() },
      async (a) => asText('Watch findings', await apiCall('GET', '/watch/findings', { query: a }), REDACT_NOTE));
  }
  // Uzak MCP ile eşit: Attack Surface Management okuma.
  if (products.surface) {
    const ZAFIYET_DURUMU = ['open', 'acknowledged', 'mitigated', 'accepted', 'false_positive'];
    server.tool('surface_list_assets', 'Attack Surface: verified domains with their surface summary (subdomains, open ports, certificates, last measurement).', {},
      async () => asText('Surface assets', await apiCall('GET', '/surface/assets')));
    server.tool('surface_get_asset', 'Attack Surface: full surface profile of one asset (subdomains, services, technologies, certificates, DNS and mail security).', { assetId: hexId('Asset') },
      async ({ assetId }) => asText('Surface asset', await apiCall('GET', `/surface/assets/${assetId}`)));
    server.tool('surface_posture', 'Attack Surface: security posture score with its parts (leaks, vulnerabilities, surface, brand) and the most effective improvement steps.', { all: z.boolean().optional() },
      async ({ all }) => asText('Security posture', await apiCall('GET', '/surface/posture', { query: all ? { all: '1' } : {} })));
    server.tool('surface_list_vulnerabilities', 'Attack Surface: vulnerabilities on your assets. Filter by status, severity, type, known-exploited (kev) or asset.',
      { status: z.enum(ZAFIYET_DURUMU).optional(), severity: z.enum(['low', 'medium', 'high', 'critical', 'unknown']).optional(), type: z.enum(['cve', 'eol', 'yapilandirma']).optional(), kev: z.boolean().optional(), assetId: hexId('Asset').optional(), q: z.string().max(100).optional(), page: z.number().int().min(1).optional(), pageSize: z.number().int().min(1).max(200).optional(), sort: z.enum(['oncelik', 'onem', 'epss', 'ilkGorulme']).optional() },
      async (a) => asText('Vulnerabilities', await apiCall('GET', '/surface/vulnerabilities', { query: { durum: a.status, onem: a.severity, tur: a.type, kev: a.kev, assetId: a.assetId, q: a.q, sayfa: a.page, boyut: a.pageSize, sirala: a.sort } })));
    server.tool('surface_get_vulnerability', 'Attack Surface: one vulnerability with evidence, affected asset, CVSS/EPSS/KEV and status history.', { vulnerabilityId: hexId('Vulnerability') },
      async ({ vulnerabilityId }) => asText('Vulnerability', await apiCall('GET', `/surface/vulnerabilities/${vulnerabilityId}`)));
    server.tool('surface_vulnerability_summary', 'Attack Surface: vulnerability counts by severity and status (optionally for one asset).', { assetId: hexId('Asset').optional() },
      async ({ assetId }) => asText('Vulnerability summary', await apiCall('GET', '/surface/vulnerabilities/summary', { query: assetId ? { assetId } : {} })));
    server.tool('surface_list_technologies', 'Attack Surface: technologies detected on your assets with open vulnerability counts.', {},
      async () => asText('Technologies', await apiCall('GET', '/surface/technologies')));
    server.tool('surface_list_changes', 'Attack Surface: recent changes on your surface (new or removed subdomains, ports, certificates).', { limit: z.number().int().min(1).max(200).optional() },
      async ({ limit }) => asText('Surface changes', await apiCall('GET', '/surface/changes', { query: limit ? { limit } : {} })));
    server.tool('surface_update_vulnerability', "Attack Surface: set a vulnerability's status. mitigated = you fixed it, accepted = risk accepted, false_positive = not a real issue (accepted and false_positive need a note), acknowledged = seen, open = reopen. If a later measurement still sees it, it is counted open again. Recorded under the connected person's name. Needs surface:write.",
      { vulnerabilityId: hexId('Vulnerability'), status: z.enum(ZAFIYET_DURUMU), note: z.string().max(1000).optional() },
      async ({ vulnerabilityId, status, note }) => asText('Vulnerability updated', await apiCall('PATCH', `/surface/vulnerabilities/${vulnerabilityId}`, { body: { durum: status, not: note } })));
    server.tool('surface_bulk_update_vulnerabilities', "Attack Surface: set the status of up to 200 vulnerabilities at once (same statuses and note rule as surface_update_vulnerability). Needs surface:write.",
      { vulnerabilityIds: z.array(hexId('Vulnerability')).min(1).max(200), status: z.enum(ZAFIYET_DURUMU), note: z.string().max(1000).optional() },
      async ({ vulnerabilityIds, status, note }) => asText('Vulnerabilities updated', await apiCall('POST', '/surface/vulnerabilities/bulk-status', { body: { ids: vulnerabilityIds, durum: status, not: note } })));
    server.tool('surface_remeasure_asset', "Attack Surface: remeasure one asset now (passive; counts toward the daily measurement quota). Owner and admin roles only. Needs surface:write.", { assetId: hexId('Asset') },
      async ({ assetId }) => asText('Remeasurement started', await apiCall('POST', `/surface/assets/${assetId}/remeasure`, { body: {} })));
  }
  // Uzak MCP ile eşit: marka koruması; işlem araçları anahtarda brand:write ister.
  if (products.brand) {
    const MARKA_DURUMU = ['new', 'acknowledged', 'investigating', 'resolved', 'false_positive'];
    server.tool('brand_list_brands', 'Brand Protection: monitored brands with their domains, keywords and last scan.', {},
      async () => asText('Brands', await apiCall('GET', '/brand/brands')));
    server.tool('brand_list_findings', 'Brand Protection: findings — lookalike domains, phishing pages, fake apps, social media accounts. Filter by brand, type, status or severity.',
      { brandId: hexId('Brand').optional(), type: z.enum(['domain', 'phishing', 'app', 'social']).optional(), status: z.enum(MARKA_DURUMU).optional(), severity: z.enum(['low', 'medium', 'high', 'critical']).optional(), q: z.string().max(200).optional(), page: z.number().int().min(1).optional(), pageSize: z.number().int().min(1).max(200).optional() },
      async (a) => asText('Brand findings', await apiCall('GET', '/brand/findings', { query: { brandId: a.brandId, tur: a.type, durum: a.status, onem: a.severity, q: a.q, sayfa: a.page, boyut: a.pageSize } })));
    server.tool('brand_get_finding', 'Brand Protection: one finding with evidence (screenshot reference, WHOIS/DNS, similarity) and history.', { findingId: hexId('Finding') },
      async ({ findingId }) => asText('Brand finding', await apiCall('GET', `/brand/findings/${findingId}`)));
    server.tool('brand_update_finding', "Brand Protection: set a finding's status (new, acknowledged, investigating, resolved, false_positive). Recorded under the connected person's name. Takedowns are requested in the dashboard.",
      { findingId: hexId('Finding'), status: z.enum(MARKA_DURUMU), note: z.string().max(500).optional() },
      async ({ findingId, status, note }) => asText('Brand finding updated', await apiCall('PATCH', `/brand/findings/${findingId}`, { body: { durum: status, not: note } })));
    server.tool('brand_allow_finding', 'Brand Protection: mark a finding as yours (an official domain or account); it is added to the allowed list and not reported again.',
      { findingId: hexId('Finding'), note: z.string().max(500).optional() },
      async ({ findingId, note }) => asText('Finding allowed', await apiCall('POST', `/brand/findings/${findingId}/allow`, { body: { not: note } })));
    server.tool('brand_rescan', 'Brand Protection: rescan one brand now (daily limit applies).', { brandId: hexId('Brand') },
      async ({ brandId }) => asText('Brand rescan started', await apiCall('POST', `/brand/brands/${brandId}/scan`, { body: {} })));
  }
  // Uzak MCP ile eşit: Threat Intelligence bahisleri; durum güncelleme anahtarda ti:write ister.
  if (products.ti) {
    const BAHIS_DURUMU = ['new', 'acknowledged', 'resolved', 'false_positive'];
    server.tool('ti_list_mentions', 'Threat Intelligence: mentions of your domains and brand on the open and dark web, Telegram and paste sites. Filter by status.',
      { status: z.enum(BAHIS_DURUMU).optional(), page: z.number().int().min(1).optional(), pageSize: z.number().int().min(1).max(200).optional() },
      async (a) => asText('Mentions', await apiCall('GET', '/ti/mentions', { query: { durum: a.status, sayfa: a.page, boyut: a.pageSize } })));
    server.tool('ti_mentions_by_asset', 'Threat Intelligence: open mention counts per domain.', {},
      async () => asText('Mentions by domain', await apiCall('GET', '/ti/mentions/by-asset')));
    server.tool('ti_update_mention', "Threat Intelligence: set a mention's status (acknowledged, resolved, false_positive, or new to reopen). Needs ti:write.",
      { mentionId: hexId('Mention'), status: z.enum(BAHIS_DURUMU) },
      async ({ mentionId, status }) => asText('Mention updated', await apiCall('PATCH', `/ti/mentions/${mentionId}`, { body: { durum: status } })));
  }
  if (products.hunter) {
    server.tool('hunter_search', 'Hunter: free-target leak search. Searching is free and results are masked; unmasking a record or machine spends credits and happens in the panel. Call once per target, do not retry automatically.',
      { kind: z.enum(['domain', 'email', 'ip', 'username', 'keyword']), value: z.string().min(2).max(256), limit: z.number().int().min(1).max(200).optional() },
      async (a) => asText(`Hunter: ${a.kind} ${a.value}`, await apiCall('GET', '/hunter/search', { query: a }), REDACT_NOTE));
    // Uzak MCP ile eşit (server/mcp-service, 0.5.0): keşif, kontör, izlenen hedefler ve IOC.
    server.tool('hunter_domain', 'Domain discovery: subdomains seen in leaks and the infections behind them. Spends no credits.',
      { value: z.string().min(2).max(256).describe("Domain, e.g. 'example.com'") },
      async (a) => asText(`Domain discovery: ${a.value}`, await apiCall('GET', '/hunter/domain', { query: a }), REDACT_NOTE));
    server.tool('hunter_product', "Accounts leaked from a product's login paths, with known exploited CVEs. Use 'product' or 'product@domain'. Spends no credits. Secrets stay masked.",
      { value: z.string().min(2).max(140).describe("e.g. 'fortinet' or 'fortinet@example.com'") },
      async (a) => asText(`Product leaks: ${a.value}`, await apiCall('GET', '/hunter/product', { query: a }), REDACT_NOTE));
    server.tool('hunter_usage', 'Threat Investigation credit balance, remaining AI analyses, watched targets (limit, active, paused) and action prices. Spends no credits.', {},
      async () => asText('Threat Investigation credit balance', await apiCall('GET', '/hunter/usage')));
    server.tool('hunter_targets_list', 'List watched Threat Investigation targets and the target limit. Spends no credits.',
      { page: z.number().int().min(1).optional(), pageSize: z.number().int().min(1).max(200).optional() },
      async (a) => asText('Watched targets', await apiCall('GET', '/hunter/targets', { query: a })));
    server.tool('hunter_findings_list', 'List leaks found for watched targets, newest first. Secrets stay masked. Spends no credits.',
      { targetId: hexId('Target').optional(), page: z.number().int().min(1).optional(), pageSize: z.number().int().min(1).max(200).optional() },
      async (a) => asText('Watch findings (secrets masked)', await apiCall('GET', '/hunter/findings', { query: a }), REDACT_NOTE));
    server.tool('search_ioc', "Threat Investigation only. Look up an IP, domain, URL, file hash (MD5/SHA-1/SHA-256) or email in known threat records. Defanged input like hxxp://x[.]com is accepted. A 'kayit-yok' result means no record in the checked sources, not that the indicator is safe.",
      { value: z.string().min(1).max(2048).describe('Indicator to look up') },
      async ({ value }) => asText(`IOC: ${value.trim()}`, await apiCall('GET', '/ioc/search', { query: { q: value.trim() } })));
  }
}

// ---------------------------------------------------------------------------
const server = new McpServer({ name: 'darkradar-osint', version: '0.8.3' });

server.tool(
  'search_domain',
  "Infostealer / data-breach intelligence for a domain. Free without a key: exact counts of employee / user / third-party credentials, last compromise dates, top stealer families and yearly trend. With DARKRADAR_API_KEY: exact counts, stealer families, antivirus coverage, affected apps and third-party exposure. e.g. 'hp.com'.",
  { domain: z.string().describe("Domain to query, e.g. 'example.com'") },
  async ({ domain }) => entityQuery('domain', domain.trim().toLowerCase()),
);

server.tool(
  'search_email',
  'Check whether an email address appears in infostealer infections. Free without a key: found or not, last seen month, range of saved logins on the infected device, stealer family. With DARKRADAR_API_KEY: the related (masked) records.',
  { email: z.string().describe("Email to query, e.g. 'user@example.com'") },
  async ({ email }) => entityQuery('email', email.trim().toLowerCase()),
);

server.tool(
  'search_username',
  'Check whether a username appears in infostealer data. Free without a key: found or not, last seen month, stealer family. With DARKRADAR_API_KEY: masked details.',
  { username: z.string().describe('Username to query') },
  async ({ username }) => entityQuery('username', username.trim()),
);

server.tool(
  'search_ip',
  'Requires DARKRADAR_API_KEY. Return infostealer events associated with an IP address: operating system, antivirus, stealer family, first-seen dates, number of affected services (IP octets masked).',
  { ip: z.string().describe("IPv4 address to query, e.g. '186.22.13.118'") },
  async ({ ip }) => entityQuery('ip', ip.trim()),
);

server.tool(
  'search_hwid',
  'Requires DARKRADAR_API_KEY. Return infostealer events associated with a hardware ID (HWID) of an infected machine (masked).',
  { hwid: z.string().describe('Hardware ID (HWID) to query') },
  async ({ hwid }) => entityQuery('hwid', hwid.trim()),
);

// Learning tools: Dark Radar Academy glossary, infostealer family profiles (Malware Intelligence), case studies, threat
// actors, vulnerabilities (CVE), integrations, published reports and product overviews.
// Public content from the website; no key, no search quota. Names and descriptions match the remote server.
const SITE_BASE = (process.env.DARKRADAR_SITE_URL || 'https://darkradar.com').replace(/\/+$/, '');
const LANG = z.enum(['en', 'tr', 'az']).optional().describe("Content language: 'en' (default), 'tr' or 'az'");
const SLUG = z.string().min(1).max(120).regex(/^[a-z0-9-]+$/i);
const QUERY = z.string().max(100).optional();

async function learn(path, query = {}) {
  const qs = new URLSearchParams();
  for (const [k, v] of Object.entries(query)) if (v !== undefined && v !== null && v !== '') qs.set(k, String(v));
  const text = (t) => ({ content: [{ type: 'text', text: t }] });
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 30_000);
  try {
    const res = await fetch(`${SITE_BASE}/api/learn/${path}${qs.size ? `?${qs}` : ''}`, {
      headers: { Accept: 'application/json', 'User-Agent': 'darkradar-mcp' },
      signal: controller.signal,
    });
    if (res.status === 404) return text('Not found. Use the matching list tool to find the right slug.');
    if (!res.ok) return text(`Request failed (HTTP ${res.status}).`);
    return text(JSON.stringify(await res.json(), null, 2));
  } catch (e) {
    return text(e.name === 'AbortError' ? 'Dark Radar did not respond in time.' : 'Could not reach Dark Radar.');
  } finally {
    clearTimeout(timer);
  }
}

server.tool(
  'glossary_search',
  'Search the Dark Radar threat intelligence glossary (infostealers, underground market, attacks, defense). Returns term slugs, names and one-line definitions. Leave query empty to list all terms. Free, no key needed.',
  { query: QUERY.describe("Word to search, e.g. 'phishing', 'MaaS', 'cookie'"), lang: LANG },
  async ({ query, lang }) => learn('glossary', { lang, q: query }),
);
server.tool(
  'glossary_get_term',
  'Full glossary entry: definition, how it works step by step, real examples, detection, defense, MITRE ATT&CK mapping, related terms and families, and sources. Accepts a slug from glossary_search or an English name/abbreviation.',
  { slug: SLUG.describe("e.g. 'phishing-attacks' or 'maas'"), lang: LANG },
  async ({ slug, lang }) => learn(`glossary/${encodeURIComponent(slug)}`, { lang }),
);
server.tool(
  'malware_list_families',
  'List infostealer families profiled in Dark Radar Malware Intelligence, with type, platforms, activity status, first-seen date and summary. Optional query filters by name or alias. Free, no key needed.',
  { query: QUERY.describe("e.g. 'lumma', 'redline', 'macOS'"), lang: LANG },
  async ({ query, lang }) => learn('malware', { lang, q: query }),
);
server.tool(
  'malware_get_family',
  "Full infostealer family profile: origin timeline, capabilities, targeted applications, infection stages, network behavior, MITRE ATT&CK techniques, behavioral indicators, risks, defensive measures, sources, and the number of infections observed in Dark Radar's data.",
  { slug: SLUG.describe("Family slug from malware_list_families, e.g. 'lumma'"), lang: LANG },
  async ({ slug, lang }) => learn(`malware/${encodeURIComponent(slug)}`, { lang }),
);
server.tool(
  'academy_list_cases',
  'List Dark Radar Academy case studies: historical and current malware, breach and fraud incidents, with a short summary. Free, no key needed.',
  { query: QUERY.describe("e.g. 'ILOVEYOU', 'Binance', 'worm'"), lang: LANG },
  async ({ query, lang }) => learn('cases', { lang, q: query }),
);
server.tool(
  'academy_get_case',
  'Full case study: overview, how it spread, timeline, attack chain with MITRE techniques and how each step is stopped today, artifacts, impact, key figures, lessons and sources.',
  { slug: SLUG.describe("Case slug from academy_list_cases, e.g. 'iloveyou'"), lang: LANG },
  async ({ slug, lang }) => learn(`cases/${encodeURIComponent(slug)}`, { lang }),
);

server.tool(
  'threat_actor_search',
  'Search threat actors: ransomware groups (with victim post counts), state-sponsored APTs, cybercrime and hacktivist groups from Dark Radar tracking plus the MISP Galaxy and Malpedia catalogs. Returns up to 50 matches. Free, no key needed.',
  {
    query: QUERY.describe("Name, alias or country code, e.g. 'lockbit', 'Fancy Bear', 'KP'"),
    lang: LANG,
  },
  async ({ query, lang }) => learn('actors', { lang, q: query }),
);
server.tool(
  'threat_actor_get',
  'Threat actor profile: aliases, type, origin country, state sponsor, description, targeted sectors, associated malware families, ransomware activity counts and sources. Victim names are not included.',
  {
    slug: SLUG.describe("Actor slug from threat_actor_search, e.g. 'apt28' or 'lockbit5'"),
    lang: LANG,
  },
  async ({ slug, lang }) => learn(`actors/${encodeURIComponent(slug)}`, { lang }),
);
server.tool(
  'vulnerability_list',
  "Recent vulnerabilities tracked by Dark Radar: 'latest', 'kev' (known exploited, CISA KEV) or 'critical'. Returns CVSS, severity, EPSS and whether it is exploited, plus totals. Free, no key needed.",
  {
    filter: z.enum(['latest', 'kev', 'critical']).optional().describe("Default 'latest'"),
    lang: LANG,
  },
  async ({ filter, lang }) =>
    learn('vulnerabilities', { lang, q: filter === 'latest' ? undefined : filter }),
);
server.tool(
  'vulnerability_get',
  'One CVE in detail: description, CVSS, severity, CISA KEV status and ransomware use, EPSS score and percentile, forum and Telegram mentions, affected products with version ranges and fixed versions, and references. To check whether a specific version is affected, pass `affected` (the affected entry index) and `version`.',
  {
    cve: z
      .string()
      .regex(/^CVE-\d{4}-\d{4,7}$/i)
      .describe("e.g. 'CVE-2024-3400'"),
    affected: z
      .number()
      .int()
      .min(0)
      .max(500)
      .optional()
      .describe('Index of the affected product entry from a previous call'),
    version: z.string().min(1).max(64).optional().describe("Version to check, e.g. '10.2.9'"),
    lang: LANG,
  },
  async ({ cve, affected, version, lang }) =>
    learn(`vulnerabilities/${encodeURIComponent(cve)}`, { lang, affected, version }),
);
server.tool(
  'integrations_list',
  'Systems Dark Radar integrates with (SIEM, identity providers, ITSM, on-call, messaging, threat intel platforms, data lakes, developer tools): what each integration does, its direction and products it also covers. Optional query filters by name or category.',
  { query: QUERY.describe("e.g. 'splunk', 'entra', 'SIEM', 'teams'"), lang: LANG },
  async ({ query, lang }) => learn('integrations', { lang, q: query }),
);
server.tool(
  'reports_list',
  "Dark Radar's published monthly infostealer reports. Without a country: global monthly reports. With a two-letter country code: that country's monthly reports. Returns slugs, periods and headline numbers.",
  {
    country: z
      .string()
      .regex(/^[a-z]{2}$/i)
      .optional()
      .describe("ISO country code, e.g. 'TR', 'AZ', 'US'"),
    lang: LANG,
  },
  async ({ country, lang }) => learn('reports', { lang, q: country }),
);
server.tool(
  'report_get',
  'One published report: infected machines, leaked employee and user accounts, risk change, top countries, malware family shares, antivirus coverage, sectors, ransomware groups and vulnerability highlights. Lists are capped at 10 items; organisation and domain lists are not included.',
  { slug: SLUG.describe('Report slug from reports_list'), lang: LANG },
  async ({ slug, lang }) => learn(`reports/${encodeURIComponent(slug)}`, { lang }),
);
server.tool(
  'products_list',
  'Dark Radar products (Infostealer Detection, Executive Protection, Third-Party Risk, Phishing & Brand Protection, Attack Surface Management, Threat Intelligence, Threat Investigation, Portfolio Monitoring, Intelligence 360) with a one-line summary. Use it to recommend the right product; prices are on the pricing page.',
  { query: QUERY, lang: LANG },
  async ({ query, lang }) => learn('products', { lang, q: query }),
);
server.tool(
  'product_get',
  'One Dark Radar product: what it does, what is included, key capabilities, which package includes it, and frequently asked questions.',
  {
    slug: SLUG.describe("Product slug from products_list, e.g. 'executive-protection'"),
    lang: LANG,
  },
  async ({ slug, lang }) => learn(`products/${encodeURIComponent(slug)}`, { lang }),
);

// A single transient failure at startup (rate limit, timeout, network, 5xx) used to leave product tools off for the whole
// session; retry once after a short pause. Key and permission errors (401/402/403/404) are final and not retried.
const TRANSIENT = /Rate limit|did not respond|Could not reach|HTTP 5\d\d/;
async function keySummary(wait = 2000) {
  const first = await apiCall('GET', '/me');
  if (!first.error || !TRANSIENT.test(first.error)) return first;
  await new Promise((r) => setTimeout(r, wait));
  return apiCall('GET', '/me');
}

if (API_KEY) {
  const me = await keySummary();
  if (me.data?.products) registerProductTools(me.data.products);
  else process.stderr.write(`darkradar-mcp: product tools disabled — ${me.error || 'key summary unavailable'}\n`);
}

const transport = new StdioServerTransport();
await server.connect(transport);
// Runs over stdio; stdout is reserved for the MCP protocol — do not write logs to it.
