// Dark Radar free search — look up a domain, email address or username.
// Usage: node check.mjs email user@example.com   (Node.js 18+)
const [type, value] = process.argv.slice(2);
if (!['domain', 'email', 'username'].includes(type) || !value) {
  console.error('usage: node check.mjs <domain|email|username> <value>');
  process.exit(1);
}
const url = new URL('https://api.darkradar.com/api/data');
url.search = new URLSearchParams({ searchType: type, searchValue: value });
const res = await fetch(url);
if (res.status === 429) {
  console.error('Daily limit reached for this IP address.');
  process.exit(1);
}
const body = await res.json();
if (!body.success) {
  console.error(body.message || `HTTP ${res.status}`);
  process.exit(1);
}
const d = body.data;
if (!d.found) console.log('No records found.');
else if (type === 'domain') console.log(`Found: ${d.range} records, last seen ${d.lastSeen}`);
else console.log(`Found: last seen ${d.lastSeen}, family ${d.stealerFamily || 'unknown'}`);
console.log(`Source: ${d.source.name} (${d.source.url})`);
