/**
 * Real threat-intelligence feeds.
 *
 * Vulnerability sources (structured, free, no key):
 *   • CISA KEV  — vulnerabilities confirmed exploited in the wild
 *   • NVD       — critical CVEs published in the last NVD_WINDOW_DAYS days
 *   • FIRST EPSS — exploitation-probability score, attached to every CVE item
 *
 * News / advisory sources (RSS, free, no key):
 *   • CISA advisories, BleepingComputer, The Hacker News, SANS ISC, Krebs on Security
 *
 * All fetching happens in the main process so there are no CORS restrictions.
 */

const https = require('https');
const http  = require('http');

const NVD_WINDOW_DAYS = 14;   // NVD allows at most 120 days per query
const KEV_ITEMS       = 20;
const NVD_ITEMS       = 20;
const MAX_BODY_BYTES  = 8 * 1024 * 1024;

const RSS_SOURCES = [
  { source: 'CISA',            url: 'https://www.cisa.gov/cybersecurity-advisories/cybersecurity-advisories.xml' },
  { source: 'BleepingComputer', url: 'https://www.bleepingcomputer.com/feed/' },
  { source: 'The Hacker News', url: 'https://feeds.feedburner.com/TheHackersNews' },
  { source: 'SANS ISC',        url: 'https://isc.sans.edu/rssfeed.xml' },
  { source: 'Krebs on Security', url: 'https://krebsonsecurity.com/feed/' },
];

// ── HTTP helper ───────────────────────────────────────────────────────────────

function get(url, timeoutMs = 20000, redirectsLeft = 3) {
  return new Promise((resolve, reject) => {
    const mod = url.startsWith('https') ? https : http;
    const req = mod.get(url, { headers: { 'User-Agent': 'CyberGuard/1.0' } }, res => {
      if (res.statusCode >= 300 && res.statusCode < 400 && res.headers.location) {
        res.resume();
        if (redirectsLeft <= 0) return reject(new Error('too many redirects'));
        const next = new URL(res.headers.location, url).toString();
        return get(next, timeoutMs, redirectsLeft - 1).then(resolve).catch(reject);
      }
      if (res.statusCode !== 200) {
        res.resume();
        return reject(new Error(`HTTP ${res.statusCode}`));
      }
      const chunks = [];
      let size = 0;
      res.on('data', c => {
        size += c.length;
        if (size > MAX_BODY_BYTES) { req.destroy(); return reject(new Error('response too large')); }
        chunks.push(c);
      });
      res.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
    });
    req.setTimeout(timeoutMs, () => { req.destroy(); reject(new Error('timeout')); });
    req.on('error', reject);
  });
}

// ── RSS parser (no dependencies) ─────────────────────────────────────────────

const ENTITIES = { amp: '&', lt: '<', gt: '>', quot: '"', apos: "'", nbsp: ' ' };

function decodeEntities(s) {
  return s.replace(/&(#x[0-9a-f]+|#\d+|[a-z]+);/gi, (m, e) => {
    if (e[0] === '#') {
      const code = e[1].toLowerCase() === 'x' ? parseInt(e.slice(2), 16) : parseInt(e.slice(1), 10);
      return code > 0 && code <= 0x10ffff ? String.fromCodePoint(code) : '';
    }
    return ENTITIES[e.toLowerCase()] ?? m;
  });
}

/** Text content of the first <t> element: unwrap CDATA, decode entities, strip markup. */
function tag(xml, t) {
  const m = xml.match(new RegExp(`<${t}[^>]*>([\\s\\S]*?)<\\/${t}>`, 'i'));
  if (!m) return '';
  const cdata = m[1].match(/<!\[CDATA\[([\s\S]*?)\]\]>/);
  const raw   = cdata ? cdata[1] : decodeEntities(m[1]);
  return decodeEntities(raw.replace(/<[^>]+>/g, ' ')).replace(/\s+/g, ' ').trim();
}

function parseRSS(xml) {
  return (xml.match(/<item[^>]*>[\s\S]*?<\/item>/gi) || [])
    .slice(0, 20)
    .map(block => ({
      title:   tag(block, 'title'),
      link:    tag(block, 'link') || tag(block, 'guid'),
      date:    tag(block, 'pubDate') || tag(block, 'dc:date'),
      summary: tag(block, 'description').slice(0, 240),
    }))
    .filter(i => i.title);
}

// ── News / advisory feeds ─────────────────────────────────────────────────────

async function fetchRSS({ source, url }) {
  try {
    const xml = await get(url);
    return parseRSS(xml).map(i => ({
      id:       i.link || i.title,
      kind:     'news',
      source,
      severity: guessSeverity(i.title + ' ' + i.summary),
      title:    i.title,
      summary:  i.summary,
      link:     i.link,
      date:     safeDate(i.date),
    }));
  } catch (e) {
    console.warn(`[feeds] ${source}:`, e.message);
    return [];
  }
}

// ── CISA Known Exploited Vulnerabilities ─────────────────────────────────────

async function fetchKEV() {
  try {
    const raw  = await get('https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json');
    const list = JSON.parse(raw).vulnerabilities || [];
    return list
      .sort((a, b) => (a.dateAdded < b.dateAdded ? 1 : -1))
      .slice(0, KEV_ITEMS)
      .map(v => ({
        id:         v.cveID,
        kind:       'vuln',
        source:     'CISA KEV',
        severity:   'Critical',           // exploited in the wild by definition
        title:      `${v.cveID} — ${v.vulnerabilityName}`,
        summary:    (v.shortDescription || '').slice(0, 300),
        link:       `https://nvd.nist.gov/vuln/detail/${v.cveID}`,
        date:       safeDate(v.dateAdded),
        cve:        v.cveID,
        exploited:  true,
        ransomware: v.knownRansomwareCampaignUse === 'Known',
        product:    [v.vendorProject, v.product].filter(Boolean).join(' '),
        action:     v.requiredAction || '',
        dueDate:    v.dueDate || '',
      }));
  } catch (e) {
    console.warn('[feeds] CISA KEV:', e.message);
    return [];
  }
}

// ── NVD: recent critical CVEs ────────────────────────────────────────────────

async function fetchNVD() {
  try {
    // NVD returns oldest-first, so the query must be bounded to a recent window.
    const end   = new Date();
    const start = new Date(end.getTime() - NVD_WINDOW_DAYS * 86400000);
    const raw = await get(
      'https://services.nvd.nist.gov/rest/json/cves/2.0?resultsPerPage=200&cvssV3Severity=CRITICAL' +
      `&pubStartDate=${start.toISOString()}&pubEndDate=${end.toISOString()}`
    );
    const json = JSON.parse(raw);
    return (json.vulnerabilities || [])
      .map(v => {
        const cve   = v.cve;
        const desc  = cve.descriptions?.find(d => d.lang === 'en')?.value || '';
        const m     = cve.metrics || {};
        const score = m.cvssMetricV31?.[0]?.cvssData?.baseScore
                   || m.cvssMetricV30?.[0]?.cvssData?.baseScore
                   || m.cvssMetricV40?.[0]?.cvssData?.baseScore
                   || 0;
        return {
          id:       cve.id,
          kind:     'vuln',
          source:   'NVD',
          severity: score >= 9 ? 'Critical' : score >= 7 ? 'High' : 'Medium',
          title:    `${cve.id} — ${desc.slice(0, 120)}${desc.length > 120 ? '…' : ''}`,
          summary:  desc.slice(0, 300),
          link:     `https://nvd.nist.gov/vuln/detail/${cve.id}`,
          score,
          // NVD timestamps are UTC but carry no zone suffix
          date:     safeDate(/[zZ]|[+-]\d\d:\d\d$/.test(cve.published) ? cve.published : cve.published + 'Z'),
          cve:      cve.id,
        };
      })
      .sort((a, b) => new Date(b.date) - new Date(a.date))
      .slice(0, NVD_ITEMS);
  } catch (e) {
    console.warn('[feeds] NVD:', e.message);
    return [];
  }
}

// ── EPSS: probability a CVE is exploited in the next 30 days ─────────────────

async function addEPSS(items) {
  const ids = [...new Set(items.map(i => i.cve).filter(Boolean))];
  if (!ids.length) return;
  try {
    const raw    = await get(`https://api.first.org/data/v1/epss?cve=${ids.join(',')}`);
    const scores = new Map((JSON.parse(raw).data || []).map(d => [d.cve, d]));
    for (const item of items) {
      const s = scores.get(item.cve);
      if (!s) continue;
      item.epss           = Number(s.epss);        // 0..1
      item.epssPercentile = Number(s.percentile);  // 0..1
    }
  } catch (e) {
    console.warn('[feeds] EPSS:', e.message);
  }
}

// ── All feeds combined ────────────────────────────────────────────────────────

async function fetchAll() {
  const results = await Promise.all([
    fetchKEV(),
    fetchNVD(),
    ...RSS_SOURCES.map(fetchRSS),
  ]);

  // A CVE can be in both KEV and NVD — keep the KEV entry (fetched first).
  const seen  = new Set();
  const items = results.flat().filter(i => {
    if (seen.has(i.id)) return false;
    seen.add(i.id);
    return true;
  });

  await addEPSS(items);

  // Sort newest first
  items.sort((a, b) => new Date(b.date) - new Date(a.date));
  return items;
}

// ── Helpers ───────────────────────────────────────────────────────────────────

function safeDate(raw) {
  const d = new Date(raw);
  return isNaN(d) ? new Date().toISOString() : d.toISOString();
}

const CRITICAL_WORDS = /ransomware|zero.?day|actively exploited|exploited in the wild|backdoor|worm|supply.chain|rce|remote code execution/i;
const HIGH_WORDS     = /vulnerabilit|cve-\d|exploit|breach|malware|trojan|botnet|phishing|patch/i;

/** Keyword heuristic for news headlines only — vulnerability items carry real scores. */
function guessSeverity(text) {
  if (CRITICAL_WORDS.test(text)) return 'Critical';
  if (HIGH_WORDS.test(text))     return 'High';
  return 'Medium';
}

module.exports = { fetchAll, fetchKEV, fetchNVD, fetchRSS, RSS_SOURCES };
