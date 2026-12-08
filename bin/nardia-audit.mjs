#!/usr/bin/env node
import { realpathSync } from 'node:fs';
import { pathToFileURL } from 'node:url';

const BLOCKED_SUFFIXES = [
  '.local', '.internal', '.localhost', '.lan', '.arpa', '.intranet',
  '.corp', '.home', '.invalid', '.test', '.nip.io', '.sslip.io', '.xip.io',
];
const OVERLAY_VENDORS = [
  ['accessiBe', /acsbapp\.com|accessibe/i], ['UserWay', /userway\.org|userway/i],
  ['AudioEye', /audioeye\.com|audioeye/i], ['EqualWeb', /equalweb\.com|equalweb/i],
];
const AI_BOTS = new Map([
  ['oai-searchbot', 'OAI-SearchBot'], ['chatgpt-user', 'ChatGPT-User'],
  ['gptbot', 'GPTBot'], ['claudebot', 'ClaudeBot'], ['perplexitybot', 'PerplexityBot'],
]);

export function validatePublicDomain(rawInput) {
  const trimmed = String(rawInput ?? '').trim();
  if (!trimmed || trimmed.length > 512 || /[\s\\@]/.test(trimmed)) return null;
  const hasScheme = /^[a-z][a-z0-9+.-]*:/i.test(trimmed);
  if ((hasScheme && !/^https?:\/\//i.test(trimmed)) || (!hasScheme && trimmed.includes('://'))) return null;

  let parsed;
  try { parsed = new URL(hasScheme ? trimmed : `https://${trimmed}`); } catch { return null; }
  if ((parsed.protocol !== 'https:' && parsed.protocol !== 'http:') || parsed.username || parsed.password) return null;

  const host = parsed.hostname.toLowerCase().replace(/\.+$/, '');
  if (!host || host.length > 253 || !host.includes('.') || host === 'localhost' || host.includes(':')) return null;
  if (!/^[a-z0-9.-]+$/.test(host) || /^\d+(?:\.\d+)+$/.test(host)) return null;
  if (BLOCKED_SUFFIXES.some((suffix) => host === suffix.slice(1) || host.endsWith(suffix))) return null;

  const labels = host.split('.');
  const tld = labels[labels.length - 1] ?? '';
  if (!/^(?:[a-z]{2,63}|xn--[a-z0-9-]{2,59})$/.test(tld)) return null;
  for (const label of labels) {
    if (!label || label.length > 63 || label.startsWith('-') || label.endsWith('-')) return null;
  }
  return host;
}

async function probeEndpoint(url) {
  try {
    const res = await fetch(url, {
      method: 'GET', redirect: 'follow', signal: AbortSignal.timeout(8000),
      headers: { 'User-Agent': 'NardiaAudit-CLI/1.0 (+https://nardia-tech.web.app/audit)' },
    });
    if (res.url && !validatePublicDomain(res.url)) return { status: 0, text: '', headers: new Headers() };
    return { status: res.status, text: (await res.text()).slice(0, 350_000), headers: res.headers };
  } catch {
    return { status: 0, text: '', headers: new Headers() };
  }
}

function detectBlockedAiCrawlers(robotsTxt) {
  const blocked = new Set();
  let activeBots = [];
  let seenRule = false;
  for (const raw of robotsTxt.split(/\r?\n/)) {
    const line = (raw.split('#')[0] ?? '').trim();
    if (!line) continue;
    const ua = /^User-agent\s*:\s*(.+)$/i.exec(line);
    if (ua) {
      if (seenRule) { activeBots = []; seenRule = false; }
      const token = (ua[1] ?? '').trim().toLowerCase();
      if (token === '*') activeBots.push(...AI_BOTS.values());
      else if (AI_BOTS.has(token)) activeBots.push(AI_BOTS.get(token));
      continue;
    }
    const disallow = /^Disallow\s*:\s*(.*)$/i.exec(line);
    if (disallow) {
      seenRule = true;
      if ((disallow[1] ?? '').trim() === '/') activeBots.forEach((b) => blocked.add(b));
      continue;
    }
    if (line.includes(':') && !/^Sitemap\s*:/i.test(line)) seenRule = true;
  }
  return [...blocked];
}

export async function auditDomain(rawDomain) {
  const domain = validatePublicDomain(rawDomain);
  if (!domain) throw new Error(`Invalid or blocked non-public target domain: "${rawDomain}"`);

  const [home, robots, llms, ucp, sec] = await Promise.all([
    probeEndpoint(`https://${domain}/`), probeEndpoint(`https://${domain}/robots.txt`),
    probeEndpoint(`https://${domain}/llms.txt`), probeEndpoint(`https://${domain}/.well-known/ucp`),
    probeEndpoint(`https://${domain}/.well-known/security.txt`),
  ]);
  if (home.status === 0) throw new Error(`Unable to reach https://${domain}/ within 8000ms`);

  let externalScripts = 0;
  let unpinnedScripts = 0;
  for (const m of home.text.matchAll(/<script\b[^>]*\bsrc\s*=\s*["']((?:https?:)?\/\/[^"'\s>]+)["'][^>]*>/gi)) {
    externalScripts += 1;
    if (!/\bintegrity\s*=\s*["']sha(?:256|384|512)-/i.test(m[0])) unpinnedScripts += 1;
  }
  const hasCsp = Boolean((home.headers.get('content-security-policy') ?? '').trim());
  const hasHsts = Boolean((home.headers.get('strict-transport-security') ?? '').trim());
  const overlays = OVERLAY_VENDORS.filter(([, re]) => re.test(home.text)).map(([name]) => name);
  const notHtml = (txt) => !/^\s*<!DOCTYPE\s+html|^\s*<html\b/i.test(txt);
  const hasLlmsTxt = llms.status === 200 && llms.text.trim().length > 20 && notHtml(llms.text);
  const hasUcp = ucp.status === 200 && ucp.text.trim().length > 2 && notHtml(ucp.text);
  const blockedAiCrawlers = robots.status === 200 ? detectBlockedAiCrawlers(robots.text) : [];
  const hasSecurityTxt = sec.status === 200 && /Contact\s*:/i.test(sec.text);

  const urgencyScore = Math.min(
    100,
    (overlays.length > 0 ? 35 : 0) + Math.min(25, unpinnedScripts * 5) + (!hasCsp ? 12 : 0) +
      (!hasHsts ? 5 : 0) + (!hasLlmsTxt ? 7 : 0) + (!hasUcp ? 8 : 0) +
      Math.min(10, blockedAiCrawlers.length * 3) + (!hasSecurityTxt ? 6 : 0),
  );

  return {
    domain, scannedAtIso: new Date().toISOString(), urgencyScore,
    pciDss643: { externalScripts, unpinnedScripts, hasCsp, hasHsts },
    eaaOverlay: { detected: overlays.length > 0, vendors: overlays },
    agenticCommerce: { hasLlmsTxt, hasUcpManifest: hasUcp, blockedAiCrawlers },
    euCra: { hasSecurityTxt },
    remediation: {
      auditUrl: 'https://nardia-tech.web.app/audit',
      shoppingAgentUrl: 'https://nardia-tech.web.app/shopping-agent',
      contactEmail: 'shahar.nardia@gmail.com',
    },
  };
}

async function main(argv) {
  const jsonMode = argv.includes('--json');
  const target = argv.find((arg) => !arg.startsWith('-'));
  if (!target || argv.includes('--help') || argv.includes('-h')) {
    process.stderr.write('Usage: npx nardia-audit <public-domain> [--json]\n');
    process.exitCode = (argv.includes('--help') || argv.includes('-h')) ? 0 : 1;
    return;
  }
  try {
    const r = await auditDomain(target);
    if (jsonMode) { process.stdout.write(`${JSON.stringify(r, null, 2)}\n`); return; }
    const bots = r.agenticCommerce.blockedAiCrawlers.join(', ') || 'None blocked';
    process.stdout.write([
      `\n=== Nardia Tech Compliance & Agentic Storefront Scorecard: ${r.domain} ===`,
      `Urgency Score: ${r.urgencyScore}/100`,
      `  [PCI-DSS 4.0.1 Req 6.4.3] Unpinned External Scripts: ${r.pciDss643.unpinnedScripts}/${r.pciDss643.externalScripts} | CSP: ${r.pciDss643.hasCsp ? 'PASS' : 'MISSING'} | HSTS: ${r.pciDss643.hasHsts ? 'PASS' : 'MISSING'}`,
      `  [FTC / EU EAA Overlays]   Discredited JS Widgets:    ${r.eaaOverlay.detected ? `CRITICAL (${r.eaaOverlay.vendors.join(', ')})` : 'CLEAN (None detected)'}`,
      `  [Agentic Commerce]        /llms.txt: ${r.agenticCommerce.hasLlmsTxt ? 'FOUND' : 'MISSING'} | /.well-known/ucp: ${r.agenticCommerce.hasUcpManifest ? 'FOUND' : 'MISSING'} | Blocked AI Bots: ${bots}`,
      `  [EU CRA Disclosure]       /.well-known/security.txt: ${r.euCra.hasSecurityTxt ? 'FOUND' : 'MISSING'}`,
      `\n48-Hour Done-For-You PR Remediation (Zero Meetings):`,
      `  -> PCI 6.4.3, EAA & EU CRA Hardening: ${r.remediation.auditUrl}`,
      `  -> OpenAI ACP & Google UCP Gateway:   ${r.remediation.shoppingAgentUrl}`,
      `  -> Async Engineering Desk:            ${r.remediation.contactEmail}\n`,
    ].join('\n'));
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    if (jsonMode) process.stdout.write(`${JSON.stringify({ error: msg }, null, 2)}\n`);
    else process.stderr.write(`nardia-audit error: ${msg}\n`);
    process.exitCode = 1;
  }
}

const entryArg = process.argv[1];
if (entryArg && import.meta.url === pathToFileURL(realpathSync(entryArg)).href) {
  void main(process.argv.slice(2));
}
