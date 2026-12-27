import { extractDomain, type PolicyMatchResult } from '../db/policy-store.js';
import { replaceBlocks, UNTRUSTED_CONTENT_NOTICE } from '../providers/shared.js';
import type {
  AuthSignals,
  MessageDetail,
  MessageHeader,
  MicrosoftAntispamSignals,
  RiskLevel,
  SecurityAnalysisResult,
  SecurityCategory,
} from '../types.js';

const RISKY_EXTENSIONS = new Set([
  'exe',
  'scr',
  'bat',
  'cmd',
  'ps1',
  'vbs',
  'js',
  'jse',
  'hta',
  'lnk',
  'iso',
  'img',
  'vhd',
  'docm',
  'xlsm',
  'pptm',
  'html',
  'htm',
  'svg',
  'jar',
  'msi',
]);

const SHORTENER_DOMAINS = new Set([
  'bit.ly',
  'tinyurl.com',
  't.co',
  'rb.gy',
  'cutt.ly',
  'is.gd',
  'shorturl.at',
  'ow.ly',
]);

const BRAND_KEYWORDS: Array<{ keyword: string; legitimateDomains: string[] }> = [
  { keyword: 'microsoft', legitimateDomains: ['microsoft.com', 'microsoftonline.com', 'office.com', 'live.com', 'outlook.com'] },
  { keyword: 'paypal', legitimateDomains: ['paypal.com'] },
  { keyword: 'apple', legitimateDomains: ['apple.com', 'icloud.com'] },
  { keyword: 'amazon', legitimateDomains: ['amazon.com', 'amazonaws.com'] },
  { keyword: 'google', legitimateDomains: ['google.com', 'accounts.google.com'] },
  { keyword: 'chase', legitimateDomains: ['chase.com'] },
  { keyword: 'bank of america', legitimateDomains: ['bankofamerica.com'] },
  { keyword: 'wells fargo', legitimateDomains: ['wellsfargo.com'] },
  { keyword: 'stripe', legitimateDomains: ['stripe.com'] },
  { keyword: 'github', legitimateDomains: ['github.com'] },
];

function getHeaderValues(headers: MessageHeader[], name: string): string[] {
  const target = name.toLowerCase();
  return headers.filter((h) => h.name.toLowerCase() === target).map((h) => h.value);
}

function domainMatches(domain: string | null, base: string): boolean {
  if (!domain) return false;
  const d = domain.toLowerCase();
  const b = base.toLowerCase();
  return d === b || d.endsWith(`.${b}`);
}

/**
 * Splits an Authentication-Results header at its semicolons, without comments and quoted strings. Servers copy the
 * envelope sender there, in which the sender can write anything. What follows one that does not end is dropped.
 */
function authSegments(header: string): string[] {
  const segments = [''];
  let depth = 0;
  let quoted = false;
  for (let i = 0; i < header.length; i += 1) {
    const char = header[i]!;
    if (char === '\\' && (quoted || depth > 0)) i += 1;
    else if (quoted) quoted = char !== '"';
    else if (char === '"' && depth === 0) quoted = true;
    else if (char === '(') {
      depth += 1;
      // A comment separates words
      segments[segments.length - 1] += ' ';
    }
    else if (char === ')' && depth > 0) depth -= 1;
    else if (depth > 0) continue;
    else if (char === ';') segments.push('');
    else segments[segments.length - 1] += char;
  }
  return segments;
}

/**
 * Reads the verdicts of the receiving server from the topmost Authentication-Results header. Lower
 * ones and ARC copies come from earlier hops or the sender, so they count neither for nor against.
 *
 * `authservId` is the receiving server's name (its subdomains match too, unless it has no dot), or null if unknown. Leave
 * it out only for services that always add this header themselves, as Microsoft and Gmail do.
 */
export function parseAuthSignals(headers: MessageHeader[], authservId?: string | null): AuthSignals {
  const receiverResults = getHeaderValues(headers, 'Authentication-Results');
  const receiver = (receiverResults[0] ?? '').toLowerCase();

  const segments = authSegments(receiver);
  const matchField = (field: string): string | undefined => {
    const pattern = new RegExp(`^\\s*${field}\\s*=\\s*([a-z]+)`);
    const found = segments.flatMap((segment) => pattern.exec(segment)?.[1] ?? []);
    // There is one result for the From domain. If there are several, one may come from a sender address without quotes
    const strict = field === 'dmarc' || field === 'compauth';
    return (strict ? found.find((verdict) => !verdict.endsWith('pass')) : undefined) ?? found[0];
  };

  const spfRaw = matchField('spf');
  const dkimRaw = matchField('dkim');
  const dmarcRaw = matchField('dmarc');

  const spf: AuthSignals['spf'] =
    spfRaw === 'pass' || spfRaw === 'fail' || spfRaw === 'softfail' || spfRaw === 'neutral' || spfRaw === 'none'
      ? spfRaw
      : 'unknown';
  const dkim: AuthSignals['dkim'] =
    dkimRaw === 'pass' || dkimRaw === 'fail' || dkimRaw === 'none' ? dkimRaw : 'unknown';
  const dmarc: AuthSignals['dmarc'] =
    dmarcRaw === 'pass' || dmarcRaw === 'fail' || dmarcRaw === 'bestguesspass' || dmarcRaw === 'none'
      ? dmarcRaw
      : 'unknown';

  const compauthRaw = matchField('compauth');
  const compauth: AuthSignals['compauth'] =
    compauthRaw === 'pass' || compauthRaw === 'softpass' || compauthRaw === 'fail' || compauthRaw === 'none'
      ? compauthRaw
      : 'unknown';

  // SPF/DKIM alone only authenticate the envelope or signing domain; DMARC and compauth tie the
  // result to the visible From domain.
  const issuer = receiver.match(/^\s*([^\s;()=]+)(?=\s|;|$)/)?.[1] ?? null;
  const isReceiver = (id: string) =>
    id.includes('.') ? domainMatches(issuer, id) : issuer === id.toLowerCase();
  const fromReceiver = authservId === undefined || (authservId !== null && isReceiver(authservId));
  const fromDomainVerified = fromReceiver && (dmarc === 'pass' || dmarc === 'bestguesspass' || compauth === 'pass');

  return {
    spf,
    dkim,
    dmarc,
    compauth,
    fromDomainVerified,
    rawAuthenticationResults: receiverResults[0] ?? getHeaderValues(headers, 'ARC-Authentication-Results')[0],
  };
}

export function parseMicrosoftAntispamSignals(headers: MessageHeader[]): MicrosoftAntispamSignals {
  const forefront = getHeaderValues(headers, 'X-Forefront-Antispam-Report')[0];
  const msAntispam = getHeaderValues(headers, 'X-Microsoft-Antispam')[0];
  const combined = [forefront, msAntispam].filter(Boolean).join(';');

  const sclMatch = combined.match(/\bSCL:(-?\d+)/i);
  const pclMatch = combined.match(/\bPCL:(\d+)/i);
  const bclMatch = combined.match(/\bBCL:(\d+)/i);
  const catMatch = combined.match(/\bCAT:([A-Z0-9,]+)/i);

  return {
    scl: sclMatch?.[1] !== undefined ? Number.parseInt(sclMatch[1], 10) : undefined,
    pcl: pclMatch?.[1] !== undefined ? Number.parseInt(pclMatch[1], 10) : undefined,
    bcl: bclMatch?.[1] !== undefined ? Number.parseInt(bclMatch[1], 10) : undefined,
    categories: catMatch?.[1] ? catMatch[1].split(',').filter(Boolean) : [],
    rawForefront: forefront,
  };
}

/** Matches a brand as a whole word, also splitting camelCase ("AppleID"), so "Purchase" is not "chase". */
function mentionsBrand(displayName: string, keyword: string): boolean {
  const pattern = new RegExp(`(?<!\\p{L})${keyword}(?!\\p{L})`, 'iu');
  return pattern.test(displayName) || pattern.test(displayName.replace(/(\p{Ll})(\p{Lu})/gu, '$1 $2'));
}

/**
 * Finds the links as /<a\b[^>]*href\s*=\s*["']([^"']+)["'][^>]*>([\s\S]*?)<\/a>/gi would, but in
 * linear time: on a crafted message that pattern searches the rest again from every "<a".
 */
function* findAnchors(html: string): Generator<{ href: string; content: string }> {
  const open = /<a\b/gi;
  const value = /([^"']+)["']/y;
  const close = /<\/a>/gi;
  let lastClose = -1;
  for (const match of html.matchAll(close)) lastClose = match.index;
  let start: RegExpExecArray | null;
  while ((start = open.exec(html)) !== null) {
    const tagEnd = html.indexOf('>', start.index);
    if (tagEnd < 0 || start.index > lastClose) return;
    // Without a match, the tags that start before tagEnd have none either
    open.lastIndex = tagEnd;
    const hrefs = [...html.slice(start.index + 2, tagEnd).matchAll(/href\s*=\s*["']/gi)];
    for (const href of hrefs.reverse()) {
      value.lastIndex = start.index + 2 + href.index + href[0].length;
      const found = value.exec(html);
      const contentStart = found ? html.indexOf('>', value.lastIndex) + 1 : 0;
      if (!found || contentStart === 0 || contentStart > lastClose) continue;
      close.lastIndex = contentStart;
      const end = close.exec(html)!;
      yield { href: found[1]!, content: html.slice(contentStart, end.index) };
      open.lastIndex = close.lastIndex;
      break;
    }
  }
}

/** As /<input[^>]+type\s*=\s*["']password["']/i would, but looks at each tag only once. */
function hasPasswordInput(html: string): boolean {
  const open = /<input/gi;
  let start: RegExpExecArray | null;
  while ((start = open.exec(html)) !== null) {
    const tagEnd = html.indexOf('>', start.index);
    const end = tagEnd < 0 ? html.length : tagEnd;
    if (/type\s*=\s*["']password["']/i.test(html.slice(start.index + 7, end))) return true;
    open.lastIndex = end;
  }
  return false;
}

function extractAnchorMismatches(html: string): {
  mismatchedAnchors: number;
  ipLinks: number;
  shortenerLinks: number;
  punycodeLinks: number;
  hasPasswordForm: boolean;
} {
  let mismatchedAnchors = 0;
  let ipLinks = 0;
  let shortenerLinks = 0;
  let punycodeLinks = 0;

  for (const anchor of findAnchors(html)) {
    const href = anchor.href.trim();
    const text = replaceBlocks(anchor.content, /<(?=[^>])/g, />/g, '').trim();

    let hrefHost = '';
    try {
      const parsed = new URL(href);
      hrefHost = parsed.hostname.toLowerCase();
    } catch {
      continue;
    }

    if (/^\d{1,3}(\.\d{1,3}){3}$/.test(hrefHost)) {
      ipLinks += 1;
    }
    if (SHORTENER_DOMAINS.has(hrefHost)) {
      shortenerLinks += 1;
    }
    if (hrefHost.includes('xn--')) {
      punycodeLinks += 1;
    }

    // Check if visible anchor text looks like a URL pointing to a different domain
    const textUrlMatch = text.match(/https?:\/\/([a-z0-9.-]+\.[a-z]{2,})/i) ??
      text.match(/^([a-z0-9.-]+\.[a-z]{2,})(?:\/|$)/i);
    if (textUrlMatch?.[1]) {
      const displayedHost = textUrlMatch[1].toLowerCase();
      if (
        displayedHost !== hrefHost &&
        !hrefHost.endsWith(`.${displayedHost}`) &&
        !displayedHost.endsWith(`.${hrefHost}`)
      ) {
        mismatchedAnchors += 1;
      }
    }
  }

  const hasPasswordForm = hasPasswordInput(html);
  return { mismatchedAnchors, ipLinks, shortenerLinks, punycodeLinks, hasPasswordForm };
}

function checkAttachments(attachments: MessageDetail['attachments']): { risky: string[]; doubleExt: string[] } {
  const risky: string[] = [];
  const doubleExt: string[] = [];

  for (const att of attachments) {
    const lower = att.name.toLowerCase().trim();
    const parts = lower.split('.').filter(Boolean);
    if (parts.length >= 2) {
      const ext = parts[parts.length - 1] ?? '';
      if (RISKY_EXTENSIONS.has(ext)) {
        risky.push(att.name);
      }
      if (parts.length >= 3) {
        const prev = parts[parts.length - 2] ?? '';
        const commonDocs = new Set(['pdf', 'doc', 'docx', 'xls', 'xlsx', 'jpg', 'png', 'txt', 'csv']);
        if (commonDocs.has(prev) && RISKY_EXTENSIONS.has(ext)) {
          doubleExt.push(att.name);
        }
      }
    }
  }

  return { risky, doubleExt };
}

function extractReturnPathDomain(headers: MessageHeader[]): string | null {
  const raw = getHeaderValues(headers, 'Return-Path')[0];
  if (!raw) return null;
  const cleaned = raw.replace(/[<>]/g, '').trim();
  return extractDomain(cleaned);
}

/**
 * Deterministic spam, phishing, and spoofing analyzer.
 * Never fetches external URLs and never executes or extracts attachments.
 */
export function analyzeMessageSecurity(
  account: string,
  message: MessageDetail,
  policyMatch: PolicyMatchResult,
  authservId?: string | null
): SecurityAnalysisResult {
  const headers = message.internetMessageHeaders ?? [];
  const auth = parseAuthSignals(headers, authservId);
  const ms = parseMicrosoftAntispamSignals(headers);

  const signals: string[] = [];
  const warnings: string[] = [];
  let score = 0;

  const fromEmail = message.from?.address?.toLowerCase() ?? '';
  const fromName = message.from?.name ?? '';
  const fromDomain = extractDomain(fromEmail);
  const authFailed = auth.dmarc === 'fail' || auth.spf === 'fail' || auth.dkim === 'fail';

  // 1. Policy list cross-check (with spoofing protection!)
  const matchedRules = [...policyMatch.matchedBlocklist, ...policyMatch.matchedAllowlist].map((r) => ({
    id: r.id,
    listType: r.listType,
    matchField: r.matchField,
    pattern: r.pattern,
  }));

  let allowlistSpoofed = false;
  if (policyMatch.outcome === 'blocklist') {
    signals.push('matched_blocklist');
    score += 75;
  } else if (policyMatch.outcome === 'allowlist') {
    if (authFailed) {
      allowlistSpoofed = true;
      signals.push('allowlist_sender_auth_failed_spoofing');
      warnings.push('CRITICAL: Sender matches allowlist, but SPF/DKIM/DMARC failed. Possible spoofing attack.');
      score += 90;
    } else if (auth.fromDomainVerified) {
      signals.push('matched_allowlist_verified');
      score -= 30;
    } else {
      signals.push('matched_allowlist_unverified');
      warnings.push('Sender matches allowlist, but its From domain could not be authenticated; no trust was granted.');
    }
  }

  // 2. Email authentication signals
  if (auth.dmarc === 'fail') {
    signals.push('dmarc_failed');
    score += 30;
  }
  if (auth.spf === 'fail') {
    signals.push('spf_failed');
    score += 20;
  } else if (auth.spf === 'softfail') {
    signals.push('spf_softfail');
    score += 8;
  }
  if (auth.dkim === 'fail') {
    signals.push('dkim_failed');
    score += 20;
  }

  // 3. Microsoft antispam / phishing header signals
  if (ms.scl !== undefined) {
    if (ms.scl >= 7) {
      signals.push(`ms_scl_high_${ms.scl}`);
      score += 45;
    } else if (ms.scl >= 5) {
      signals.push(`ms_scl_spam_${ms.scl}`);
      score += 30;
    }
  }
  if (ms.pcl !== undefined && ms.pcl >= 4) {
    signals.push(`ms_pcl_phishing_${ms.pcl}`);
    score += 40;
  }
  if (ms.bcl !== undefined && ms.bcl >= 7) {
    signals.push(`ms_bcl_bulk_${ms.bcl}`);
    score += 20;
  }
  if (ms.categories.some((c) => c === 'HPHSH' || c === 'PHSH')) {
    signals.push('ms_cat_phishing');
    score += 45;
  }
  if (ms.categories.includes('SPM')) {
    signals.push('ms_cat_spam');
    score += 25;
  }

  // 4. Sender / Reply-To / Return-Path mismatches & spoofing cues
  const replyToDomains = message.replyTo.map((r) => extractDomain(r.address)).filter((d): d is string => Boolean(d));
  if (fromDomain && replyToDomains.some((d) => !domainMatches(d, fromDomain) && !domainMatches(fromDomain, d))) {
    signals.push('reply_to_domain_mismatch');
    warnings.push('Reply-To domain differs from From domain.');
    score += 22;
  }

  const returnPathDomain = extractReturnPathDomain(headers);
  if (fromDomain && returnPathDomain && !domainMatches(returnPathDomain, fromDomain) && !domainMatches(fromDomain, returnPathDomain)) {
    signals.push('return_path_domain_mismatch');
    score += 10;
  }

  if (fromDomain?.includes('xn--')) {
    signals.push('sender_punycode_domain');
    warnings.push('Sender domain uses Punycode (IDN) which can disguise lookalike characters.');
    score += 35;
  }

  // Display name brand impersonation check
  for (const brand of BRAND_KEYWORDS) {
    if (mentionsBrand(fromName, brand.keyword) && !brand.legitimateDomains.some((d) => domainMatches(fromDomain, d))) {
      signals.push(`brand_display_name_impersonation_${brand.keyword.replace(/\s+/g, '_')}`);
      warnings.push(`Display name references '${brand.keyword}' from non-official domain '${fromDomain ?? 'unknown'}'.`);
      score += 32;
      break;
    }
  }

  // 5. HTML link deception checks
  if (message.bodyFormat === 'html' && message.body) {
    const htmlChecks = extractAnchorMismatches(message.body);
    if (htmlChecks.mismatchedAnchors > 0) {
      signals.push(`anchor_text_url_mismatch_${htmlChecks.mismatchedAnchors}`);
      warnings.push('HTML contains link(s) whose visible URL text differs from the actual href domain.');
      score += 35;
    }
    if (htmlChecks.ipLinks > 0) {
      signals.push('bare_ip_link');
      score += 25;
    }
    if (htmlChecks.shortenerLinks > 0) {
      signals.push('url_shortener_present');
      score += 10;
    }
    if (htmlChecks.punycodeLinks > 0) {
      signals.push('punycode_link_present');
      score += 30;
    }
    if (htmlChecks.hasPasswordForm) {
      signals.push('embedded_password_form');
      warnings.push('Email HTML contains an embedded password input form.');
      score += 45;
    }
  }

  // 6. Risky attachment checks
  const attChecks = checkAttachments(message.attachments);
  if (attChecks.doubleExt.length > 0) {
    signals.push('double_extension_attachment');
    warnings.push(`Suspicious double-extension attachment(s): ${attChecks.doubleExt.join(', ')}`);
    score += 50;
  } else if (attChecks.risky.length > 0) {
    signals.push('risky_attachment_extension');
    warnings.push(`High-risk attachment type(s): ${attChecks.risky.join(', ')}`);
    score += 25;
  }

  if (message.structureUnreadable) {
    signals.push('unreadable_structure');
    warnings.push('The parts of this message could not be read, so it may have attachments that are not listed.');
    score += 50;
  }

  const boundedScore = Math.max(0, Math.min(100, score));

  let riskLevel: RiskLevel;
  let category: SecurityCategory;
  let recommendedAction: SecurityAnalysisResult['recommendedAction'];

  if (allowlistSpoofed) {
    riskLevel = 'critical';
    category = 'spoofing_critical';
    recommendedAction = 'alert_spoofing_and_quarantine';
  } else if (policyMatch.outcome === 'blocklist') {
    riskLevel = 'high';
    category = 'blocklisted';
    recommendedAction = 'move_to_junk';
  } else if (policyMatch.outcome === 'allowlist' && auth.fromDomainVerified && boundedScore < 30) {
    riskLevel = 'low';
    category = 'trusted';
    recommendedAction = 'keep_in_inbox';
  } else if (boundedScore >= 75) {
    riskLevel = 'critical';
    category = 'phishing_suspected';
    recommendedAction = 'move_to_junk_and_tag';
  } else if (boundedScore >= 50) {
    riskLevel = 'high';
    const hasPhishSignal = signals.some(
      (s) =>
        s.includes('phishing') ||
        s.includes('impersonation') ||
        s.includes('mismatch') ||
        s.includes('password_form') ||
        s.includes('double_extension') ||
        s.includes('punycode') ||
        s.includes('dmarc_failed')
    );
    category = hasPhishSignal ? 'phishing_suspected' : 'spam_suspected';
    recommendedAction = hasPhishSignal ? 'move_to_junk_and_tag' : 'move_to_junk';
  } else if (boundedScore >= 25) {
    riskLevel = 'medium';
    category = ms.bcl !== undefined && ms.bcl >= 7 ? 'bulk_marketing' : 'spam_suspected';
    recommendedAction = 'review';
  } else {
    riskLevel = 'low';
    category = ms.bcl !== undefined && ms.bcl >= 7 ? 'bulk_marketing' : 'normal';
    recommendedAction = 'keep_in_inbox';
  }

  return {
    account,
    messageId: message.id,
    riskLevel,
    category,
    score: boundedScore,
    auth,
    microsoftSignals: ms,
    policyMatch: policyMatch.outcome,
    matchedRules,
    signals,
    warnings,
    recommendedAction,
    untrustedContentNotice: UNTRUSTED_CONTENT_NOTICE,
  };
}
