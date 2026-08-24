// masking.js
//
// competitive-roadmap.md Task C (Real User Monitoring), added 2026-08-24 -
// browser telemetry routinely captures user IPs/URLs with query params that
// can carry PII, so this needs the same masking pipeline as every other
// SDK, not a separate, weaker path (that task's own explicit requirement).
//
// This is a verbatim copy of owl24-js/masking.js (Task 8, todolist.md) -
// that file has zero Node-specific APIs (no `require`, `Buffer`, `process`,
// filesystem/network calls), so it runs unmodified in a browser. Keep the
// two files in sync if the detection logic ever changes - see
// owl24-js/masking.js's own header for the full category rationale
// (PCI-DSS cards with Luhn validation, gitleaks-derived secret prefixes,
// IBAN/MOD-97, US routing numbers, IP truncation, RFC1918 detection,
// customer-configurable field-name denylist).

// --- PCI-DSS payment cards ---------------------------------------------
const CARD_CANDIDATE_RE = /\b(?:\d[ -]?){13,19}\b/g;
const CARD_BRAND_RE = /^(4\d{12}(?:\d{3})?|5[1-5]\d{14}|2(?:22[1-9]|2[3-9]\d|[3-6]\d{2}|7[01]\d|720)\d{12}|3[47]\d{13}|6(?:011|5\d{2})\d{12})$/;

function luhnValid(digits) {
  let sum = 0;
  let alternate = false;
  for (let i = digits.length - 1; i >= 0; i--) {
    let n = digits.charCodeAt(i) - 48;
    if (alternate) {
      n *= 2;
      if (n > 9) n -= 9;
    }
    sum += n;
    alternate = !alternate;
  }
  return sum % 10 === 0;
}

function maskCard(match) {
  const digits = match.replace(/[ -]/g, '');
  if (!CARD_BRAND_RE.test(digits) || !luhnValid(digits)) return match;
  return digits.slice(0, 6) + '*'.repeat(digits.length - 10) + digits.slice(-4);
}

// --- Secrets & credentials ----------------------------------------------
const SECRET_PATTERNS = [
  { name: 'aws_access_key', re: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g },
  { name: 'github_token', re: /\bgh[pousr]_[A-Za-z0-9]{36,}\b/g },
  { name: 'github_pat', re: /\bgithub_pat_[A-Za-z0-9_]{22,}\b/g },
  { name: 'slack_token', re: /\bxox[baprs]-[A-Za-z0-9-]{10,}(?![A-Za-z0-9-])/g },
  { name: 'stripe_key', re: /\bsk_(?:live|test)_[A-Za-z0-9]{16,}\b/g },
  { name: 'pem_private_key', re: /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----/g },
];

const BEARER_JWT_RE = /\bBearer\s+eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+(?![A-Za-z0-9_-])/g;

const SENSITIVE_KEY_NAME_RE = /password|secret|token|api[_-]?key|credential|authorization/i;

// --- Financial / banking -------------------------------------------------
const IBAN_CANDIDATE_RE = /\b[A-Z]{2}\d{2}[A-Z0-9]{11,30}\b/g;

function mod97(numericString) {
  let remainder = 0;
  for (let i = 0; i < numericString.length; i++) {
    remainder = (remainder * 10 + (numericString.charCodeAt(i) - 48)) % 97;
  }
  return remainder;
}

function ibanNumeric(iban) {
  const rearranged = iban.slice(4) + iban.slice(0, 4);
  let numeric = '';
  for (const ch of rearranged) {
    numeric += ch >= 'A' && ch <= 'Z' ? String(ch.charCodeAt(0) - 55) : ch;
  }
  return numeric;
}

function ibanValid(iban) {
  return mod97(ibanNumeric(iban)) === 1;
}

function maskIban(match) {
  const iban = match.toUpperCase();
  if (!ibanValid(iban)) return match;
  const country = iban.slice(0, 2);
  const bban = iban.slice(4).replace(/./g, '0');
  const remainder = mod97(ibanNumeric(country + '00' + bban));
  const checkDigits = String(98 - remainder).padStart(2, '0');
  return country + checkDigits + bban;
}

const ROUTING_CANDIDATE_RE = /\b\d{9}\b/g;
const ROUTING_WEIGHTS = [3, 7, 1, 3, 7, 1, 3, 7, 1];

function routingValid(digits) {
  let sum = 0;
  for (let i = 0; i < 9; i++) sum += (digits.charCodeAt(i) - 48) * ROUTING_WEIGHTS[i];
  return sum % 10 === 0;
}

// --- Location / geolocation -----------------------------------------------
const IPV4_RE = /\b(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})\b/g;
const IPV6_RE = /\b([0-9A-Fa-f]{1,4}:){7}[0-9A-Fa-f]{1,4}\b/g;

function truncateIpv4(match, o1, o2, o3) {
  if ([o1, o2, o3, match.split('.')[3]].some((o) => Number(o) > 255)) return match;
  return `${o1}.${o2}.${o3}.0`;
}

function truncateIpv6(match) {
  const groups = match.split(':');
  return groups.slice(0, 3).concat(['0', '0', '0', '0', '0']).join(':');
}

// --- Internal network topology --------------------------------------------
const PRIVATE_IPV4_RANGES = [
  ['10.0.0.0', 8],
  ['172.16.0.0', 12],
  ['192.168.0.0', 16],
  ['127.0.0.0', 8],
  ['169.254.0.0', 16],
];

function ipv4ToInt(ip) {
  return ip.split('.').reduce((acc, octet) => (acc << 8) + Number(octet), 0) >>> 0;
}

function isPrivateIPv4(ip) {
  const ipInt = ipv4ToInt(ip);
  return PRIVATE_IPV4_RANGES.some(([base, bits]) => {
    const mask = bits === 0 ? 0 : (0xffffffff << (32 - bits)) >>> 0;
    return (ipInt & mask) === (ipv4ToInt(base) & mask);
  });
}

const DEFAULT_INTERNAL_HOSTNAME_SUFFIXES = ['.internal', '.svc.cluster.local', '.corp'];

// --- Customer-configurable field-name allow/deny list ---------------------
const DEFAULT_SENSITIVE_FIELD_NAME_PATTERNS = [
  /password/i, /secret/i, /token/i, /api[_-]?key/i, /credential/i, /authorization/i,
  /\bssn\b/i, /social[_-]?security/i, /\bpin\b/i,
  /\bbalance\b/i, /account[_-]?number/i, /routing[_-]?number/i, /credit[_-]?score/i,
  /\bdob\b/i, /date[_-]?of[_-]?birth/i,
];

function escapeRegexLiteral(s) {
  return s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

function compileWildcard(pattern) {
  const escaped = pattern.split('*').map(escapeRegexLiteral).join('.*');
  return new RegExp(`^${escaped}$`, 'i');
}

let customFieldNamePatterns = [];
let internalHostnameSuffixes = DEFAULT_INTERNAL_HOSTNAME_SUFFIXES;
let hostnameSuffixRegexes = buildHostnameSuffixRegexes(internalHostnameSuffixes);

function buildHostnameSuffixRegexes(suffixes) {
  return suffixes.map((suffix) => new RegExp(`\\b[\\w-]+(?:\\.[\\w-]+)*${escapeRegexLiteral(suffix)}\\b`, 'gi'));
}

function configureMasking({ maskFields = [], internalHostnameSuffixes: extraSuffixes = [] } = {}) {
  customFieldNamePatterns = maskFields.map(compileWildcard);
  internalHostnameSuffixes = DEFAULT_INTERNAL_HOSTNAME_SUFFIXES.concat(extraSuffixes);
  hostnameSuffixRegexes = buildHostnameSuffixRegexes(internalHostnameSuffixes);
}

function isSensitiveFieldName(name) {
  return DEFAULT_SENSITIVE_FIELD_NAME_PATTERNS.some((re) => re.test(name)) ||
    customFieldNamePatterns.some((re) => re.test(name));
}

const PHONE_RE = /\b(\+?\d{1,3}[-.\s]?)?\(?\d{3}\)?[-.\s]?\d{3}[-.\s]?\d{4}\b/g;

function maskSensitiveData(text) {
  if (typeof text !== 'string') return text;

  let masked = text.replace(/[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}/g, '[EMAIL_MASKED]');

  for (const { re } of SECRET_PATTERNS) {
    masked = masked.replace(re, '[SECRET_MASKED]');
  }

  masked = masked
    .replace(BEARER_JWT_RE, '[TOKEN_MASKED]')
    .replace(CARD_CANDIDATE_RE, maskCard)
    .replace(IBAN_CANDIDATE_RE, maskIban)
    .replace(ROUTING_CANDIDATE_RE, (m) => (routingValid(m) ? '[ROUTING_MASKED]' : m))
    .replace(IPV4_RE, truncateIpv4)
    .replace(IPV6_RE, truncateIpv6);

  for (const re of hostnameSuffixRegexes) {
    masked = masked.replace(re, '[HOSTNAME_MASKED]');
  }

  masked = masked.replace(PHONE_RE, '[PHONE_MASKED]');

  return masked;
}

export {
  maskSensitiveData,
  isSensitiveFieldName,
  configureMasking,
  luhnValid,
  ibanValid,
  routingValid,
  isPrivateIPv4,
  SENSITIVE_KEY_NAME_RE,
};
