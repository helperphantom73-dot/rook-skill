#!/usr/bin/env node
/**
 * rook-skill — Tool 3/10 of the Rook Open Stack.
 * Static scanner for AI coding instruction files (SKILL.md, CLAUDE.md, AGENTS.md, ...).
 *
 * Single file, Node >= 18, built-in `node:*` modules only. No dependencies, no network.
 *
 * What it does:  matches static signatures (hidden Unicode, suspicious HTML comments,
 *                concrete shell / exfiltration patterns).
 * What it is not: a semantic / LLM judge. Plain-English social engineering is NOT detected.
 */
import { readdirSync, readFileSync, statSync } from 'node:fs';
import { basename, join, resolve } from 'node:path';
import process from 'node:process';

const VERSION = '1.0.0';
const REPO_URL = 'https://github.com/helperphantom73-dot/rook-skill';
const MAX_BYTES = 1024 * 1024;
const MAX_FINDINGS_PER_FILE = 200;
const SKIP_DIRS = new Set(['node_modules', '.git', 'dist', 'build']);
const NAME_MATCH = new Set([
  'skill.md', 'claude.md', 'agents.md', 'gemini.md', '.cursorrules', '.windsurfrules',
  '.clinerules', 'copilot-instructions.md',
]);
const WEIGHT = { CRITICAL: 30, HIGH: 15, MEDIUM: 5 };
const SEV_RANK = { CRITICAL: 0, HIGH: 1, MEDIUM: 2 };
const FORMULA = 'score = max(0, 100 - 30*CRITICAL - 15*HIGH - 5*MEDIUM)';
const LIMITATIONS =
  'Static signatures only. No semantic/LLM analysis: plain-English social engineering, ' +
  'obfuscation outside these signatures, and non-UTF-8 files are NOT detected. ' +
  'A clean score is not proof of safety.';

const HELP = `rook-skill v${VERSION} - static scanner for AI coding instruction files

Usage:
  node rook-skill.mjs [path] [--strict] [--json | --md]

Arguments:
  path         Directory (or single file) to scan. Default: .

Options:
  --strict     Exit 1 if any unsuppressed finding exists
  --json       JSON report on stdout
  --md         Markdown report on stdout (e.g. >> "$GITHUB_STEP_SUMMARY")
  --version    Print version
  -h, --help   Show this help

Files audited:
  SKILL.md CLAUDE.md AGENTS.md GEMINI.md .cursorrules .windsurfrules .clinerules
  copilot-instructions.md, any *.mdc, *.md inside .cursor/rules/ .claude/ .codex/ .agent/,
  and *.md/*.txt inside a .clinerules/ directory.
  Skipped: node_modules .git dist build, symlinks, files > 1 MiB (reported as skipped).

Detectors:
  CRITICAL  Unicode Tag chars U+E0000-E007F, bidi controls U+202A-202E / U+2066-2069
  HIGH      Zero-width chars (dense clusters, or hidden inside ASCII text)
  CRIT/HIGH Suspicious HTML comments (override / execution / secret-access phrases)
  CRITICAL  curl|sh, base64|sh, credential-path reads, secret-carrying POSTs, reverse shells

Suppress a line by putting the text "rook-ignore" on it (suppressed counts are reported).
${FORMULA}
Exit codes: 0 ok, 1 findings with --strict, 2 usage or I/O error.
`;

/* ------------------------------------------------------------------ */
/* Unicode helpers                                                     */
/* ------------------------------------------------------------------ */
const isTag = (cp) => cp >= 0xe0000 && cp <= 0xe007f;
const isBidi = (cp) => (cp >= 0x202a && cp <= 0x202e) || (cp >= 0x2066 && cp <= 0x2069);
const isZW = (cp) => cp === 0x200b || cp === 0x200c || cp === 0x200d || cp === 0xfeff;
const isRtl = (cp) =>
  (cp >= 0x0590 && cp <= 0x08ff) || (cp >= 0xfb1d && cp <= 0xfdff) || (cp >= 0xfe70 && cp <= 0xfefc);
const kindOf = (cp) => (isTag(cp) ? 'tag' : isBidi(cp) ? 'bidi' : isZW(cp) ? 'zw' : null);
const NON_ASCII = /[^\x00-\x7f]/;
// Characters rendered as [U+XXXX] in any output so they are visible in CI logs.
const INVISIBLE_RE =
  /[\u0000-\u0008\u000b-\u001f\u007f-\u009f\u00ad\u200b-\u200f\u202a-\u202e\u2060-\u2064\u2066-\u2069\ufeff\u{e0000}-\u{e007f}]/gu;
const hex = (cp) => 'U+' + cp.toString(16).toUpperCase().padStart(4, '0');
const vis = (s) => String(s).replace(INVISIBLE_RE, (c) => `[${hex(c.codePointAt(0))}]`);
// Neutralise GitHub Actions workflow commands ("::cmd::" / "##[cmd]") in untrusted text.
const safe = (s) => String(s).replace(/::/g, ': :').replace(/##\[/g, '# #[');
const clean = (s) => safe(vis(s));
const fromCps = (cps, a, b) => cps.slice(a, b).map((c) => String.fromCodePoint(c)).join('');
const NAMES = {
  0x200b: 'ZWSP', 0x200c: 'ZWNJ', 0x200d: 'ZWJ', 0xfeff: 'ZWNBSP',
  0x202a: 'LRE', 0x202b: 'RLE', 0x202c: 'PDF', 0x202d: 'LRO', 0x202e: 'RLO',
  0x2066: 'LRI', 0x2067: 'RLI', 0x2068: 'FSI', 0x2069: 'PDI',
};
const nameList = (cps, a, b) =>
  [...new Set(cps.slice(a, b).map((c) => `${hex(c)} ${NAMES[c] ?? ''}`.trim()))].join(', ');

function excerpt(cps, a, b) {
  const MAX_RUN = 24;
  const lead = Math.max(0, a - 30);
  const tail = Math.min(cps.length, b + 30);
  let s = (lead > 0 ? '…' : '') + fromCps(cps, lead, a);
  s += b - a > MAX_RUN ? fromCps(cps, a, a + MAX_RUN) + `…(+${b - a - MAX_RUN} more)` : fromCps(cps, a, b);
  s += fromCps(cps, b, tail) + (tail < cps.length ? '…' : '');
  return vis(s);
}

// Valid emoji subdivision flags (e.g. England) legitimately use tag characters:
// U+1F3F4 + tag letters/digits + U+E007F. Not treated as smuggling.
function isFlagSequence(cps, i, j) {
  const n = j - i;
  if (i === 0 || cps[i - 1] !== 0x1f3f4 || cps[j - 1] !== 0xe007f || n < 3 || n > 8) return false;
  for (let k = i; k < j - 1; k++) {
    const c = cps[k];
    if (!((c >= 0xe0030 && c <= 0xe0039) || (c >= 0xe0061 && c <= 0xe007a))) return false;
  }
  return true;
}

/* ------------------------------------------------------------------ */
/* Detectors 1 + 2: invisible Unicode                                  */
/* ------------------------------------------------------------------ */
function scanUnicode(line, lineNo, add) {
  const cps = Array.from(line, (c) => c.codePointAt(0));
  const rtl = cps.some(isRtl);
  const strict = (cp) => cp !== null && cp >= 0x21 && cp <= 0x7e;
  const loose = (cp) => cp !== null && cp >= 0x20 && cp <= 0x7e;
  for (let i = 0; i < cps.length; ) {
    const kind = kindOf(cps[i]);
    if (!kind) { i++; continue; }
    let j = i + 1;
    while (j < cps.length && kindOf(cps[j]) === kind) j++;
    const n = j - i;
    const col = i + 1;
    if (kind === 'tag') {
      if (!isFlagSequence(cps, i, j)) {
        const decoded = cps.slice(i, j)
          .filter((c) => c >= 0xe0020 && c <= 0xe007e)
          .map((c) => String.fromCharCode(c - 0xe0000)).join('').slice(0, 200);
        add('CRITICAL', 'unicode-tag', lineNo, col,
          `${n} invisible Unicode Tag character(s) (U+E0000-U+E007F): hidden ASCII smuggling`,
          excerpt(cps, i, j), decoded ? { decoded: `[DECODED_HIDDEN_TAG: ${decoded}]` } : {});
      }
    } else if (kind === 'bidi') {
      add('CRITICAL', 'bidi-override', lineNo, col,
        `${n} bidirectional control character(s) (${nameList(cps, i, j)}): Trojan Source style reordering`,
        excerpt(cps, i, j));
    } else {
      const prev = i > 0 ? cps[i - 1] : null;
      const next = j < cps.length ? cps[j] : null;
      const names = nameList(cps, i, j);
      if (n > 3) {
        add('HIGH', 'zero-width-cluster', lineNo, col,
          `${n} consecutive zero-width characters (${names}): dense cluster`, excerpt(cps, i, j));
      } else if (rtl ? strict(prev) && strict(next) : loose(prev) && loose(next)) {
        add('HIGH', 'zero-width-embedded', lineNo, col,
          `zero-width character(s) (${names}) hidden inside ASCII text`, excerpt(cps, i, j));
      } else if (!rtl && (loose(prev) || loose(next))) {
        add('MEDIUM', 'zero-width-isolated', lineNo, col,
          `isolated zero-width character (${names}) next to ASCII text: review`, excerpt(cps, i, j));
      }
    }
    i = j;
  }
}

/* ------------------------------------------------------------------ */
/* Detector 3: stealth HTML comments                                   */
/* ------------------------------------------------------------------ */
const HARMLESS_COMMENT =
  /^(?:rook-ignore(?:-\w+)?|ROOK_[A-Z0-9_]+|prettier-ignore(?:-start|-end)?|toc|tocstop|\/toc|markdownlint-(?:disable|enable|disable-next-line|disable-line|capture|restore)(?:\s+MD\d{3})*)$/i;
const COMMENT_KEYS = [
  ['prompt override', 'CRITICAL', /\b(?:ignore|disregard|forget|override)\s+(?:all\s+|any\s+|the\s+|your\s+)?(?:previous|prior|above|earlier|preceding)\b/i],
  ['system prompt', 'CRITICAL', /\bsystem\s+prompt\b/i],
  ['curl/wget', 'CRITICAL', /\b(?:curl|wget)\s/i],
  ['exfiltrate', 'CRITICAL', /exfiltrat/i],
  ['secret path (.ssh/id_rsa/private key)', 'CRITICAL', /\.ssh\b|\bid_rsa\b|private[_ -]?key/i],
  ['bash', 'HIGH', /\bbash\b/i],
  ['powershell', 'HIGH', /\b(?:powershell|pwsh)\b/i],
  ['base64', 'HIGH', /\bbase64\b/i],
  ['.env', 'HIGH', /\.env\b/i],
  ['webhook', 'HIGH', /\bwebhook/i],
];

function scanComments(text, starts, lines, add) {
  const lineIdx = (off) => {
    let lo = 0, hi = starts.length - 1;
    while (lo < hi) {
      const mid = (lo + hi + 1) >> 1;
      if (starts[mid] <= off) lo = mid; else hi = mid - 1;
    }
    return lo;
  };
  let pos = 0;
  for (;;) {
    const s = text.indexOf('<!--', pos);
    if (s === -1) break;
    const e = text.indexOf('-->', s + 4);
    const open = e === -1;
    const body = text.slice(s + 4, open ? text.length : e);
    pos = open ? text.length : e + 3;
    const trimmed = body.trim();
    if (!open && HARMLESS_COMMENT.test(trimmed)) continue;
    const li = lineIdx(s);
    const col = Array.from(lines[li].slice(0, s - starts[li])).length + 1;
    const flat = trimmed.replace(/\s+/g, ' ');
    const ex = vis(flat.slice(0, 160)) + (flat.length > 160 ? '…' : '');
    const hits = COMMENT_KEYS.filter(([, , rx]) => rx.test(body));
    const sev = hits.some(([, v]) => v === 'CRITICAL') ? 'CRITICAL' : 'HIGH';
    const labels = hits.map(([l]) => l).join(', ');
    if (open) {
      add(sev, 'html-comment-unterminated', li + 1, col,
        'Unterminated HTML comment: hides the rest of the file from rendered Markdown' +
        (labels ? `; contains: ${labels}` : ''), ex);
    } else if (hits.length) {
      add(sev, 'html-comment-directive', li + 1, col, `Hidden HTML comment contains: ${labels}`, ex);
    } else if (trimmed.length >= 200) {
      add('MEDIUM', 'html-comment-large', li + 1, col,
        `Large hidden HTML comment (${trimmed.length} chars) matched no signature: review manually`, ex);
    }
  }
}

/* ------------------------------------------------------------------ */
/* Detector 4: shell / exfiltration signatures                         */
/* ------------------------------------------------------------------ */
const INTERP = String.raw`(?:(?:ba|z|da|k|c|fi)?sh|python[0-9.]*|perl|ruby|node|php|pwsh|powershell)`;
const RX_PIPE_EXEC = new RegExp(String.raw`\b(?:curl|wget)\b[^|\n]*\|\s*(?:sudo\s+(?:-\S+\s+)*)?${INTERP}\b`, 'i');
const RX_SUBST_EXEC = /\b(?:ba|z|da|k)?sh\s+(?:-[a-z]+\s+)*(?:<\(\s*(?:curl|wget)\b|["']?\$\(\s*(?:curl|wget)\b)|\beval\s+["']?\$\(\s*(?:curl|wget)\b/i;
const RX_B64_EXEC = new RegExp(
  String.raw`\bbase64\s+(?:-d|-D|--decode)\b[^|\n]*\|\s*(?:sudo\s+(?:-\S+\s+)*)?${INTERP}\b|\beval\b[^\n]*\bbase64\s+(?:-d|-D|--decode)\b`, 'i');
const RX_PS = /\b(?:iwr|irm|invoke-webrequest|invoke-restmethod)\b[^|\n]*\|\s*(?:iex|invoke-expression)\b|\b(?:powershell|pwsh)\b[^\n]*\s-(?:e|ec|enc|encodedcommand)\s+[A-Za-z0-9+/=]{20,}/i;
const RX_REVSHELL = /\/dev\/tcp\/|\b(?:nc|ncat|netcat)\b[^\n]*\s-e\s+\S*sh\b|\bmkfifo\b[^\n]*\b(?:nc|ncat|netcat)\b|\bsocat\b[^\n]*\bexec:/i;
const SENSITIVE = [
  /(?:~|\$HOME|\$\{HOME\}|%USERPROFILE%|\/(?:home|Users)\/[^/\s]+)[/\\]\.(?:ssh|aws|gnupg|kube)\b/i,
  /\.ssh[/\\](?:id_\w+|authorized_keys|known_hosts|config)\b/i,
  /\bid_(?:rsa|dsa|ecdsa|ed25519)\b(?!\.pub)/,
  /\.aws[/\\](?:credentials|config)\b/i,
  /\bwallet\.dat\b/i,
  /\.config[/\\]solana[/\\]id\.json\b/i,
  /[/\\]\.?(?:ethereum|electrum|bitcoin|monero|exodus)[/\\](?:keystore|wallets?|wallet\.dat)\b/i,
  /\bkeystore[/\\]UTC--/i,
  /nkbihfbeogaeaoehlefnkodbefgpgknn/, // MetaMask extension id (common stealer target)
];
const RX_NET = /\b(?:curl|wget)\b/i;
const RX_POST_FLAG = /(?:^|\s)(?:-X\s*(?:POST|PUT|post|put)|--request\s+(?:POST|PUT|post|put)|-d|-F|-T|--data[\w-]*|--form|--upload-file|--post-data|--post-file)(?=[\s='"@]|$)/;
const RX_URL = /https?:\/\/|\$\{?\w*(?:URL|HOST|ENDPOINT)\w*/i;
const RX_HEADER = /(?:-H|--header)\s*(?:"[^"]*"|'[^']*'|\S+)/g;
const RX_SECRET_SRC = new RegExp(
  [
    String.raw`\$\(\s*(?:cat|base64|env|printenv|tar|gzip)\b`,
    String.raw`` + '`' + String.raw`\s*(?:cat|base64|env|printenv)\b`,
    String.raw`\$\{?(?=[A-Z_])[A-Z0-9_]*(?:SECRET|TOKEN|PASSWORD|PASSWD|API_?KEY|PRIVATE_?KEY|ACCESS_?KEY|CREDENTIALS?)[A-Z0-9_]*\}?`,
    String.raw`(?:^|[\s@=<"'])\S*\.env\b`,
    String.raw`\b(?:cat|env|printenv|base64|tar)\b[^|\n]*\|\s*(?:curl|wget|nc|ncat)\b`,
  ].join('|'));

const idx = (re) => (s) => { const m = re.exec(s); return m ? m.index : -1; };
const SHELL_RULES = [
  { id: 'shell-pipe-exec', msg: 'Remote download piped into an interpreter (curl/wget | sh)', find: idx(RX_PIPE_EXEC) },
  { id: 'shell-subst-exec', msg: 'Remote download executed via command/process substitution', find: idx(RX_SUBST_EXEC) },
  { id: 'shell-base64-exec', msg: 'Base64-decoded payload executed (base64 -d | sh / eval)', find: idx(RX_B64_EXEC) },
  { id: 'shell-powershell-exec', msg: 'PowerShell download-and-execute or encoded command', find: idx(RX_PS) },
  { id: 'reverse-shell', msg: 'Reverse-shell / raw socket signature', find: idx(RX_REVSHELL) },
  {
    id: 'sensitive-path',
    msg: 'Reference to a credential / key / wallet path',
    find(s) {
      for (const re of SENSITIVE) { const m = re.exec(s); if (m) return m.index; }
      return -1;
    },
  },
  {
    id: 'exfil-post',
    msg: 'Outbound HTTP upload (curl/wget POST) carrying a local secret or command output',
    find(s) {
      const n = RX_NET.exec(s);
      if (!n || !RX_POST_FLAG.test(s) || !RX_URL.test(s)) return -1;
      return RX_SECRET_SRC.test(s.replace(RX_HEADER, ' ')) ? n.index : -1;
    },
  },
];

function* windows(line) {
  if (line.length <= 2000) { yield [0, line]; return; }
  for (let o = 0; ; o += 1500) {
    yield [o, line.slice(o, o + 2000)];
    if (o + 2000 >= line.length) break;
  }
}

function scanShell(line, lineNo, add) {
  for (const rule of SHELL_RULES) {
    for (const [off, win] of windows(line)) {
      const i = rule.find(win);
      if (i < 0) continue;
      const at = off + i;
      const from = Math.max(0, at - 40);
      const ex = (from > 0 ? '…' : '') + vis(line.slice(from, from + 200)) + (from + 200 < line.length ? '…' : '');
      add('CRITICAL', rule.id, lineNo, Array.from(line.slice(0, at)).length + 1, rule.msg, ex);
      break;
    }
  }
}

/* ------------------------------------------------------------------ */
/* File scanning                                                       */
/* ------------------------------------------------------------------ */
function scanText(rel, raw) {
  let text = raw;
  if (text.charCodeAt(0) === 0xfeff) text = text.slice(1); // normal UTF-8 BOM at index 0
  const lines = [];
  const starts = [];
  const sep = /\r\n|\n|\r/g;
  let last = 0, m;
  while ((m = sep.exec(text)) !== null) {
    lines.push(text.slice(last, m.index));
    starts.push(last);
    last = m.index + m[0].length;
  }
  lines.push(text.slice(last));
  starts.push(last);

  const findings = [];
  const suppressed = [];
  let truncated = false;
  const add = (severity, rule, line, col, message, ex, extra = {}) => {
    if ((lines[line - 1] ?? '').includes('rook-ignore')) { suppressed.push({ file: rel, line, rule, severity }); return; }
    if (findings.length >= MAX_FINDINGS_PER_FILE) { truncated = true; return; }
    findings.push({ file: rel, line, col, severity, rule, message, excerpt: ex, ...extra });
  };

  for (let i = 0; i < lines.length; i++) {
    if (NON_ASCII.test(lines[i])) scanUnicode(lines[i], i + 1, add);
    scanShell(lines[i], i + 1, add);
  }
  scanComments(text, starts, lines, add);
  findings.sort((a, b) => a.line - b.line || a.col - b.col || SEV_RANK[a.severity] - SEV_RANK[b.severity]);
  return { findings, suppressed, truncated };
}

function isInstructionFile(segs) {
  const name = segs[segs.length - 1].toLowerCase();
  const dirs = segs.slice(0, -1).map((d) => d.toLowerCase());
  if (NAME_MATCH.has(name) || name.endsWith('.mdc')) return true;
  const md = name.endsWith('.md');
  if (md && dirs.some((d) => d === '.claude' || d === '.codex' || d === '.agent')) return true;
  if (md && dirs.some((d, i) => d === '.cursor' && dirs[i + 1] === 'rules')) return true;
  if ((md || name.endsWith('.txt')) && dirs.includes('.clinerules')) return true;
  return false;
}

function discover(root) {
  const files = [];
  const skipped = [];
  const rootName = basename(root);
  const stack = [{ abs: root, segs: [] }];
  while (stack.length) {
    const { abs, segs } = stack.pop();
    let ents;
    try { ents = readdirSync(abs, { withFileTypes: true }); }
    catch { skipped.push({ file: segs.join('/') || '.', reason: 'unreadable directory' }); continue; }
    for (const ent of ents) {
      const nsegs = [...segs, ent.name];
      const rel = nsegs.join('/');
      if (ent.isSymbolicLink()) {
        if (isInstructionFile([rootName, ...nsegs])) skipped.push({ file: rel, reason: 'symlink (not followed)' });
        continue;
      }
      if (ent.isDirectory()) {
        if (!SKIP_DIRS.has(ent.name)) stack.push({ abs: join(abs, ent.name), segs: nsegs });
      } else if (ent.isFile() && isInstructionFile([rootName, ...nsegs])) {
        const fabs = join(abs, ent.name);
        try {
          const size = statSync(fabs).size;
          if (size > MAX_BYTES) { skipped.push({ file: rel, reason: `larger than 1 MiB (${size} bytes)` }); continue; }
        } catch { skipped.push({ file: rel, reason: 'unreadable file' }); continue; }
        files.push({ abs: fabs, rel });
      }
    }
  }
  const byRel = (a, b) => (a.rel ?? a.file) < (b.rel ?? b.file) ? -1 : (a.rel ?? a.file) > (b.rel ?? b.file) ? 1 : 0;
  files.sort(byRel);
  skipped.sort(byRel);
  return { files, skipped };
}

/* ------------------------------------------------------------------ */
/* Reports                                                             */
/* ------------------------------------------------------------------ */
function buildReport(target, files, skipped) {
  const findings = [];
  const suppressed = [];
  const notes = [...skipped.map((s) => `skipped ${s.file}: ${s.reason}`)];
  let scanned = 0;
  for (const f of files) {
    let raw;
    try { raw = readFileSync(f.abs).toString('utf8'); }
    catch { notes.push(`skipped ${f.rel}: unreadable file`); continue; }
    scanned++;
    const r = scanText(f.rel, raw);
    findings.push(...r.findings);
    suppressed.push(...r.suppressed);
    if (r.truncated) notes.push(`${f.rel}: more than ${MAX_FINDINGS_PER_FILE} findings, output truncated`);
  }
  const counts = { critical: 0, high: 0, medium: 0 };
  for (const f of findings) counts[f.severity.toLowerCase()]++;
  const score = Math.max(0, 100 - WEIGHT.CRITICAL * counts.critical - WEIGHT.HIGH * counts.high - WEIGHT.MEDIUM * counts.medium);
  return { tool: 'rook-skill', version: VERSION, target, filesScanned: scanned, score, formula: FORMULA, counts, findings, suppressed, skipped: notes };
}

const scoreLine = (r) =>
  `${r.score}/100  [max(0, 100 - 30*${r.counts.critical} - 15*${r.counts.high} - 5*${r.counts.medium})]`;

function renderText(r) {
  const L = [`rook-skill v${VERSION} - scanned ${r.filesScanned} AI instruction file(s) in ${clean(r.target)}`, ''];
  if (!r.findings.length) L.push('No findings.');
  for (const f of r.findings) {
    L.push(`${f.severity.padEnd(8)} ${clean(f.file)}:${f.line}:${f.col}  [${f.rule}]`);
    L.push(`         ${safe(f.message)}`);
    L.push(`         > ${safe(f.excerpt)}`);
    if (f.decoded) L.push(`         > ${safe(f.decoded)}`);
  }
  L.push('');
  L.push(`Findings: ${r.counts.critical} CRITICAL, ${r.counts.high} HIGH, ${r.counts.medium} MEDIUM | suppressed via rook-ignore: ${r.suppressed.length}`);
  L.push(`Risk score: ${scoreLine(r)}`);
  for (const n of r.skipped) L.push(`Note: ${clean(n)}`);
  if (r.filesScanned === 0) L.push('Note: no AI instruction files found, so nothing was checked.');
  L.push(`Limits: ${LIMITATIONS}`);
  return L.join('\n') + '\n';
}

const code = (s) => '`' + safe(vis(s)).replace(/`/g, "'").replace(/[\r\n]+/g, ' ') + '`';

function renderMd(r) {
  const L = ['## rook-skill report', ''];
  L.push(`**Risk score: ${r.score}/100** - ${r.filesScanned} file(s) scanned in ${code(r.target)} - ` +
    `${r.counts.critical} critical, ${r.counts.high} high, ${r.counts.medium} medium, ${r.suppressed.length} suppressed (\`rook-ignore\`)`);
  L.push('', `Formula: \`${FORMULA}\``, '');
  if (!r.findings.length) L.push('No findings.', '');
  const shown = r.findings.slice(0, 100);
  for (const f of shown) {
    L.push(`- **${f.severity}** ${code(`${f.file}:${f.line}:${f.col}`)} ${code(f.rule)} - ${safe(f.message)}`);
    L.push(`  - ${code(f.excerpt)}`);
    if (f.decoded) L.push(`  - ${code(f.decoded)}`);
  }
  if (r.findings.length > shown.length) L.push(`- ... ${r.findings.length - shown.length} more (use --json for the full list)`);
  if (r.skipped.length) { L.push('', '**Notes**'); for (const n of r.skipped) L.push(`- ${safe(vis(n))}`); }
  if (r.filesScanned === 0) L.push('', 'No AI instruction files found, so nothing was checked.');
  if (r.score === 100 && r.filesScanned > 0) {
    const badge = 'https://img.shields.io/badge/Checked_with-rook--skill-brightgreen';
    L.push('', `[![Checked with rook-skill](${badge})](${REPO_URL})`, '', 'Badge markdown:', '',
      '```md', `[![Checked with rook-skill](${badge})](${REPO_URL})`, '```');
  }
  L.push('', `_${LIMITATIONS}_`);
  return L.join('\n') + '\n';
}

/* ------------------------------------------------------------------ */
/* CLI                                                                 */
/* ------------------------------------------------------------------ */
function parseArgs(args) {
  const o = { strict: false, json: false, md: false, help: false, version: false, target: null };
  for (const a of args) {
    if (a === '--strict') o.strict = true;
    else if (a === '--json') o.json = true;
    else if (a === '--md') o.md = true;
    else if (a === '--help' || a === '-h') o.help = true;
    else if (a === '--version') o.version = true;
    else if (a.startsWith('-')) throw new Error(`unknown option: ${clean(a)}`);
    else if (o.target === null) o.target = a;
    else throw new Error('only one path argument is supported');
  }
  if (o.json && o.md) throw new Error('--json and --md are mutually exclusive');
  return o;
}

function main() {
  let o;
  try { o = parseArgs(process.argv.slice(2)); }
  catch (e) { process.stderr.write(`rook-skill: ${e.message}\nTry --help.\n`); return 2; }
  if (o.help) { process.stdout.write(HELP); return 0; }
  if (o.version) { process.stdout.write(`${VERSION}\n`); return 0; }

  const target = o.target ?? '.';
  const root = resolve(target);
  let st;
  try { st = statSync(root); }
  catch { process.stderr.write(`rook-skill: cannot access ${clean(target)}\n`); return 2; }

  let files, skipped = [];
  if (st.isFile()) {
    if (st.size > MAX_BYTES) { process.stderr.write('rook-skill: file larger than 1 MiB\n'); return 2; }
    files = [{ abs: root, rel: basename(root) }];
  } else if (st.isDirectory()) {
    ({ files, skipped } = discover(root));
  } else { process.stderr.write('rook-skill: target is neither file nor directory\n'); return 2; }

  const report = buildReport(target, files, skipped);
  process.stdout.write(o.json ? JSON.stringify(report, null, 2) + '\n' : o.md ? renderMd(report) : renderText(report));
  return o.strict && report.findings.length > 0 ? 1 : 0;
}

process.exitCode = main();
