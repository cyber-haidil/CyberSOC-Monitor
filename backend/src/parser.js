// ── Log line parser ──────────────────────────────────────────────────────
// Turns one raw line of text from a watched log file into the structured
// event shape the dashboard/alert engine expect:
//
// { id, ts, srcIP, dstIP, user, host, process, eventId, severity,
//   status, mitre, rule, source, message, raw }
//
// Real logs come in all shapes, so this tries a few strategies in order
// and falls back to keyword-based severity detection on the raw text.

let _seq = 0;
const nextId = () => `${Date.now()}-${++_seq}`;

const IP_RE = /\b(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\b/g;
const SYSLOG_RE = /^(\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+(\S+)\s+([\w.\-\/]+)(?:\[(\d+)\])?:\s*(.*)$/;
const CEF_RE = /^CEF:\d+\|[^|]*\|[^|]*\|[^|]*\|([^|]*)\|([^|]*)\|(\d+|\w+)\|(.*)$/;

const SEVERITY_KEYWORDS = [
  { re: /\b(critical|emergency|panic|ransomware)\b/i, sev: "Critical" },
  { re: /\b(error|fail(ed|ure)?|denied|blocked|attack|malware|exploit)\b/i, sev: "High" },
  { re: /\b(warn(ing)?|suspicious|unusual|retry)\b/i, sev: "Medium" },
  { re: /\b(info|notice|success|allowed|accepted)\b/i, sev: "Info" },
];

function detectSeverity(text) {
  for (const { re, sev } of SEVERITY_KEYWORDS) {
    if (re.test(text)) return sev;
  }
  return "Low";
}

function detectStatus(text) {
  if (/\b(block|deny|denied|rejected)\b/i.test(text)) return "Blocked";
  if (/\b(allow|accept|permit)\b/i.test(text)) return "Allowed";
  if (/\b(quarantine)\b/i.test(text)) return "Quarantined";
  if (/\b(alert|warn|suspicious)\b/i.test(text)) return "Alert";
  return "Allowed";
}

function extractField(text, ...patterns) {
  for (const re of patterns) {
    const m = text.match(re);
    if (m) return m[1];
  }
  return undefined;
}

function extractIPs(text) {
  const found = [...text.matchAll(IP_RE)].map((m) => m[1]);
  return { srcIP: found[0], dstIP: found[1] };
}

function baseFields(sourceLabel, filePath) {
  return {
    id: nextId(),
    ts: new Date().toISOString(),
    srcIP: undefined,
    dstIP: undefined,
    user: undefined,
    host: undefined,
    process: undefined,
    eventId: undefined,
    severity: "Info",
    status: "Allowed",
    mitre: undefined,
    rule: undefined,
    source: sourceLabel || filePath,
  };
}

function parseJSONLine(line, filePath) {
  let obj;
  try {
    obj = JSON.parse(line);
  } catch {
    return null;
  }
  const text = JSON.stringify(obj);
  const { srcIP, dstIP } = extractIPs(text);
  return {
    ...baseFields(obj.source, filePath),
    ts: obj.timestamp || obj.ts || obj.time || new Date().toISOString(),
    srcIP: obj.src_ip || obj.srcIP || obj.source_ip || srcIP,
    dstIP: obj.dst_ip || obj.dstIP || obj.dest_ip || dstIP,
    user: obj.user || obj.username || obj.account,
    host: obj.host || obj.hostname || obj.computer,
    process: obj.process || obj.process_name || obj.image,
    eventId: obj.event_id || obj.eventId || obj.eventID,
    severity: normalizeSeverity(obj.severity || obj.level) || detectSeverity(text),
    status: obj.status || obj.action || detectStatus(text),
    mitre: obj.mitre || obj.technique_id,
    rule: obj.rule || obj.rule_name || obj.message || obj.msg,
    message: obj.message || obj.msg || line,
    raw: line,
  };
}

function parseSyslogLine(line, filePath) {
  const m = line.match(SYSLOG_RE);
  if (!m) return null;
  const [, ts, host, proc, pid, message] = m;
  const { srcIP, dstIP } = extractIPs(message);
  return {
    ...baseFields("Linux Syslog", filePath),
    host,
    process: proc,
    eventId: pid ? Number(pid) : undefined,
    srcIP,
    dstIP,
    user: extractField(message, /\buser[= ]([\w.\-@]+)/i, /\bfor\s+([\w.\-@]+)\s+from\b/i),
    severity: detectSeverity(message),
    status: detectStatus(message),
    rule: message.slice(0, 120),
    message,
    raw: line,
  };
}

function parseCEFLine(line, filePath) {
  const m = line.match(CEF_RE);
  if (!m) return null;
  const [, name, , severityRaw, extension] = m;
  const { srcIP, dstIP } = extractIPs(extension);
  return {
    ...baseFields("CEF", filePath),
    rule: name,
    srcIP: extractField(extension, /\bsrc=(\S+)/) || srcIP,
    dstIP: extractField(extension, /\bdst=(\S+)/) || dstIP,
    user: extractField(extension, /\bsuser=(\S+)/, /\buser=(\S+)/),
    host: extractField(extension, /\bdhost=(\S+)/, /\bshost=(\S+)/),
    severity: normalizeSeverity(severityRaw) || detectSeverity(line),
    status: detectStatus(extension),
    message: extension,
    raw: line,
  };
}

function parseGenericLine(line, filePath) {
  const { srcIP, dstIP } = extractIPs(line);
  return {
    ...baseFields(undefined, filePath),
    srcIP,
    dstIP,
    user: extractField(line, /\buser[= :]([\w.\-@]+)/i),
    host: extractField(line, /\bhost[= :]([\w.\-]+)/i),
    process: extractField(line, /\bprocess[= :]([\w.\-]+)/i),
    severity: detectSeverity(line),
    status: detectStatus(line),
    rule: line.length > 120 ? line.slice(0, 120) + "…" : line,
    message: line,
    raw: line,
  };
}

function normalizeSeverity(raw) {
  if (!raw) return undefined;
  const s = String(raw).toLowerCase();
  if (["critical", "emerg", "emergency", "fatal", "5"].includes(s)) return "Critical";
  if (["high", "error", "err", "4"].includes(s)) return "High";
  if (["medium", "warn", "warning", "3"].includes(s)) return "Medium";
  if (["low", "notice", "2"].includes(s)) return "Low";
  if (["info", "informational", "debug", "1", "0"].includes(s)) return "Info";
  return undefined;
}

/**
 * Parse one raw log line into a structured event.
 * @param {string} line - raw text line (already trimmed of newline)
 * @param {string} filePath - originating file, used as fallback "source"
 */
function parseLine(line, filePath) {
  const trimmed = line.trim();
  if (!trimmed) return null;

  const parsed =
    parseJSONLine(trimmed, filePath) ||
    parseCEFLine(trimmed, filePath) ||
    parseSyslogLine(trimmed, filePath) ||
    parseGenericLine(trimmed, filePath);

  if (!parsed.ts) parsed.ts = new Date().toISOString();
  if (!parsed.host) parsed.host = require("os").hostname();
  return parsed;
}

module.exports = { parseLine, detectSeverity, detectStatus, normalizeSeverity };
