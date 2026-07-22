// ── Default alert rules ─────────────────────────────────────────────────
// Two rule types:
//
// "keyword"  — fires once per matching log line.
//   match: RegExp tested against the log's rule/message/raw text.
//
// "threshold" — fires when N matching events from the same groupKey
//   (e.g. same srcIP) occur within a rolling time window.
//   match: RegExp tested against the log's rule/message/raw text.
//   groupBy: field name to group events by (e.g. "srcIP", "user").
//   count: number of matches required.
//   windowMs: rolling window size in milliseconds.

module.exports = [
  {
    id: "brute-force",
    name: "Brute Force Detected",
    type: "threshold",
    match: /\b(failed login|authentication failure|invalid password|failed password)\b/i,
    groupBy: "srcIP",
    count: 5,
    windowMs: 5 * 60 * 1000,
    severity: "High",
    tactic: "Credential Access",
    mitre: "T1110",
  },
  {
    id: "priv-esc",
    name: "Privilege Escalation Attempt",
    type: "keyword",
    match: /\b(sudo|privilege escalation|setuid|admin rights granted|added to administrators)\b/i,
    severity: "High",
    tactic: "Privilege Escalation",
    mitre: "T1068",
  },
  {
    id: "malware",
    name: "Malware / Suspicious Binary",
    type: "keyword",
    match: /\b(malware|trojan|ransomware|mimikatz|virus detected)\b/i,
    severity: "Critical",
    tactic: "Execution",
    mitre: "T1059",
  },
  {
    id: "lateral-movement",
    name: "Lateral Movement Indicator",
    type: "keyword",
    match: /\b(psexec|wmic|remote desktop connection|rdp login|smb lateral)\b/i,
    severity: "High",
    tactic: "Lateral Movement",
    mitre: "T1021",
  },
  {
    id: "exfiltration",
    name: "Possible Data Exfiltration",
    type: "keyword",
    match: /\b(large upload|data exfiltration|unusual outbound transfer|dns tunneling)\b/i,
    severity: "Critical",
    tactic: "Exfiltration",
    mitre: "T1041",
  },
  {
    id: "account-lockout",
    name: "Account Lockout",
    type: "keyword",
    match: /\baccount (locked|lockout)\b/i,
    severity: "Medium",
    tactic: "Credential Access",
    mitre: "T1110",
  },
  {
    id: "firewall-block-spike",
    name: "Firewall Block Spike",
    type: "threshold",
    match: /\b(blocked|denied|drop)\b/i,
    groupBy: "srcIP",
    count: 20,
    windowMs: 2 * 60 * 1000,
    severity: "Medium",
    tactic: "Initial Access",
    mitre: "T1190",
  },
];
