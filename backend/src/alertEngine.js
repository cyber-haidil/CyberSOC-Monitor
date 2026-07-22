const defaultRules = require("./rules/defaultRules");

let _seq = 0;
const nextAlertId = () => `INC-${Date.now()}-${++_seq}`;

class AlertEngine {
  /**
   * @param {Array} rules - list of rule definitions (see rules/defaultRules.js)
   */
  constructor(rules = defaultRules) {
    this.rules = rules;
    // For threshold rules: Map<ruleId, Map<groupKey, timestamp[]>>
    this._windows = new Map(rules.filter((r) => r.type === "threshold").map((r) => [r.id, new Map()]));
  }

  /**
   * Evaluate a single parsed log event against all rules.
   * @param {object} log - parsed log event
   * @returns {object|null} alert object if a rule fired, else null
   */
  evaluate(log) {
    const text = [log.rule, log.message, log.raw].filter(Boolean).join(" ");

    for (const rule of this.rules) {
      if (!rule.match.test(text)) continue;

      if (rule.type === "keyword") {
        return this._buildAlert(rule, log);
      }

      if (rule.type === "threshold") {
        const groupKey = log[rule.groupBy] || "unknown";
        const windowMap = this._windows.get(rule.id);
        const now = Date.now();
        const timestamps = (windowMap.get(groupKey) || []).filter((t) => now - t < rule.windowMs);
        timestamps.push(now);
        windowMap.set(groupKey, timestamps);

        if (timestamps.length >= rule.count) {
          windowMap.set(groupKey, []); // reset so we don't re-fire every subsequent event
          return this._buildAlert(rule, log);
        }
      }
    }

    return null;
  }

  _buildAlert(rule, log) {
    return {
      id: nextAlertId(),
      severity: rule.severity,
      rule: rule.name,
      srcIP: log.srcIP,
      host: log.host,
      user: log.user,
      mitre: rule.mitre,
      tactic: rule.tactic,
      status: "New",
      ts: new Date().toISOString(),
      ioc: log.srcIP ? `ip:${log.srcIP}` : undefined,
      sourceLogId: log.id,
    };
  }
}

module.exports = AlertEngine;
