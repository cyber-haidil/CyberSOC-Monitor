const express = require("express");

module.exports = function statsRouter(store) {
  const router = express.Router();

  router.get("/", (req, res) => {
    const logs = store.getLogs();
    const alerts = store.getAlerts();

    const countBy = (arr, key, val) => arr.filter((x) => x[key] === val).length;

    res.json({
      totalEvents: logs.length,
      totalAlerts: alerts.length,
      critical: countBy(alerts, "severity", "Critical"),
      high: countBy(alerts, "severity", "High"),
      medium: countBy(alerts, "severity", "Medium"),
      low: countBy(alerts, "severity", "Low"),
      activeIncidents: alerts.filter((a) => a.status !== "Closed").length,
      endpointsOnline: new Set(logs.map((l) => l.host)).size,
      firebaseConnected: store.firebaseEnabled(),
    });
  });

  return router;
};
