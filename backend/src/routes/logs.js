const express = require("express");

module.exports = function logsRouter(store) {
  const router = express.Router();

  // GET /api/logs?severity=Critical&search=powershell&limit=200
  router.get("/", (req, res) => {
    const { severity, search, limit } = req.query;
    let results = store.getLogs();

    if (severity && severity !== "All") {
      results = results.filter((l) => l.severity === severity);
    }
    if (search) {
      const q = search.toLowerCase();
      results = results.filter((l) => JSON.stringify(l).toLowerCase().includes(q));
    }

    const max = Math.min(Number(limit) || 200, 2000);
    res.json({ count: results.length, logs: results.slice(-max) });
  });

  router.get("/:id", (req, res) => {
    const log = store.getLogs().find((l) => String(l.id) === req.params.id);
    if (!log) return res.status(404).json({ error: "Log not found" });
    res.json(log);
  });

  return router;
};
