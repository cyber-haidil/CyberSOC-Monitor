const express = require("express");

module.exports = function alertsRouter(store, io) {
  const router = express.Router();

  // GET /api/alerts?severity=Critical&status=New
  router.get("/", (req, res) => {
    const { severity, status, search } = req.query;
    let results = store.getAlerts();

    if (severity && severity !== "All") results = results.filter((a) => a.severity === severity);
    if (status && status !== "All") results = results.filter((a) => a.status === status);
    if (search) {
      const q = search.toLowerCase();
      results = results.filter((a) => JSON.stringify(a).toLowerCase().includes(q));
    }

    res.json({ count: results.length, alerts: results });
  });

  router.get("/:id", (req, res) => {
    const alert = store.getAlerts().find((a) => String(a.id) === req.params.id);
    if (!alert) return res.status(404).json({ error: "Alert not found" });
    res.json(alert);
  });

  // PATCH /api/alerts/:id  { status: "Investigating" }
  router.patch("/:id", async (req, res) => {
    const alert = store.getAlerts().find((a) => String(a.id) === req.params.id);
    if (!alert) return res.status(404).json({ error: "Alert not found" });

    const patch = {};
    if (req.body.status) patch.status = req.body.status;
    if (req.body.notes !== undefined) patch.notes = req.body.notes;

    Object.assign(alert, patch);
    await store.persistAlertUpdate(alert.id, patch);
    io.emitAlertUpdate(alert);

    res.json(alert);
  });

  return router;
};
