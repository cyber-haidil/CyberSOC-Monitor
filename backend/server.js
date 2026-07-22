require("dotenv").config();
const path = require("path");
const http = require("http");
const express = require("express");
const cors = require("cors");

const firebase = require("./src/firebase");
const Store = require("./src/store");
const LogWatcher = require("./src/watcher");
const AlertEngine = require("./src/alertEngine");
const { createSocketServer } = require("./src/socket");
const logsRouter = require("./src/routes/logs");
const alertsRouter = require("./src/routes/alerts");
const statsRouter = require("./src/routes/stats");

const PORT = process.env.PORT || 4000;
const CORS_ORIGIN = process.env.CORS_ORIGIN || "http://localhost:3000";
const LOG_PATHS = (process.env.LOG_PATHS || "./sample-logs")
  .split(",")
  .map((p) => p.trim())
  .filter(Boolean)
  .map((p) => path.resolve(p));

async function main() {
  // 1. Firebase (optional — falls back to in-memory only if not configured)
  firebase.init();

  // 2. In-memory store, seeded from Firestore if available
  const store = new Store({
    maxLogs: Number(process.env.MAX_LOGS_IN_MEMORY) || 2000,
    maxAlerts: Number(process.env.MAX_ALERTS_IN_MEMORY) || 1000,
  });
  await store.hydrateFromFirebase();

  // 3. Express + HTTP + Socket.IO
  const app = express();
  app.use(cors({ origin: CORS_ORIGIN }));
  app.use(express.json());

  const httpServer = http.createServer(app);
  const io = createSocketServer(httpServer, CORS_ORIGIN);

  // 4. Alert engine
  const alertEngine = new AlertEngine();

  // 5. File watcher → parse → alert engine → store → broadcast
  const watcher = new LogWatcher(
    LOG_PATHS,
    (log) => {
      store.addLog(log);
      io.emitLog(log);

      const alert = alertEngine.evaluate(log);
      if (alert) {
        store.addAlert(alert);
        io.emitAlert(alert);
      }
    },
    {
      usePolling: String(process.env.WATCH_USE_POLLING || "false").toLowerCase() === "true",
      pollInterval: Number(process.env.WATCH_POLL_INTERVAL) || 1000,
    }
  ).start();

  // 6. REST API
  app.get("/api/health", (req, res) =>
    res.json({
      status: "ok",
      watching: LOG_PATHS,
      firebaseConnected: store.firebaseEnabled(),
      logsBuffered: store.getLogs().length,
      alertsBuffered: store.getAlerts().length,
    })
  );
  app.use("/api/logs", logsRouter(store));
  app.use("/api/alerts", alertsRouter(store, io));
  app.use("/api/stats", statsRouter(store));

  httpServer.listen(PORT, () => {
    console.log(`\n🛡️  SOC backend listening on http://localhost:${PORT}`);
    console.log(`   Socket.IO ready for clients at ${CORS_ORIGIN}`);
    console.log(`   Watching log paths: ${LOG_PATHS.join(", ")}\n`);
  });

  process.on("SIGINT", () => {
    console.log("\n[server] Shutting down…");
    watcher.stop();
    httpServer.close(() => process.exit(0));
  });
}

main().catch((err) => {
  console.error("[server] Fatal error during startup:", err);
  process.exit(1);
});
