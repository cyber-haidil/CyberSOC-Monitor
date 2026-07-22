const fs = require("fs");
const path = require("path");
const admin = require("firebase-admin");

const DISABLED = String(process.env.DISABLE_FIREBASE || "false").toLowerCase() === "true";

let db = null;

function init() {
  if (DISABLED) {
    console.log("[firebase] DISABLE_FIREBASE=true — running without persistence.");
    return null;
  }

  const keyPath = process.env.FIREBASE_SERVICE_ACCOUNT_PATH || "./serviceAccountKey.json";
  const resolved = path.resolve(keyPath);

  if (!fs.existsSync(resolved)) {
    console.warn(
      `[firebase] Service account key not found at ${resolved}.\n` +
      "  Logs/alerts will still stream live but won't be persisted.\n" +
      "  Set DISABLE_FIREBASE=true to silence this warning, or add a real key."
    );
    return null;
  }

  const serviceAccount = require(resolved);

  admin.initializeApp({
    credential: admin.credential.cert(serviceAccount),
    projectId: process.env.FIREBASE_PROJECT_ID || serviceAccount.project_id,
  });

  db = admin.firestore();
  console.log("[firebase] Connected to Firestore project:", serviceAccount.project_id);
  return db;
}

async function saveLog(log) {
  if (!db) return;
  try {
    await db.collection("logs").doc(String(log.id)).set(log);
  } catch (err) {
    console.error("[firebase] Failed to save log:", err.message);
  }
}

async function saveAlert(alert) {
  if (!db) return;
  try {
    await db.collection("alerts").doc(String(alert.id)).set(alert);
  } catch (err) {
    console.error("[firebase] Failed to save alert:", err.message);
  }
}

async function updateAlert(id, patch) {
  if (!db) return;
  try {
    await db.collection("alerts").doc(String(id)).set(patch, { merge: true });
  } catch (err) {
    console.error("[firebase] Failed to update alert:", err.message);
  }
}

async function fetchRecentLogs(limit = 200) {
  if (!db) return [];
  const snap = await db.collection("logs").orderBy("ts", "desc").limit(limit).get();
  return snap.docs.map((d) => d.data()).reverse();
}

async function fetchRecentAlerts(limit = 200) {
  if (!db) return [];
  const snap = await db.collection("alerts").orderBy("ts", "desc").limit(limit).get();
  return snap.docs.map((d) => d.data());
}

module.exports = {
  init,
  isEnabled: () => !!db,
  saveLog,
  saveAlert,
  updateAlert,
  fetchRecentLogs,
  fetchRecentAlerts,
};
