const firebase = require("./firebase");

class Store {
  constructor({ maxLogs = 2000, maxAlerts = 1000 } = {}) {
    this.maxLogs = maxLogs;
    this.maxAlerts = maxAlerts;
    this.logs = [];
    this.alerts = [];
  }

  async hydrateFromFirebase() {
    if (!firebase.isEnabled()) return;
    this.logs = await firebase.fetchRecentLogs(this.maxLogs);
    this.alerts = await firebase.fetchRecentAlerts(this.maxAlerts);
    console.log(`[store] Hydrated ${this.logs.length} logs and ${this.alerts.length} alerts from Firestore.`);
  }

  addLog(log) {
    this.logs.push(log);
    if (this.logs.length > this.maxLogs) this.logs.shift();
    firebase.saveLog(log); // fire-and-forget
    return log;
  }

  addAlert(alert) {
    this.alerts.unshift(alert);
    if (this.alerts.length > this.maxAlerts) this.alerts.pop();
    firebase.saveAlert(alert); // fire-and-forget
    return alert;
  }

  async persistAlertUpdate(id, patch) {
    await firebase.updateAlert(id, patch);
  }

  getLogs() {
    return this.logs;
  }

  getAlerts() {
    return this.alerts;
  }

  firebaseEnabled() {
    return firebase.isEnabled();
  }
}

module.exports = Store;
