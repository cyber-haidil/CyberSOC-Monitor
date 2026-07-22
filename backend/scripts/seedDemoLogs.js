// Dev/test utility only — appends realistic-looking log lines to
// sample-logs/app.log every couple of seconds so you can see the
// watcher → parser → alert engine → socket pipeline working end to end
// before you point LOG_PATHS at a real log source.
//
// This is NOT used by the running server or the frontend — it's just a
// stand-in for "some real process is writing to a log file", the way a
// web server, firewall, or auth service would in production.
//
// Usage: npm run seed-demo

const fs = require("fs");
const path = require("path");

const FILE = path.join(__dirname, "..", "sample-logs", "app.log");

const LINES = [
  () => `${new Date().toISOString()} INFO user=alice action=login src=203.0.113.10 status=success`,
  () => `${new Date().toISOString()} WARN failed password for user=bob from 198.51.100.23 port 51422`,
  () => `${new Date().toISOString()} ERROR authentication failure user=root src=198.51.100.23`,
  () => `${new Date().toISOString()} INFO firewall: blocked connection from 192.0.2.55 to 10.0.0.5:445`,
  () => `${new Date().toISOString()} CRITICAL malware detected on host=WIN-WS042 process=mimikatz.exe`,
  () => `${new Date().toISOString()} INFO sudo: user=deploy ran command /usr/bin/systemctl restart nginx`,
];

console.log(`Appending demo log lines to ${FILE} every 2s. Ctrl+C to stop.`);

setInterval(() => {
  const line = LINES[Math.floor(Math.random() * LINES.length)]();
  fs.appendFileSync(FILE, line + "\n");
}, 2000);
