# CyberSOC Backend — File-Based Live Log Monitoring

A lightweight Node.js backend that **tails real log files** (no agents to
install anywhere) and turns them into a live, alert-aware feed for the
CyberSOC dashboard.

```
 log files/dirs  →  chokidar watcher  →  parser  →  alert engine
       (fs)              (tail)         (structure)   (rules)
                                              │              │
                                              ▼              ▼
                                        Firestore ◄──── in-memory store
                                              │                │
                                              ▼                ▼
                                   React frontend        REST API (/api/*)
                                 (onSnapshot, live)     (health/debug/scripts)
```

## What it does

1. **Watches** one or more log files/directories with `chokidar` (native FS
   events, with an optional polling fallback for network shares).
2. **Tails** only *new* bytes appended to each file — handles log rotation
   (file truncated/replaced) automatically.
3. **Parses** each new line into a structured event (JSON logs, syslog, CEF,
   or a generic fallback with keyword-based severity detection).
4. **Evaluates** every event against an **alert engine** — keyword rules
   (malware, privilege escalation…) and threshold rules (N failed logins
   from the same IP in 5 minutes → brute force alert).
5. **Persists** logs/alerts to **Firestore** — this is now the *only* live
   channel to the frontend. The React app reads Firestore directly with
   `onSnapshot` listeners, so whatever lands here shows up in the
   dashboard within milliseconds. No Socket.IO, no polling.
6. Also serves a small **REST API** for history/search/health checks —
   handy for debugging or scripting, though the dashboard itself doesn't
   need it.

## Setup

```bash
cd soc-backend
npm install
cp .env.example .env
```

### 1. Point it at your real logs

Edit `.env`:

```env
LOG_PATHS=/var/log/auth.log,/var/log/syslog,/var/log/nginx
```

Comma-separate as many files/directories as you like. Directories are
watched recursively for `.log`, `.txt`, `.json`, `.csv` files.

> On start, the watcher tails from the **current end** of each file — it
> won't replay your entire historical log, only new lines from now on.

### 2. Connect Firebase (required for the frontend to see live data)

The React dashboard reads Firestore **directly** via the client SDK — this
backend's only job re: the frontend is keeping `logs`/`alerts` collections
up to date. Without this step the pipeline still runs (watcher → parser →
alert engine → REST API), but nothing reaches the UI.

1. Firebase Console → your project → ⚙️ Project Settings → Service Accounts
   → **Generate new private key**. This gives the *backend* admin access.
2. Save the downloaded JSON as `soc-backend/serviceAccountKey.json`
   (already gitignored).
3. Set `FIREBASE_PROJECT_ID` in `.env` to match.
4. Also set up the **frontend's** Firebase config (a separate, public
   client config — not this admin key) per `soc-platform.jsx`'s comments
   at the top of the file.

Just testing the backend pipeline in isolation? Set `DISABLE_FIREBASE=true`
— the watcher/parser/alert engine still run and you can inspect results
via the REST API, you just won't see anything in the dashboard until
Firebase is connected.

**Firestore security rules** — since the frontend now reads/writes
Firestore directly with the client SDK, lock this down before going to
production. At minimum, require auth; ideally scope by user/role:

```
rules_version = '2';
service cloud.firestore {
  match /databases/{database}/documents {
    match /logs/{logId} {
      allow read: if request.auth != null;
      allow write: if false; // only the backend (Admin SDK) writes logs
    }
    match /alerts/{alertId} {
      allow read: if request.auth != null;
      // Admin SDK creates alerts; authenticated analysts can update
      // status/notes on existing ones from the dashboard.
      allow create: if false;
      allow update: if request.auth != null
        && request.resource.data.diff(resource.data).affectedKeys()
             .hasOnly(["status", "notes"]);
    }
  }
}
```

The Admin SDK (used by this backend) always bypasses these rules — they
only govern what the frontend's client SDK can do.

### 3. Run it

```bash
npm start          # production
npm run dev         # auto-restart on change (nodemon)
```

You should see:

```
🛡️  SOC backend listening on http://localhost:4000
   Live data channel: Firestore (connected)
   Watching log paths: /path/to/sample-logs
```

### 4. Try it with demo traffic (optional)

No real log source handy yet? In a second terminal:

```bash
npm run seed-demo
```

This appends realistic sample lines (failed logins, malware hits, firewall
blocks…) to `sample-logs/app.log` every couple seconds — just to prove the
pipeline works end to end. Swap `LOG_PATHS` for a real log file whenever
you're ready; nothing else changes.

## REST API

Optional — the dashboard doesn't call these for live data (it reads
Firestore directly), but they're useful for debugging, scripting, or a
non-Firebase client.

| Method | Endpoint            | Description                                  |
|--------|----------------------|-----------------------------------------------|
| GET    | `/api/health`         | Watcher/Firebase status, buffer sizes         |
| GET    | `/api/logs`            | `?severity=&search=&limit=` recent logs       |
| GET    | `/api/logs/:id`        | Single log by id                              |
| GET    | `/api/alerts`          | `?severity=&status=&search=` alerts           |
| GET    | `/api/alerts/:id`      | Single alert by id                            |
| PATCH  | `/api/alerts/:id`      | `{ status, notes }` — updates in-memory + Firestore |
| GET    | `/api/stats`           | Aggregate counts for the dashboard stat cards |

## Firestore collections (the real live channel)

| Collection | Written by | Read by | Notes |
|---|---|---|---|
| `logs` | This backend (Admin SDK), one doc per parsed line | Frontend `onSnapshot` listener | Doc ID = log's generated `id` |
| `alerts` | This backend when a rule fires | Frontend `onSnapshot` listener, and updated by the frontend when an analyst changes status/notes | Doc ID = alert's generated `id` (`INC-…`) |

The frontend's `updateDoc(doc(db, "alerts", id), { status, notes })` calls
write straight to Firestore — no backend round-trip needed for that.

## Customizing detection

- **Add/change rules**: edit `src/rules/defaultRules.js`. Two types:
  `keyword` (fires once per matching line) and `threshold` (fires once N
  matches from the same group key happen within a time window).
- **Add a log format**: edit `src/parser.js` — add a new `parseXLine`
  function and register it in `parseLine()`'s fallback chain.

## Project structure

```
soc-backend/
├── server.js                 # entry point — wires everything together
├── src/
│   ├── watcher.js              # chokidar-based file tailer
│   ├── parser.js               # raw line → structured event
│   ├── alertEngine.js          # rule evaluation
│   ├── firebase.js             # Firestore persistence (optional)
│   ├── store.js                # in-memory ring buffer + Firestore glue
│   ├── rules/defaultRules.js    # alert rule definitions
│   └── routes/                  # logs.js, alerts.js, stats.js
├── sample-logs/app.log         # default watch target for local testing
├── scripts/seedDemoLogs.js     # dev-only: appends sample lines for testing
└── .env.example
```
