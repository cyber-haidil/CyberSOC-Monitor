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
                                                              │
                                              ┌───────────────┼───────────────┐
                                              ▼                               ▼
                                        REST API (/api/*)             Socket.IO (live push)
                                                              │
                                                              ▼
                                                     React dashboard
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
5. **Persists** logs/alerts to **Firestore** (optional — runs fine without
   it, just without history across restarts).
6. **Broadcasts** every new log/alert over **Socket.IO** in real time, and
   serves history/search over a **REST API**.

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

### 2. (Optional) Connect Firebase

1. Firebase Console → your project → ⚙️ Project Settings → Service Accounts
   → **Generate new private key**.
2. Save the downloaded JSON as `soc-backend/serviceAccountKey.json`
   (already gitignored).
3. Set `FIREBASE_PROJECT_ID` in `.env` to match.

Don't have a Firebase project yet? Set `DISABLE_FIREBASE=true` — the
backend runs fine with in-memory-only storage (data resets on restart).

**Firestore security rules** — lock these down before going to production;
this backend uses the Admin SDK (bypasses rules), but if you ever read
Firestore directly from the frontend, restrict reads/writes to
authenticated users:

```
rules_version = '2';
service cloud.firestore {
  match /databases/{database}/documents {
    match /{document=**} {
      allow read, write: if request.auth != null;
    }
  }
}
```

### 3. Run it

```bash
npm start          # production
npm run dev         # auto-restart on change (nodemon)
```

You should see:

```
🛡️  SOC backend listening on http://localhost:4000
   Socket.IO ready for clients at http://localhost:3000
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

| Method | Endpoint            | Description                                  |
|--------|----------------------|-----------------------------------------------|
| GET    | `/api/health`         | Watcher/Firebase status, buffer sizes         |
| GET    | `/api/logs`            | `?severity=&search=&limit=` recent logs       |
| GET    | `/api/logs/:id`        | Single log by id                              |
| GET    | `/api/alerts`          | `?severity=&status=&search=` alerts           |
| GET    | `/api/alerts/:id`      | Single alert by id                            |
| PATCH  | `/api/alerts/:id`      | `{ status, notes }` — updates + persists      |
| GET    | `/api/stats`           | Aggregate counts for the dashboard stat cards |

## Socket.IO events

| Event            | Payload         | When                                  |
|-------------------|-----------------|-----------------------------------------|
| `log:new`          | parsed log obj   | every new line tailed from a watched file |
| `alert:new`        | alert obj        | a rule fires                              |
| `alert:update`     | alert obj        | status/notes changed via PATCH            |
| `watcher:status`    | status obj       | (reserved for future watcher health pings) |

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
│   ├── socket.js                # Socket.IO setup
│   ├── rules/defaultRules.js    # alert rule definitions
│   └── routes/                  # logs.js, alerts.js, stats.js
├── sample-logs/app.log         # default watch target for local testing
├── scripts/seedDemoLogs.js     # dev-only: appends sample lines for testing
└── .env.example
```
