const fs = require("fs");
const path = require("path");
const chokidar = require("chokidar");
const { parseLine } = require("./parser");

const LOG_FILE_EXT = /\.(log|txt|json|csv)$/i;

class LogWatcher {
  /**
   * @param {string[]} targets - files or directories to watch
   * @param {(event: object) => void} onEvent - called with each parsed log line
   * @param {object} opts - { usePolling, pollInterval }
   */
  constructor(targets, onEvent, opts = {}) {
    this.targets = targets;
    this.onEvent = onEvent;
    this.opts = opts;
    this.offsets = new Map(); // filePath -> byte offset already read
    this.watcher = null;
  }

  start() {
    const existing = this.targets.filter((t) => fs.existsSync(t));
    const missing = this.targets.filter((t) => !fs.existsSync(t));
    missing.forEach((m) => console.warn(`[watcher] Path does not exist yet, will watch once created: ${m}`));

    this.watcher = chokidar.watch(this.targets, {
      persistent: true,
      ignoreInitial: false, // pick up existing file sizes as the starting offset
      usePolling: this.opts.usePolling,
      interval: this.opts.pollInterval,
      awaitWriteFinish: { stabilityThreshold: 200, pollInterval: 100 },
    });

    this.watcher
      .on("add", (filePath) => this._handleAdd(filePath))
      .on("change", (filePath) => this._handleChange(filePath))
      .on("unlink", (filePath) => this.offsets.delete(filePath))
      .on("error", (err) => console.error("[watcher] error:", err.message));

    console.log("[watcher] Watching:", this.targets.join(", "));
    return this;
  }

  stop() {
    if (this.watcher) this.watcher.close();
  }

  _isLogFile(filePath) {
    return LOG_FILE_EXT.test(filePath);
  }

  _handleAdd(filePath) {
    if (fs.statSync(filePath).isDirectory()) return;
    if (!this._isLogFile(filePath)) return;
    // Start tailing from the CURRENT end of file so we only stream new
    // events from now on (avoids replaying an entire historical file).
    const size = fs.statSync(filePath).size;
    this.offsets.set(filePath, size);
  }

  _handleChange(filePath) {
    if (!this._isLogFile(filePath)) return;
    this._readNewLines(filePath);
  }

  _readNewLines(filePath) {
    let stat;
    try {
      stat = fs.statSync(filePath);
    } catch {
      return;
    }

    let start = this.offsets.get(filePath) || 0;

    // Log rotation / truncation: file got smaller than our stored offset.
    if (stat.size < start) start = 0;

    if (stat.size === start) return; // nothing new

    const stream = fs.createReadStream(filePath, { start, end: stat.size - 1, encoding: "utf8" });
    let buffer = "";

    stream.on("data", (chunk) => {
      buffer += chunk;
    });

    stream.on("end", () => {
      this.offsets.set(filePath, stat.size);
      const lines = buffer.split(/\r?\n/).filter(Boolean);
      for (const line of lines) {
        const event = parseLine(line, path.basename(filePath));
        if (event) this.onEvent(event);
      }
    });

    stream.on("error", (err) => console.error(`[watcher] read error on ${filePath}:`, err.message));
  }
}

module.exports = LogWatcher;
