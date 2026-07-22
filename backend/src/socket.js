const { Server } = require("socket.io");

function createSocketServer(httpServer, corsOrigin) {
  const io = new Server(httpServer, {
    cors: { origin: corsOrigin, methods: ["GET", "POST"] },
  });

  io.on("connection", (socket) => {
    console.log(`[socket] client connected: ${socket.id}`);
    socket.on("disconnect", () => console.log(`[socket] client disconnected: ${socket.id}`));
  });

  return {
    io,
    emitLog: (log) => io.emit("log:new", log),
    emitAlert: (alert) => io.emit("alert:new", alert),
    emitAlertUpdate: (alert) => io.emit("alert:update", alert),
    emitStatus: (status) => io.emit("watcher:status", status),
  };
}

module.exports = { createSocketServer };
