require('dotenv').config();
const express = require('express');
const http = require('http');
const { Server } = require('socket.io');
const cors = require('cors');
const cookieParser = require('cookie-parser');
const path = require('path');
const jwt = require('jsonwebtoken');
const { query } = require('./config/database');
const {
  helmetConfig,
  generalLimiter,
  xssMiddleware,
  sqlInjectionDetector,
} = require('./middleware/security');

const app = express();
const server = http.createServer(app);

// ============================================
// SOCKET.IO - Real-time
// ============================================
const io = new Server(server, {
  cors: {
    origin: process.env.FRONTEND_URL || '*',
    methods: ['GET', 'POST'],
    credentials: true,
  },
  pingTimeout: 60000,
  pingInterval: 25000,
});

// Track online users
const onlineUsers = new Map(); // socketId -> { userId, username }

io.use((socket, next) => {
  const token = socket.handshake.auth?.token;
  if (!token) return next(); // Allow anonymous connection for live count

  try {
    const decoded = jwt.verify(token, process.env.JWT_SECRET);
    socket.userId = decoded.userId;
    next();
  } catch (e) {
    next(); // Non-authenticated but connected
  }
});

io.on('connection', async (socket) => {
  let username = 'anon';

  if (socket.userId) {
    try {
      const result = await query(
        'SELECT username FROM users WHERE id = $1',
        [socket.userId]
      );
      if (result.rows.length > 0) {
        username = result.rows[0].username;
        onlineUsers.set(socket.id, { userId: socket.userId, username });

        // Update last_seen
        query('UPDATE users SET last_seen = NOW() WHERE id = $1', [socket.userId]).catch(() => {});
      }
    } catch (e) {}
  }

  // Emit updated live count to everyone
  io.emit('liveCount', onlineUsers.size);
  io.emit('userJoined', { username, count: onlineUsers.size });

  // Join personal room for DM notifications
  if (socket.userId) {
    socket.join(`user:${socket.userId}`);
  }

  // Handle new message notification
  socket.on('sendMessageNotify', (data) => {
    if (!socket.userId || !data.receiverId || !data.messageId) return;

    // Notify receiver
    io.to(`user:${data.receiverId}`).emit('newMessage', {
      senderId: socket.userId,
      senderUsername: username,
      messageId: data.messageId,
    });
  });

  socket.on('disconnect', () => {
    onlineUsers.delete(socket.id);
    io.emit('liveCount', onlineUsers.size);
  });
});

// ============================================
// EXPRESS MIDDLEWARE
// ============================================
app.set('trust proxy', 1);

// Security
app.use(helmetConfig);

// CORS
app.use(cors({
  origin: process.env.FRONTEND_URL || '*',
  credentials: true,
  methods: ['GET', 'POST', 'PUT', 'DELETE', 'OPTIONS'],
  allowedHeaders: ['Content-Type', 'Authorization'],
}));

// Body parsing
app.use(express.json({ limit: '10mb' }));
app.use(express.urlencoded({ extended: true, limit: '10mb' }));
app.use(cookieParser());

// Security middleware
app.use(xssMiddleware);
app.use(sqlInjectionDetector);
app.use(generalLimiter);

// Static files for uploads
app.use('/uploads', (req, res, next) => {
  // Security: only allow image files
  const ext = path.extname(req.path).toLowerCase();
  if (!['.webp', '.jpg', '.jpeg', '.png', '.gif'].includes(ext)) {
    return res.status(403).json({ error: 'Forbidden.' });
  }
  next();
}, express.static(path.join(__dirname, 'uploads'), {
  maxAge: '7d',
  etag: true,
}));

// ============================================
// API ROUTES
// ============================================
app.use('/api/auth', require('./routes/auth'));
app.use('/api/users', require('./routes/users'));
app.use('/api/posts', require('./routes/posts'));
app.use('/api/messages', require('./routes/messages'));

// Live stats endpoint
app.get('/api/stats/live', (req, res) => {
  res.json({
    onlineCount: onlineUsers.size,
    timestamp: new Date().toISOString(),
  });
});

// Health check
app.get('/health', (req, res) => {
  res.json({ status: 'ok', timestamp: new Date().toISOString() });
});

// 404
app.use('*', (req, res) => {
  res.status(404).json({ error: 'Route not found.' });
});

// Global error handler
app.use((err, req, res, next) => {
  console.error('Unhandled error:', err);

  if (err.code === 'LIMIT_FILE_SIZE') {
    return res.status(400).json({ error: 'File too large. Max 5MB.' });
  }
  if (err.message?.includes('Only JPEG')) {
    return res.status(400).json({ error: err.message });
  }

  res.status(500).json({ error: 'Internal server error.' });
});

// ============================================
// START SERVER
// ============================================
const PORT = process.env.PORT || 3000;

server.listen(PORT, () => {
  console.log(`
  ╔══════════════════════════════════════╗
  ║     ANONIM SHOP AZ - SERVER          ║
  ║     Port: ${PORT}                       ║
  ║     Mode: ${process.env.NODE_ENV || 'development'}                 ║
  ╚══════════════════════════════════════╝
  `);
});

// Graceful shutdown
process.on('SIGTERM', () => {
  console.log('SIGTERM received, shutting down...');
  server.close(() => process.exit(0));
});

module.exports = { app, io };
