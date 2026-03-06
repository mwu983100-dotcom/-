// server.js - 沈招娣项目后端核心（单文件部署版）
// 依赖：express, sqlite3, bcrypt, jsonwebtoken, cors, dotenv
// 安装命令：npm install express sqlite3 bcrypt jsonwebtoken cors dotenv

const express = require('express');
const sqlite3 = require('sqlite3').verbose();
const bcrypt = require('bcrypt');
const jwt = require('jsonwebtoken');
const cors = require('cors');
const path = require('path');
require('dotenv').config();

// ========== 配置 ==========
const PORT = process.env.PORT || 3001;
const JWT_SECRET = process.env.JWT_SECRET || 'shen_zhaodi_memory_2026'; // 生产环境务必设置环境变量
const DB_PATH = process.env.NODE_ENV === 'production'
  ? '/var/data/memory.db' // Render持久化存储路径（重启会丢失，如需持久可用付费Disk或外部DB）
  : path.join(__dirname, 'memory.db');

// ========== 初始化 ==========
const app = express();
app.use(cors({ origin: process.env.FRONTEND_URL || 'http://localhost:5173', credentials: true }));
app.use(express.json({ limit: '10mb' }));

// 数据库初始化（自动建表）
function initDB() {
  const db = new sqlite3.Database(DB_PATH);
  db.serialize(() => {
    // 用户表（密码bcrypt加密）
    db.run(`CREATE TABLE IF NOT EXISTS users (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      username TEXT UNIQUE NOT NULL,
      password_hash TEXT NOT NULL,
      created_at DATETIME DEFAULT CURRENT_TIMESTAMP
    )`);

    // 会话表（关联用户）
    db.run(`CREATE TABLE IF NOT EXISTS sessions (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      user_id INTEGER NOT NULL,
      name TEXT DEFAULT '新对话',
      created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
      updated_at DATETIME DEFAULT CURRENT_TIMESTAMP,
      FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
    )`);

    // 消息表（含摘要标记）
    db.run(`CREATE TABLE IF NOT EXISTS messages (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      session_id INTEGER NOT NULL,
      user_id INTEGER NOT NULL,
      content TEXT NOT NULL,
      role TEXT CHECK(role IN ('user', 'ai', 'summary')) DEFAULT 'user',
      timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
      FOREIGN KEY(session_id) REFERENCES sessions(id) ON DELETE CASCADE,
      FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
    )`);

    // 触发器：消息插入时自动更新会话的 updated_at
    db.run(`CREATE TRIGGER IF NOT EXISTS update_session_time
      AFTER INSERT ON messages
      BEGIN
        UPDATE sessions SET updated_at = CURRENT_TIMESTAMP WHERE id = NEW.session_id;
      END`);
  });
  return db;
}

const db = initDB();

// ========== 认证中间件 ==========
function authenticateToken(req, res, next) {
  const authHeader = req.headers['authorization'];
  const token = authHeader?.split(' ')[1]; // 修复：提取实际token
  if (!token) return res.status(401).json({ error: '未提供认证令牌' });

  jwt.verify(token, JWT_SECRET, (err, user) => {
    if (err) return res.status(403).json({ error: '令牌无效或已过期' });
    req.user = user;
    next();
  });
}

// ========== 路由 ==========
// 1. 注册
app.post('/api/register', async (req, res) => {
  const { username, password } = req.body;
  if (!username || !password || username.length < 3 || password.length < 6) {
    return res.status(400).json({ error: '用户名≥3位，密码≥6位' });
  }

  try {
    const hashed = await bcrypt.hash(password, 10);
    db.run('INSERT INTO users (username, password_hash) VALUES (?, ?)',
      [username, hashed], function(err) {
        if (err?.message.includes('UNIQUE')) return res.status(409).json({ error: '用户名已存在' });
        if (err) return res.status(500).json({ error: '注册失败' });

        const userId = this.lastID; // 正确获取新用户ID

        // 自动生成欢迎会话
        db.run('INSERT INTO sessions (user_id, name) VALUES (?, ?)',
          [userId, '✨ 初遇'], (err) => {
            if (err) console.error('创建欢迎会话失败', err);
          });

        const token = jwt.sign({ id: userId, username }, JWT_SECRET, { expiresIn: '30d' });
        res.status(201).json({ token, userId, username });
      });
  } catch (e) {
    res.status(500).json({ error: '服务器错误' });
  }
});

// 2. 登录
app.post('/api/login', (req, res) => {
  const { username, password } = req.body;
  db.get('SELECT id, password_hash FROM users WHERE username = ?', [username], async (err, user) => {
    if (err || !user) return res.status(401).json({ error: '用户名或密码错误' });
    const valid = await bcrypt.compare(password, user.password_hash);
    if (!valid) return res.status(401).json({ error: '用户名或密码错误' });

    const token = jwt.sign({ id: user.id, username }, JWT_SECRET, { expiresIn: '30d' });
    res.json({ token, userId: user.id, username });
  });
});

// 3. 会话管理（需认证）
app.use('/api/sessions', authenticateToken);
app.use('/api/messages', authenticateToken);

// 获取用户所有会话（按更新时间倒序）
app.get('/api/sessions', (req, res) => {
  db.all(`SELECT id, name, created_at, updated_at
          FROM sessions
          WHERE user_id = ?
          ORDER BY updated_at DESC`, [req.user.id], (err, rows) => {
    if (err) return res.status(500).json({ error: '查询失败' });
    res.json(rows);
  });
});

// 创建新会话
app.post('/api/sessions', (req, res) => {
  const { name = '新对话' } = req.body;
  db.run('INSERT INTO sessions (user_id, name) VALUES (?, ?)',
    [req.user.id, name], function(err) {
      if (err) return res.status(500).json({ error: '创建失败' });
      res.status(201).json({ id: this.lastID, name, user_id: req.user.id });
    });
});

// 删除会话（级联删除消息）
app.delete('/api/sessions/:id', (req, res) => {
  db.run('DELETE FROM sessions WHERE id = ? AND user_id = ?',
    [req.params.id, req.user.id], function(err) {
      if (err) return res.status(500).json({ error: '删除失败' });
      res.json({ deleted: this.changes > 0 });
    });
});

// 4. 消息管理
// 获取会话消息（含摘要）
app.get('/api/sessions/:sessionId/messages', (req, res) => {
  db.all(`SELECT id, content, role, timestamp
          FROM messages
          WHERE session_id = ? AND user_id = ?
          ORDER BY timestamp ASC`,
    [req.params.sessionId, req.user.id], (err, rows) => {
      if (err) return res.status(500).json({ error: '查询失败' });
      res.json(rows);
    });
});

// 保存消息（支持单条/批量，含摘要标记）
app.post('/api/messages', (req, res) => {
  const { sessionId, messages } = req.body; // messages: [{content, role}]
  if (!Array.isArray(messages) || messages.length === 0) {
    return res.status(400).json({ error: '消息列表不能为空' });
  }

  const stmt = db.prepare(`
    INSERT INTO messages (session_id, user_id, content, role)
    VALUES (?, ?, ?, ?)
  `);

  let errorCount = 0;
  db.serialize(() => {
    messages.forEach(msg => {
      stmt.run(sessionId, req.user.id, msg.content, msg.role || 'user', (err) => {
        if (err) {
          console.error('消息插入失败', err);
          errorCount++;
        }
      });
    });
    stmt.finalize();

    if (errorCount === 0) {
      res.status(201).json({ saved: messages.length });
    } else {
      res.status(500).json({ error: `部分消息保存失败，失败数: ${errorCount}` });
    }
  });
});

// 删除单条消息（谨慎使用）
app.delete('/api/messages/:id', (req, res) => {
  // 可选的增强验证：确保消息属于该用户的会话
  db.run('DELETE FROM messages WHERE id = ? AND user_id = ?',
    [req.params.id, req.user.id], function(err) {
      if (err) return res.status(500).json({ error: '删除失败' });
      res.json({ deleted: this.changes > 0 });
    });
});

// ========== 健康检查（Render必备） ==========
app.get('/health', (req, res) => res.json({ status: 'ok', timestamp: new Date().toISOString() }));

// ========== 启动 ==========
app.listen(PORT, () => {
  console.log(`✨ 沈招娣后端启动成功 | 端口: ${PORT} | 数据库: ${DB_PATH}`);
  console.log(`🔐 认证密钥: ${JWT_SECRET.substring(0,4)}... (生产环境请设环境变量)`);
  console.log(`🚀 前端地址: ${process.env.FRONTEND_URL || 'http://localhost:5173'}`);
});

// 错误处理（优雅退出）
process.on('SIGTERM', () => {
  db.close(() => process.exit(0));
});