import Database from 'better-sqlite3';
import fs from 'node:fs';
import path from 'node:path';

export function openDb(dbPath) {
  fs.mkdirSync(path.dirname(dbPath), { recursive: true });
  const db = new Database(dbPath);
  db.pragma('journal_mode = WAL');
  db.exec(`
    CREATE TABLE IF NOT EXISTS captures (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      token TEXT NOT NULL,
      method TEXT NOT NULL,
      path TEXT NOT NULL,
      query TEXT NOT NULL,
      remote_addr TEXT NOT NULL,
      user_agent TEXT NOT NULL,
      headers_json TEXT NOT NULL,
      body BLOB NOT NULL,
      created_at TEXT NOT NULL
    );
    CREATE INDEX IF NOT EXISTS idx_captures_created ON captures(created_at DESC);
    CREATE INDEX IF NOT EXISTS idx_captures_token ON captures(token);
  `);
  return db;
}

export function insertCapture(db, c) {
  const stmt = db.prepare(`
    INSERT INTO captures(token, method, path, query, remote_addr, user_agent, headers_json, body, created_at)
    VALUES(@token,@method,@path,@query,@remote_addr,@user_agent,@headers_json,@body,@created_at)
  `);
  const info = stmt.run(c);
  return info.lastInsertRowid;
}

export function getCapture(db, id) {
  return db.prepare('SELECT * FROM captures WHERE id = ?').get(id);
}

export function listCaptures(db, { q = '', token = '', limit = 100 }) {
  const args = {};
  let where = '1=1';
  if (token) {
    where += ' AND token = @token';
    args.token = token;
  }
  if (q) {
    where += ' AND (headers_json LIKE @like OR user_agent LIKE @like OR remote_addr LIKE @like OR CAST(body AS TEXT) LIKE @like)';
    args.like = `%${q}%`;
  }
  args.limit = Math.min(Number(limit) || 100, 200);

  const sql = `SELECT id, token, method, path, query, remote_addr, user_agent, headers_json, length(body) as body_size, created_at
              FROM captures
              WHERE ${where}
              ORDER BY id DESC
              LIMIT @limit`;

  return db.prepare(sql).all(args);
}

export function deleteCapture(db, id) {
  return db.prepare('DELETE FROM captures WHERE id = ?').run(id).changes;
}

export function purgeOlderThan(db, isoTimestamp) {
  return db.prepare('DELETE FROM captures WHERE created_at < ?').run(isoTimestamp).changes;
}
