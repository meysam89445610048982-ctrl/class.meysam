import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { Pool } from 'pg';

export interface TeacherRecord {
  id: number;
  name: string;
  password_hash: string;
  must_change_password: boolean;
  created_at: string;
  updated_at: string;
}

export interface ClassRecord {
  id: string;
  title: string;
  code: string;
  teacher_id: number;
  teacher_name: string;
  status: 'active' | 'ended';
  schedule: string;
  weekdays: string;
  class_date: string;
  start_time: string;
  end_time: string;
  global_chat_enabled: boolean;
  created_at: string;
  student_count?: number;
}

export interface StudentRecord {
  id: string;
  class_id: string;
  name: string;
  grade: string;
  mic_allowed: boolean;
  created_at: string;
  classTitle?: string;
  classCode?: string;
}

export interface ChatMessageRecord {
  id: string;
  class_id: string;
  sender_name: string;
  sender_role: 'teacher' | 'student';
  text: string;
  time_label: string;
  created_at: string;
}

export interface TeacherSessionPayload {
  sub: string;
  role: 'teacher';
  teacherId: number;
  name: string;
  exp: number;
}

export interface StudentSessionPayload {
  sub: string;
  role: 'student';
  studentId: string;
  name: string;
  classId: string;
  avatar?: string;
  exp: number;
}

export type SessionPayload = TeacherSessionPayload | StudentSessionPayload;

const SESSION_SECRET_KEY =
  process.env.SESSION_SECRET && process.env.SESSION_SECRET.trim().length >= 16
    ? process.env.SESSION_SECRET.trim()
    : crypto.randomBytes(32).toString('hex');

export function hashPassword(password: string): string {
  const salt = crypto.randomBytes(16).toString('hex');
  const derived = crypto.scryptSync(password, salt, 64).toString('hex');
  return `${salt}:${derived}`;
}

export function verifyPassword(password: string, storedHash: string): boolean {
  const parts = storedHash.split(':');
  if (parts.length !== 2) return false;
  const [salt, keyHex] = parts;
  if (!salt || !keyHex) return false;
  const keyBuf = Buffer.from(keyHex, 'hex');
  const derivedBuf = crypto.scryptSync(password, salt, 64);
  if (keyBuf.length !== derivedBuf.length) return false;
  return crypto.timingSafeEqual(keyBuf, derivedBuf);
}

export function timingSafeEqualString(a: string, b: string): boolean {
  const bufA = Buffer.from(a, 'utf8');
  const bufB = Buffer.from(b, 'utf8');
  if (bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

export function signSessionToken(
  payload: Omit<TeacherSessionPayload, 'exp'> | Omit<StudentSessionPayload, 'exp'>,
  ttlSeconds = 60 * 60 * 12
): string {
  const fullPayload: SessionPayload = {
    ...payload,
    exp: Math.floor(Date.now() / 1000) + ttlSeconds,
  };
  const headerB64 = Buffer.from(JSON.stringify({ alg: 'HS256', typ: 'JWT' })).toString('base64url');
  const payloadB64 = Buffer.from(JSON.stringify(fullPayload)).toString('base64url');
  const data = `${headerB64}.${payloadB64}`;
  const sig = crypto.createHmac('sha256', SESSION_SECRET_KEY).update(data).digest('base64url');
  return `${data}.${sig}`;
}

export function verifySessionToken(token: string): SessionPayload | null {
  try {
    const parts = token.split('.');
    if (parts.length !== 3) return null;
    const [headerB64, payloadB64, sigB64] = parts;
    const data = `${headerB64}.${payloadB64}`;
    const expectedSig = crypto.createHmac('sha256', SESSION_SECRET_KEY).update(data).digest('base64url');
    const sigBuf = Buffer.from(sigB64, 'utf8');
    const expectedBuf = Buffer.from(expectedSig, 'utf8');
    if (sigBuf.length !== expectedBuf.length || !crypto.timingSafeEqual(sigBuf, expectedBuf)) {
      return null;
    }
    const parsed = JSON.parse(Buffer.from(payloadB64, 'base64url').toString('utf8')) as SessionPayload;
    if (!parsed || typeof parsed.exp !== 'number' || parsed.exp < Math.floor(Date.now() / 1000)) {
      return null;
    }
    if (parsed.role !== 'teacher' && parsed.role !== 'student') return null;
    return parsed;
  } catch {
    return null;
  }
}

const usePostgres = Boolean(process.env.PGHOST && process.env.PGHOST.trim() !== '');
let pgPool: Pool | null = null;
let sqliteDb: DatabaseSync | null = null;

function getSqlite(): DatabaseSync {
  if (sqliteDb) return sqliteDb;
  const dbDir = path.resolve(process.cwd(), 'database');
  if (!fs.existsSync(dbDir)) {
    fs.mkdirSync(dbDir, { recursive: true });
  }
  const dbPath = path.join(dbDir, 'kelasyar.db');
  sqliteDb = new DatabaseSync(dbPath);
  sqliteDb.exec('PRAGMA foreign_keys = ON;');
  sqliteDb.exec('PRAGMA journal_mode = WAL;');
  return sqliteDb;
}

function getPgPool(): Pool {
  if (pgPool) return pgPool;
  const sslEnabled = process.env.PGSSL === 'true';
  pgPool = new Pool({
    host: process.env.PGHOST,
    port: Number(process.env.PGPORT || 5432),
    user: process.env.PGUSER,
    password: process.env.PGPASSWORD,
    database: process.env.PGDATABASE || 'kelasyar',
    ssl: sslEnabled
      ? { rejectUnauthorized: process.env.PGSSL_REJECT_UNAUTHORIZED !== 'false' }
      : false,
  });
  return pgPool;
}

export async function initDatabase(): Promise<void> {
  if (usePostgres) {
    const pool = getPgPool();
    await pool.query(`
      CREATE TABLE IF NOT EXISTS teachers (
        id SERIAL PRIMARY KEY,
        name TEXT NOT NULL UNIQUE,
        password_hash TEXT NOT NULL,
        must_change_password BOOLEAN NOT NULL DEFAULT TRUE,
        created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
        updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
      );
      CREATE TABLE IF NOT EXISTS classes (
        id TEXT PRIMARY KEY,
        title TEXT NOT NULL,
        code VARCHAR(6) NOT NULL,
        teacher_id INTEGER NOT NULL REFERENCES teachers(id) ON DELETE CASCADE,
        teacher_name TEXT NOT NULL,
        status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'ended')),
        schedule TEXT NOT NULL DEFAULT '',
        weekdays TEXT NOT NULL DEFAULT '',
        class_date TEXT NOT NULL DEFAULT '',
        start_time TEXT NOT NULL DEFAULT '',
        end_time TEXT NOT NULL DEFAULT '',
        global_chat_enabled BOOLEAN NOT NULL DEFAULT TRUE,
        created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
      );
      CREATE UNIQUE INDEX IF NOT EXISTS idx_active_class_code
        ON classes (code)
        WHERE status = 'active';
      CREATE TABLE IF NOT EXISTS class_students (
        id TEXT PRIMARY KEY,
        class_id TEXT NOT NULL REFERENCES classes(id) ON DELETE CASCADE,
        name TEXT NOT NULL,
        grade TEXT NOT NULL DEFAULT 'پایه نهم',
        mic_allowed BOOLEAN NOT NULL DEFAULT FALSE,
        created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
      );
      CREATE INDEX IF NOT EXISTS idx_class_students_class_id
        ON class_students (class_id);
      CREATE TABLE IF NOT EXISTS chat_messages (
        id TEXT PRIMARY KEY,
        class_id TEXT NOT NULL REFERENCES classes(id) ON DELETE CASCADE,
        sender_name TEXT NOT NULL,
        sender_role TEXT NOT NULL CHECK (sender_role IN ('teacher', 'student')),
        text TEXT NOT NULL,
        time_label TEXT NOT NULL,
        created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
      );
      CREATE INDEX IF NOT EXISTS idx_chat_messages_class_id
        ON chat_messages (class_id, created_at);
    `);
    return;
  }

  const db = getSqlite();
  db.exec(`
    CREATE TABLE IF NOT EXISTS teachers (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      name TEXT NOT NULL UNIQUE,
      password_hash TEXT NOT NULL,
      must_change_password INTEGER NOT NULL DEFAULT 1,
      created_at TEXT NOT NULL DEFAULT (datetime('now')),
      updated_at TEXT NOT NULL DEFAULT (datetime('now'))
    );
    CREATE TABLE IF NOT EXISTS classes (
      id TEXT PRIMARY KEY,
      title TEXT NOT NULL,
      code TEXT NOT NULL,
      teacher_id INTEGER NOT NULL REFERENCES teachers(id) ON DELETE CASCADE,
      teacher_name TEXT NOT NULL,
      status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'ended')),
      schedule TEXT NOT NULL DEFAULT '',
      weekdays TEXT NOT NULL DEFAULT '',
      class_date TEXT NOT NULL DEFAULT '',
      start_time TEXT NOT NULL DEFAULT '',
      end_time TEXT NOT NULL DEFAULT '',
      global_chat_enabled INTEGER NOT NULL DEFAULT 1,
      created_at TEXT NOT NULL DEFAULT (datetime('now'))
    );
    CREATE UNIQUE INDEX IF NOT EXISTS idx_active_class_code
      ON classes (code)
      WHERE status = 'active';
    CREATE TABLE IF NOT EXISTS class_students (
      id TEXT PRIMARY KEY,
      class_id TEXT NOT NULL REFERENCES classes(id) ON DELETE CASCADE,
      name TEXT NOT NULL,
      grade TEXT NOT NULL DEFAULT 'پایه نهم',
      mic_allowed INTEGER NOT NULL DEFAULT 0,
      created_at TEXT NOT NULL DEFAULT (datetime('now'))
    );
    CREATE INDEX IF NOT EXISTS idx_class_students_class_id
      ON class_students (class_id);
    CREATE TABLE IF NOT EXISTS chat_messages (
      id TEXT PRIMARY KEY,
      class_id TEXT NOT NULL REFERENCES classes(id) ON DELETE CASCADE,
      sender_name TEXT NOT NULL,
      sender_role TEXT NOT NULL CHECK (sender_role IN ('teacher', 'student')),
      text TEXT NOT NULL,
      time_label TEXT NOT NULL,
      created_at TEXT NOT NULL DEFAULT (datetime('now'))
    );
    CREATE INDEX IF NOT EXISTS idx_chat_messages_class_id
      ON chat_messages (class_id, created_at);
  `);
}

function normalizeTeacher(row: Record<string, unknown>): TeacherRecord {
  return {
    id: Number(row.id),
    name: String(row.name),
    password_hash: String(row.password_hash),
    must_change_password: Boolean(row.must_change_password),
    created_at: String(row.created_at),
    updated_at: String(row.updated_at),
  };
}

function normalizeClass(row: Record<string, unknown>): ClassRecord {
  return {
    id: String(row.id),
    title: String(row.title),
    code: String(row.code),
    teacher_id: Number(row.teacher_id),
    teacher_name: String(row.teacher_name),
    status: row.status === 'ended' ? 'ended' : 'active',
    schedule: String(row.schedule || ''),
    weekdays: String(row.weekdays || ''),
    class_date: String(row.class_date || ''),
    start_time: String(row.start_time || ''),
    end_time: String(row.end_time || ''),
    global_chat_enabled: Boolean(row.global_chat_enabled),
    created_at: String(row.created_at),
    student_count: row.student_count !== undefined ? Number(row.student_count) : undefined,
  };
}

function normalizeStudent(row: Record<string, unknown>): StudentRecord {
  return {
    id: String(row.id),
    class_id: String(row.class_id),
    name: String(row.name),
    grade: String(row.grade || 'پایه نهم'),
    mic_allowed: Boolean(row.mic_allowed),
    created_at: String(row.created_at),
    classTitle: row.class_title ? String(row.class_title) : undefined,
    classCode: row.class_code ? String(row.class_code) : undefined,
  };
}

function normalizeMessage(row: Record<string, unknown>): ChatMessageRecord {
  return {
    id: String(row.id),
    class_id: String(row.class_id),
    sender_name: String(row.sender_name),
    sender_role: row.sender_role === 'teacher' ? 'teacher' : 'student',
    text: String(row.text),
    time_label: String(row.time_label),
    created_at: String(row.created_at),
  };
}

export async function countTeachers(): Promise<number> {
  if (usePostgres) {
    const res = await getPgPool().query('SELECT COUNT(*)::int AS cnt FROM teachers');
    return Number(res.rows[0]?.cnt ?? 0);
  }
  const row = getSqlite().prepare('SELECT COUNT(*) AS cnt FROM teachers').get() as { cnt: number };
  return Number(row?.cnt ?? 0);
}

export async function findTeacherByName(name: string): Promise<TeacherRecord | null> {
  if (usePostgres) {
    const res = await getPgPool().query('SELECT * FROM teachers WHERE name = $1 LIMIT 1', [name]);
    return res.rows[0] ? normalizeTeacher(res.rows[0]) : null;
  }
  const row = getSqlite()
    .prepare('SELECT * FROM teachers WHERE name = ? LIMIT 1')
    .get(name) as Record<string, unknown> | undefined;
  return row ? normalizeTeacher(row) : null;
}

export async function findTeacherById(id: number): Promise<TeacherRecord | null> {
  if (usePostgres) {
    const res = await getPgPool().query('SELECT * FROM teachers WHERE id = $1 LIMIT 1', [id]);
    return res.rows[0] ? normalizeTeacher(res.rows[0]) : null;
  }
  const row = getSqlite()
    .prepare('SELECT * FROM teachers WHERE id = ? LIMIT 1')
    .get(id) as Record<string, unknown> | undefined;
  return row ? normalizeTeacher(row) : null;
}

export async function createTeacher(
  name: string,
  password: string,
  mustChangePassword: boolean
): Promise<TeacherRecord> {
  const passwordHash = hashPassword(password);
  if (usePostgres) {
    const res = await getPgPool().query(
      `INSERT INTO teachers (name, password_hash, must_change_password)
       VALUES ($1, $2, $3)
       RETURNING *`,
      [name, passwordHash, mustChangePassword]
    );
    return normalizeTeacher(res.rows[0]);
  }
  const db = getSqlite();
  const info = db
    .prepare('INSERT INTO teachers (name, password_hash, must_change_password) VALUES (?, ?, ?)')
    .run(name, passwordHash, mustChangePassword ? 1 : 0);
  const created = db
    .prepare('SELECT * FROM teachers WHERE id = ?')
    .get(Number(info.lastInsertRowid)) as Record<string, unknown>;
  return normalizeTeacher(created);
}

export async function updateTeacherPassword(teacherId: number, newPassword: string): Promise<void> {
  const passwordHash = hashPassword(newPassword);
  if (usePostgres) {
    await getPgPool().query(
      `UPDATE teachers
       SET password_hash = $1, must_change_password = FALSE, updated_at = NOW()
       WHERE id = $2`,
      [passwordHash, teacherId]
    );
    return;
  }
  getSqlite()
    .prepare(
      `UPDATE teachers
       SET password_hash = ?, must_change_password = 0, updated_at = datetime('now')
       WHERE id = ?`
    )
    .run(passwordHash, teacherId);
}

export async function listClassesByTeacher(teacherId: number): Promise<ClassRecord[]> {
  if (usePostgres) {
    const res = await getPgPool().query(
      `SELECT c.*, COUNT(s.id)::int AS student_count
       FROM classes c
       LEFT JOIN class_students s ON s.class_id = c.id
       WHERE c.teacher_id = $1
       GROUP BY c.id
       ORDER BY c.created_at DESC`,
      [teacherId]
    );
    return res.rows.map(normalizeClass);
  }
  const rows = getSqlite()
    .prepare(
      `SELECT c.*, COUNT(s.id) AS student_count
       FROM classes c
       LEFT JOIN class_students s ON s.class_id = c.id
       WHERE c.teacher_id = ?
       GROUP BY c.id
       ORDER BY c.created_at DESC`
    )
    .all(teacherId) as Record<string, unknown>[];
  return rows.map(normalizeClass);
}

export async function findClassById(classId: string): Promise<ClassRecord | null> {
  if (usePostgres) {
    const res = await getPgPool().query('SELECT * FROM classes WHERE id = $1 LIMIT 1', [classId]);
    return res.rows[0] ? normalizeClass(res.rows[0]) : null;
  }
  const row = getSqlite()
    .prepare('SELECT * FROM classes WHERE id = ? LIMIT 1')
    .get(classId) as Record<string, unknown> | undefined;
  return row ? normalizeClass(row) : null;
}

export async function findActiveClassByCode(code: string): Promise<ClassRecord | null> {
  if (usePostgres) {
    const res = await getPgPool().query(
      `SELECT c.*, COUNT(s.id)::int AS student_count
       FROM classes c
       LEFT JOIN class_students s ON s.class_id = c.id
       WHERE c.code = $1 AND c.status = 'active'
       GROUP BY c.id
       LIMIT 1`,
      [code]
    );
    return res.rows[0] ? normalizeClass(res.rows[0]) : null;
  }
  const row = getSqlite()
    .prepare(
      `SELECT c.*, COUNT(s.id) AS student_count
       FROM classes c
       LEFT JOIN class_students s ON s.class_id = c.id
       WHERE c.code = ? AND c.status = 'active'
       GROUP BY c.id
       LIMIT 1`
    )
    .get(code) as Record<string, unknown> | undefined;
  return row ? normalizeClass(row) : null;
}

export async function generateUniqueActiveCode(): Promise<string> {
  for (let attempt = 0; attempt < 30; attempt++) {
    const candidate = String(crypto.randomInt(100000, 1000000));
    const existing = await findActiveClassByCode(candidate);
    if (!existing) return candidate;
  }
  throw new Error('امکان تولید کد یکتا وجود ندارد، لطفاً دوباره تلاش کنید.');
}

export async function createClass(input: {
  title: string;
  teacherId: number;
  teacherName: string;
  schedule: string;
  weekdays: string;
  classDate: string;
  startTime: string;
  endTime: string;
}): Promise<ClassRecord> {
  const id = `cls-${crypto.randomUUID()}`;
  const code = await generateUniqueActiveCode();
  if (usePostgres) {
    const res = await getPgPool().query(
      `INSERT INTO classes (id, title, code, teacher_id, teacher_name, status, schedule, weekdays, class_date, start_time, end_time, global_chat_enabled)
       VALUES ($1, $2, $3, $4, $5, 'active', $6, $7, $8, $9, $10, TRUE)
       RETURNING *`,
      [
        id,
        input.title,
        code,
        input.teacherId,
        input.teacherName,
        input.schedule,
        input.weekdays,
        input.classDate,
        input.startTime,
        input.endTime,
      ]
    );
    return { ...normalizeClass(res.rows[0]), student_count: 0 };
  }
  const db = getSqlite();
  db.prepare(
    `INSERT INTO classes (id, title, code, teacher_id, teacher_name, status, schedule, weekdays, class_date, start_time, end_time, global_chat_enabled)
     VALUES (?, ?, ?, ?, ?, 'active', ?, ?, ?, ?, ?, 1)`
  ).run(
    id,
    input.title,
    code,
    input.teacherId,
    input.teacherName,
    input.schedule,
    input.weekdays,
    input.classDate,
    input.startTime,
    input.endTime
  );
  const row = db.prepare('SELECT * FROM classes WHERE id = ?').get(id) as Record<string, unknown>;
  return { ...normalizeClass(row), student_count: 0 };
}

export async function regenerateClassCode(
  classId: string,
  teacherId: number
): Promise<ClassRecord | null> {
  const newCode = await generateUniqueActiveCode();
  if (usePostgres) {
    const res = await getPgPool().query(
      `UPDATE classes
       SET code = $1
       WHERE id = $2 AND teacher_id = $3 AND status = 'active'
       RETURNING *`,
      [newCode, classId, teacherId]
    );
    return res.rows[0] ? normalizeClass(res.rows[0]) : null;
  }
  const db = getSqlite();
  const info = db
    .prepare("UPDATE classes SET code = ? WHERE id = ? AND teacher_id = ? AND status = 'active'")
    .run(newCode, classId, teacherId);
  if (info.changes === 0) return null;
  const row = db.prepare('SELECT * FROM classes WHERE id = ?').get(classId) as Record<string, unknown>;
  return normalizeClass(row);
}

export async function updateClassStatus(
  classId: string,
  teacherId: number,
  status: 'active' | 'ended'
): Promise<ClassRecord | null> {
  if (status === 'active') {
    const existing = await findClassById(classId);
    if (!existing || existing.teacher_id !== teacherId) return null;
    const collision = await findActiveClassByCode(existing.code);
    const codeToUse =
      collision && collision.id !== classId ? await generateUniqueActiveCode() : existing.code;
    if (usePostgres) {
      const res = await getPgPool().query(
        `UPDATE classes SET status = 'active', code = $1 WHERE id = $2 AND teacher_id = $3 RETURNING *`,
        [codeToUse, classId, teacherId]
      );
      return res.rows[0] ? normalizeClass(res.rows[0]) : null;
    }
    const db = getSqlite();
    const info = db
      .prepare("UPDATE classes SET status = 'active', code = ? WHERE id = ? AND teacher_id = ?")
      .run(codeToUse, classId, teacherId);
    if (info.changes === 0) return null;
    const row = db.prepare('SELECT * FROM classes WHERE id = ?').get(classId) as Record<string, unknown>;
    return normalizeClass(row);
  }

  if (usePostgres) {
    const res = await getPgPool().query(
      `UPDATE classes SET status = 'ended' WHERE id = $1 AND teacher_id = $2 RETURNING *`,
      [classId, teacherId]
    );
    return res.rows[0] ? normalizeClass(res.rows[0]) : null;
  }
  const db = getSqlite();
  const info = db
    .prepare("UPDATE classes SET status = 'ended' WHERE id = ? AND teacher_id = ?")
    .run(classId, teacherId);
  if (info.changes === 0) return null;
  const row = db.prepare('SELECT * FROM classes WHERE id = ?').get(classId) as Record<string, unknown>;
  return normalizeClass(row);
}

export async function updateClassGlobalChat(
  classId: string,
  teacherId: number,
  enabled: boolean
): Promise<boolean> {
  if (usePostgres) {
    const res = await getPgPool().query(
      `UPDATE classes SET global_chat_enabled = $1 WHERE id = $2 AND teacher_id = $3`,
      [enabled, classId, teacherId]
    );
    return (res.rowCount ?? 0) > 0;
  }
  const info = getSqlite()
    .prepare('UPDATE classes SET global_chat_enabled = ? WHERE id = ? AND teacher_id = ?')
    .run(enabled ? 1 : 0, classId, teacherId);
  return info.changes > 0;
}

export async function deleteClass(classId: string, teacherId: number): Promise<boolean> {
  if (usePostgres) {
    const res = await getPgPool().query(
      'DELETE FROM classes WHERE id = $1 AND teacher_id = $2',
      [classId, teacherId]
    );
    return (res.rowCount ?? 0) > 0;
  }
  const info = getSqlite()
    .prepare('DELETE FROM classes WHERE id = ? AND teacher_id = ?')
    .run(classId, teacherId);
  return info.changes > 0;
}

export async function listStudentsByTeacher(teacherId: number): Promise<StudentRecord[]> {
  if (usePostgres) {
    const res = await getPgPool().query(
      `SELECT s.*, c.title AS class_title, c.code AS class_code
       FROM class_students s
       JOIN classes c ON c.id = s.class_id
       WHERE c.teacher_id = $1
       ORDER BY s.created_at DESC`,
      [teacherId]
    );
    return res.rows.map(normalizeStudent);
  }
  const rows = getSqlite()
    .prepare(
      `SELECT s.*, c.title AS class_title, c.code AS class_code
       FROM class_students s
       JOIN classes c ON c.id = s.class_id
       WHERE c.teacher_id = ?
       ORDER BY s.created_at DESC`
    )
    .all(teacherId) as Record<string, unknown>[];
  return rows.map(normalizeStudent);
}

export async function listStudentsByClass(classId: string): Promise<StudentRecord[]> {
  if (usePostgres) {
    const res = await getPgPool().query(
      'SELECT * FROM class_students WHERE class_id = $1 ORDER BY created_at ASC',
      [classId]
    );
    return res.rows.map(normalizeStudent);
  }
  const rows = getSqlite()
    .prepare('SELECT * FROM class_students WHERE class_id = ? ORDER BY created_at ASC')
    .all(classId) as Record<string, unknown>[];
  return rows.map(normalizeStudent);
}

export async function findStudentInClass(
  classId: string,
  studentId: string
): Promise<StudentRecord | null> {
  if (usePostgres) {
    const res = await getPgPool().query(
      'SELECT * FROM class_students WHERE id = $1 AND class_id = $2 LIMIT 1',
      [studentId, classId]
    );
    return res.rows[0] ? normalizeStudent(res.rows[0]) : null;
  }
  const row = getSqlite()
    .prepare('SELECT * FROM class_students WHERE id = ? AND class_id = ? LIMIT 1')
    .get(studentId, classId) as Record<string, unknown> | undefined;
  return row ? normalizeStudent(row) : null;
}

export async function findStudentByNameInClass(
  classId: string,
  name: string
): Promise<StudentRecord | null> {
  if (usePostgres) {
    const res = await getPgPool().query(
      'SELECT * FROM class_students WHERE class_id = $1 AND name = $2 LIMIT 1',
      [classId, name]
    );
    return res.rows[0] ? normalizeStudent(res.rows[0]) : null;
  }
  const row = getSqlite()
    .prepare('SELECT * FROM class_students WHERE class_id = ? AND name = ? LIMIT 1')
    .get(classId, name) as Record<string, unknown> | undefined;
  return row ? normalizeStudent(row) : null;
}

export async function addStudentToClass(input: {
  classId: string;
  name: string;
  grade?: string;
  micAllowed?: boolean;
}): Promise<StudentRecord> {
  const id = `stu-${crypto.randomUUID()}`;
  const grade = input.grade?.trim() || 'پایه نهم';
  const micAllowed = Boolean(input.micAllowed);
  if (usePostgres) {
    const res = await getPgPool().query(
      `INSERT INTO class_students (id, class_id, name, grade, mic_allowed)
       VALUES ($1, $2, $3, $4, $5)
       RETURNING *`,
      [id, input.classId, input.name, grade, micAllowed]
    );
    return normalizeStudent(res.rows[0]);
  }
  const db = getSqlite();
  db.prepare(
    `INSERT INTO class_students (id, class_id, name, grade, mic_allowed)
     VALUES (?, ?, ?, ?, ?)`
  ).run(id, input.classId, input.name, grade, micAllowed ? 1 : 0);
  const row = db
    .prepare('SELECT * FROM class_students WHERE id = ?')
    .get(id) as Record<string, unknown>;
  return normalizeStudent(row);
}

export async function updateStudentMic(
  classId: string,
  studentId: string,
  allowed: boolean
): Promise<boolean> {
  if (usePostgres) {
    const res = await getPgPool().query(
      'UPDATE class_students SET mic_allowed = $1 WHERE id = $2 AND class_id = $3',
      [allowed, studentId, classId]
    );
    return (res.rowCount ?? 0) > 0;
  }
  const info = getSqlite()
    .prepare('UPDATE class_students SET mic_allowed = ? WHERE id = ? AND class_id = ?')
    .run(allowed ? 1 : 0, studentId, classId);
  return info.changes > 0;
}

export async function muteAllStudentsInClass(classId: string): Promise<void> {
  if (usePostgres) {
    await getPgPool().query(
      'UPDATE class_students SET mic_allowed = FALSE WHERE class_id = $1',
      [classId]
    );
    return;
  }
  getSqlite()
    .prepare('UPDATE class_students SET mic_allowed = 0 WHERE class_id = ?')
    .run(classId);
}

export async function removeStudentFromClass(
  classId: string,
  studentId: string
): Promise<boolean> {
  if (usePostgres) {
    const res = await getPgPool().query(
      'DELETE FROM class_students WHERE id = $1 AND class_id = $2',
      [studentId, classId]
    );
    return (res.rowCount ?? 0) > 0;
  }
  const info = getSqlite()
    .prepare('DELETE FROM class_students WHERE id = ? AND class_id = ?')
    .run(studentId, classId);
  return info.changes > 0;
}

export async function listChatMessages(
  classId: string,
  limit = 100
): Promise<ChatMessageRecord[]> {
  if (usePostgres) {
    const res = await getPgPool().query(
      `SELECT * FROM (
         SELECT * FROM chat_messages WHERE class_id = $1 ORDER BY created_at DESC LIMIT $2
       ) sub ORDER BY created_at ASC`,
      [classId, limit]
    );
    return res.rows.map(normalizeMessage);
  }
  const rows = getSqlite()
    .prepare(
      `SELECT * FROM (
         SELECT * FROM chat_messages WHERE class_id = ? ORDER BY created_at DESC LIMIT ?
       ) ORDER BY created_at ASC`
    )
    .all(classId, limit) as Record<string, unknown>[];
  return rows.map(normalizeMessage);
}

export async function addChatMessage(input: {
  classId: string;
  senderName: string;
  senderRole: 'teacher' | 'student';
  text: string;
  timeLabel: string;
}): Promise<ChatMessageRecord> {
  const id = `msg-${crypto.randomUUID()}`;
  if (usePostgres) {
    const res = await getPgPool().query(
      `INSERT INTO chat_messages (id, class_id, sender_name, sender_role, text, time_label)
       VALUES ($1, $2, $3, $4, $5, $6)
       RETURNING *`,
      [id, input.classId, input.senderName, input.senderRole, input.text, input.timeLabel]
    );
    return normalizeMessage(res.rows[0]);
  }
  const db = getSqlite();
  db.prepare(
    `INSERT INTO chat_messages (id, class_id, sender_name, sender_role, text, time_label)
     VALUES (?, ?, ?, ?, ?, ?)`
  ).run(id, input.classId, input.senderName, input.senderRole, input.text, input.timeLabel);
  const row = db
    .prepare('SELECT * FROM chat_messages WHERE id = ?')
    .get(id) as Record<string, unknown>;
  return normalizeMessage(row);
}
