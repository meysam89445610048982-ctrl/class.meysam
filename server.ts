import 'dotenv/config';
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import cors from 'cors';
import express, { type NextFunction, type Request, type Response } from 'express';
import { Server as SocketIOServer, type Socket } from 'socket.io';
import {
  addChatMessage,
  addStudentToClass,
  countTeachers,
  createClass,
  createTeacher,
  deleteClass,
  findActiveClassByCode,
  findClassById,
  findStudentByNameInClass,
  findStudentInClass,
  findTeacherById,
  findTeacherByName,
  initDatabase,
  listChatMessages,
  listClassesByTeacher,
  listStudentsByClass,
  listStudentsByTeacher,
  muteAllStudentsInClass,
  regenerateClassCode,
  removeStudentFromClass,
  signSessionToken,
  timingSafeEqualString,
  updateClassGlobalChat,
  updateClassStatus,
  updateStudentMic,
  updateTeacherPassword,
  verifyPassword,
  verifySessionToken,
  type SessionPayload,
  type TeacherSessionPayload,
} from './backend/db.ts';

interface LiveParticipantState {
  socketId: string;
  userId: string;
  name: string;
  role: 'teacher' | 'student';
  avatar?: string;
  micAllowed: boolean;
  micOn: boolean;
  cameraOn: boolean;
  handRaised: boolean;
  screenSharing: boolean;
  screenStreamId: string | null;
  online: boolean;
}

interface AuthedRequest extends Request {
  auth?: SessionPayload;
}

const PORT = Number(process.env.PORT || 3000);
const STANDALONE_BACKEND = process.env.STANDALONE_BACKEND === 'true';

function getAllowedOrigins(): string[] {
  const configured = (process.env.CORS_ORIGIN || '')
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean);
  if (process.env.APP_URL && process.env.APP_URL !== 'MY_APP_URL') {
    configured.push(process.env.APP_URL.trim());
  }
  return Array.from(new Set(configured));
}

function isOriginAllowed(origin: string | undefined): boolean {
  if (!origin) return true;
  const allowlist = getAllowedOrigins();
  if (allowlist.includes(origin)) return true;
  try {
    const parsed = new URL(origin);
    if (
      parsed.hostname === 'localhost' ||
      parsed.hostname === '127.0.0.1' ||
      parsed.hostname.endsWith('.run.app')
    ) {
      return true;
    }
  } catch {
    return false;
  }
  return false;
}

function sanitizeAvatarUrl(url: unknown): string | undefined {
  if (typeof url !== 'string') return undefined;
  const trimmed = url.trim();
  if (!trimmed) return undefined;
  try {
    const parsed = new URL(trimmed);
    if (parsed.protocol === 'https:' || parsed.protocol === 'http:') {
      return trimmed;
    }
  } catch {
    return undefined;
  }
  return undefined;
}

function toPersianDigitsServer(input: string | number): string {
  const digits = ['۰', '۱', '۲', '۳', '۴', '۵', '۶', '۷', '۸', '۹'];
  return String(input).replace(/\d/g, (d) => digits[Number(d)] ?? d);
}

function formatPersianTimeNow(): string {
  try {
    return new Intl.DateTimeFormat('fa-IR', {
      hour: '2-digit',
      minute: '2-digit',
      hour12: false,
    }).format(new Date());
  } catch {
    const now = new Date();
    const hh = String(now.getHours()).padStart(2, '0');
    const mm = String(now.getMinutes()).padStart(2, '0');
    return toPersianDigitsServer(`${hh}:${mm}`);
  }
}

function buildScheduleServer(params: {
  weekdays: string[];
  classDate: string;
  startTime: string;
  endTime: string;
}): string {
  const parts: string[] = [];
  if (params.weekdays.length > 0) {
    parts.push(params.weekdays.join(' و '));
  }
  if (/^\d{4}-\d{2}-\d{2}$/.test(params.classDate)) {
    const dt = new Date(`${params.classDate}T12:00:00Z`);
    if (!Number.isNaN(dt.getTime())) {
      try {
        parts.push(
          new Intl.DateTimeFormat('fa-IR', {
            year: 'numeric',
            month: 'long',
            day: 'numeric',
          }).format(dt)
        );
      } catch {
        parts.push(toPersianDigitsServer(params.classDate));
      }
    }
  }
  if (params.startTime && params.endTime) {
    parts.push(
      `ساعت ${toPersianDigitsServer(params.startTime)} تا ${toPersianDigitsServer(params.endTime)}`
    );
  }
  return parts.join(' • ') || 'برگزاری آنلاین';
}

function getIceServers() {
  const stunRaw = process.env.STUN_URLS || 'stun:stun.l.google.com:19302,stun:stun1.l.google.com:19302';
  const stunUrls = stunRaw
    .split(',')
    .map((u) => u.trim())
    .filter(Boolean);
  const iceServers: Array<{ urls: string | string[]; username?: string; credential?: string }> = [];
  if (stunUrls.length > 0) {
    iceServers.push({ urls: stunUrls });
  }
  const turnUrl = process.env.TURN_URL?.trim();
  if (turnUrl) {
    iceServers.push({
      urls: turnUrl,
      ...(process.env.TURN_USERNAME ? { username: process.env.TURN_USERNAME } : {}),
      ...(process.env.TURN_CREDENTIAL ? { credential: process.env.TURN_CREDENTIAL } : {}),
    });
  }
  return iceServers;
}

function requireAuth(req: AuthedRequest, res: Response, next: NextFunction) {
  const header = req.headers.authorization;
  if (!header || !header.startsWith('Bearer ')) {
    res.status(401).json({ error: 'احراز هویت انجام نشده است.' });
    return;
  }
  const token = header.slice('Bearer '.length).trim();
  const payload = verifySessionToken(token);
  if (!payload) {
    res.status(401).json({ error: 'نشست کاربری معتبر نیست یا منقضی شده است.' });
    return;
  }
  req.auth = payload;
  next();
}

function requireTeacher(
  req: AuthedRequest,
  res: Response,
  next: NextFunction
): asserts req is AuthedRequest & { auth: TeacherSessionPayload } {
  requireAuth(req, res, () => {
    if (!req.auth || req.auth.role !== 'teacher') {
      res.status(403).json({ error: 'این بخش فقط برای مدرسان قابل دسترس است.' });
      return;
    }
    next();
  });
}

async function main() {
  await initDatabase();

  const app = express();
  app.set('trust proxy', 1);
  app.use(express.json({ limit: '1mb' }));
  app.use(
    cors({
      origin: (origin, cb) => {
        if (isOriginAllowed(origin)) cb(null, true);
        else cb(new Error('Origin not allowed by CORS'));
      },
      credentials: false,
    })
  );

  const httpServer = http.createServer(app);
  const io = new SocketIOServer(httpServer, {
    cors: {
      origin: (origin, cb) => {
        if (isOriginAllowed(origin)) cb(null, true);
        else cb(new Error('Origin not allowed by CORS'));
      },
      methods: ['GET', 'POST'],
    },
  });

  // In-memory live room participant tracking: classId -> Map<socketId, LiveParticipantState>
  const rooms = new Map<string, Map<string, LiveParticipantState>>();

  const getRoomMap = (classId: string) => {
    let map = rooms.get(classId);
    if (!map) {
      map = new Map();
      rooms.set(classId, map);
    }
    return map;
  };

  const broadcastRoomState = async (classId: string) => {
    const cls = await findClassById(classId);
    if (!cls) return;
    const rosterRows = await listStudentsByClass(classId);
    const roomMap = rooms.get(classId);
    const participants = roomMap ? Array.from(roomMap.values()) : [];
    io.to(`class:${classId}`).emit('room:state', {
      classInfo: {
        id: cls.id,
        title: cls.title,
        globalChatEnabled: cls.global_chat_enabled,
      },
      participants,
      roster: rosterRows.map((r) => ({
        id: r.id,
        name: r.name,
        grade: r.grade,
        micAllowed: r.mic_allowed,
      })),
    });
  };

  const closeLiveRoom = (classId: string, reason: string) => {
    io.to(`class:${classId}`).emit('room:ended', { reason });
    const roomMap = rooms.get(classId);
    if (roomMap) {
      for (const sid of roomMap.keys()) {
        const s = io.sockets.sockets.get(sid);
        if (s) s.leave(`class:${classId}`);
      }
      rooms.delete(classId);
    }
  };

  // -------------------------------------------------------------------------
  // REST API ROUTES
  // -------------------------------------------------------------------------
  app.get('/api/health', (_req, res) => {
    res.json({ ok: true });
  });

  app.get('/api/auth/teacher/status', async (_req, res) => {
    try {
      const teacherCount = await countTeachers();
      const hasInitialPasswordEnv = Boolean(
        process.env.INITIAL_TEACHER_PASSWORD && process.env.INITIAL_TEACHER_PASSWORD.trim().length > 0
      );
      res.json({ hasInitialPasswordEnv, teacherCount });
    } catch {
      res.status(500).json({ error: 'خطا در بررسی وضعیت سرور' });
    }
  });

  // One-time bootstrap route when INITIAL_TEACHER_PASSWORD is unset and no teacher exists yet
  app.post('/api/auth/teacher/bootstrap', async (req, res) => {
    try {
      const configuredInitial = process.env.INITIAL_TEACHER_PASSWORD?.trim();
      const existingCount = await countTeachers();
      if (configuredInitial || existingCount > 0) {
        res.status(403).json({
          error: 'ثبت‌نام اولیه قبلاً انجام شده یا رمز عبور اولیه در تنظیمات سرور تعریف شده است.',
        });
        return;
      }
      const name = typeof req.body?.name === 'string' ? req.body.name.trim() : '';
      const password = typeof req.body?.password === 'string' ? req.body.password : '';
      if (!name || name.length > 80) {
        res.status(400).json({ error: 'لطفاً نام معتبر مدرس را وارد کنید.' });
        return;
      }
      if (password.length < 4 || password.length > 128) {
        res.status(400).json({ error: 'رمز عبور باید حداقل ۴ کاراکتر باشد.' });
        return;
      }
      const teacher = await createTeacher(name, password, false);
      const token = signSessionToken({
        sub: `teacher-${teacher.id}`,
        role: 'teacher',
        teacherId: teacher.id,
        name: teacher.name,
      });
      res.json({
        token,
        teacher: {
          id: teacher.id,
          name: teacher.name,
          mustChangePassword: teacher.must_change_password,
        },
      });
    } catch {
      res.status(500).json({ error: 'خطا در ایجاد حساب مدرس' });
    }
  });

  app.post('/api/auth/teacher/login', async (req, res) => {
    try {
      const name = typeof req.body?.name === 'string' ? req.body.name.trim() : '';
      const password = typeof req.body?.password === 'string' ? req.body.password : '';
      if (!name || !password) {
        res.status(400).json({ error: 'لطفاً نام معلم و رمز عبور را وارد کنید.' });
        return;
      }

      let teacher = await findTeacherByName(name);
      if (teacher) {
        if (!verifyPassword(password, teacher.password_hash)) {
          res.status(401).json({ error: 'نام معلم یا رمز عبور صحیح نیست.' });
          return;
        }
      } else {
        const configuredInitial = process.env.INITIAL_TEACHER_PASSWORD?.trim();
        if (!configuredInitial || !timingSafeEqualString(password, configuredInitial)) {
          res.status(401).json({ error: 'نام معلم یا رمز عبور صحیح نیست.' });
          return;
        }
        teacher = await createTeacher(name, password, true);
      }

      const token = signSessionToken({
        sub: `teacher-${teacher.id}`,
        role: 'teacher',
        teacherId: teacher.id,
        name: teacher.name,
      });

      res.json({
        token,
        teacher: {
          id: teacher.id,
          name: teacher.name,
          mustChangePassword: teacher.must_change_password,
        },
      });
    } catch {
      res.status(500).json({ error: 'خطا در ورود مدرس' });
    }
  });

  app.post('/api/auth/student/join', async (req, res) => {
    try {
      const studentName =
        typeof req.body?.studentName === 'string' ? req.body.studentName.trim() : '';
      const code = typeof req.body?.code === 'string' ? req.body.code.trim() : '';
      const avatar = sanitizeAvatarUrl(req.body?.avatar);

      if (!studentName || studentName.length > 80) {
        res.status(400).json({ error: 'لطفاً نام و نام خانوادگی معتبر وارد کنید.' });
        return;
      }
      if (!/^\d{6}$/.test(code)) {
        res.status(400).json({ error: 'کد کلاس وارد شده معتبر نیست' });
        return;
      }

      const cls = await findActiveClassByCode(code);
      if (!cls) {
        res.status(404).json({ error: 'کد کلاس وارد شده معتبر نیست یا کلاس به پایان رسیده است' });
        return;
      }

      let student = await findStudentByNameInClass(cls.id, studentName);
      if (!student) {
        student = await addStudentToClass({
          classId: cls.id,
          name: studentName,
          grade: 'دانش‌آموز',
          micAllowed: false,
        });
      }

      const token = signSessionToken({
        sub: student.id,
        role: 'student',
        studentId: student.id,
        name: student.name,
        classId: cls.id,
        ...(avatar ? { avatar } : {}),
      });

      await broadcastRoomState(cls.id);

      res.json({
        token,
        classSession: cls,
        student: {
          id: student.id,
          name: student.name,
          micAllowed: student.mic_allowed,
          avatar,
        },
      });
    } catch {
      res.status(500).json({ error: 'خطا در ورود دانش‌آموز به کلاس' });
    }
  });

  app.get('/api/webrtc/ice-config', requireAuth, (_req, res) => {
    res.json({ iceServers: getIceServers() });
  });

  app.post('/api/teacher/change-password', requireTeacher, async (req: AuthedRequest, res) => {
    try {
      const auth = req.auth as TeacherSessionPayload;
      const currentPassword =
        typeof req.body?.currentPassword === 'string' ? req.body.currentPassword : '';
      const newPassword = typeof req.body?.newPassword === 'string' ? req.body.newPassword : '';
      if (!currentPassword || newPassword.length < 4 || newPassword.length > 128) {
        res.status(400).json({ error: 'رمز عبور جدید باید حداقل ۴ کاراکتر باشد.' });
        return;
      }
      const teacher = await findTeacherById(auth.teacherId);
      if (!teacher || !verifyPassword(currentPassword, teacher.password_hash)) {
        res.status(401).json({ error: 'رمز عبور فعلی صحیح نیست.' });
        return;
      }
      await updateTeacherPassword(teacher.id, newPassword);
      res.json({ ok: true, message: 'رمز عبور با موفقیت تغییر یافت.' });
    } catch {
      res.status(500).json({ error: 'خطا در تغییر رمز عبور' });
    }
  });

  app.get('/api/teacher/classes', requireTeacher, async (req: AuthedRequest, res) => {
    try {
      const auth = req.auth as TeacherSessionPayload;
      const classes = await listClassesByTeacher(auth.teacherId);
      res.json({ classes });
    } catch {
      res.status(500).json({ error: 'خطا در دریافت لیست کلاس‌ها' });
    }
  });

  app.post('/api/teacher/classes', requireTeacher, async (req: AuthedRequest, res) => {
    try {
      const auth = req.auth as TeacherSessionPayload;
      const title = typeof req.body?.title === 'string' ? req.body.title.trim() : '';
      const weekdaysArr = Array.isArray(req.body?.weekdays)
        ? req.body.weekdays.filter((d: unknown): d is string => typeof d === 'string' && d.trim() !== '')
        : [];
      const classDate = typeof req.body?.classDate === 'string' ? req.body.classDate.trim() : '';
      const startTime = typeof req.body?.startTime === 'string' ? req.body.startTime.trim() : '';
      const endTime = typeof req.body?.endTime === 'string' ? req.body.endTime.trim() : '';

      if (!title || title.length > 120) {
        res.status(400).json({ error: 'لطفاً نام معتبر کلاس را وارد کنید.' });
        return;
      }

      const schedule = buildScheduleServer({
        weekdays: weekdaysArr,
        classDate,
        startTime,
        endTime,
      });

      const classSession = await createClass({
        title,
        teacherId: auth.teacherId,
        teacherName: auth.name,
        schedule,
        weekdays: weekdaysArr.join('، '),
        classDate,
        startTime,
        endTime,
      });

      res.status(201).json({ classSession });
    } catch {
      res.status(500).json({ error: 'خطا در ساخت کلاس جدید' });
    }
  });

  app.post(
    '/api/teacher/classes/:id/regenerate-code',
    requireTeacher,
    async (req: AuthedRequest, res) => {
      try {
        const auth = req.auth as TeacherSessionPayload;
        const classId = String(req.params.id || '');
        const updated = await regenerateClassCode(classId, auth.teacherId);
        if (!updated) {
          res.status(404).json({ error: 'کلاس فعال یافت نشد.' });
          return;
        }
        res.json({ classSession: updated });
      } catch {
        res.status(500).json({ error: 'خطا در تولید کد جدید' });
      }
    }
  );

  app.patch('/api/teacher/classes/:id/status', requireTeacher, async (req: AuthedRequest, res) => {
    try {
      const auth = req.auth as TeacherSessionPayload;
      const classId = String(req.params.id || '');
      const status = req.body?.status === 'ended' ? 'ended' : 'active';
      const updated = await updateClassStatus(classId, auth.teacherId, status);
      if (!updated) {
        res.status(404).json({ error: 'کلاس یافت نشد.' });
        return;
      }
      if (status === 'ended') {
        closeLiveRoom(classId, 'کلاس توسط مدرس به پایان رسید.');
      }
      res.json({ classSession: updated });
    } catch {
      res.status(500).json({ error: 'خطا در تغییر وضعیت کلاس' });
    }
  });

  app.delete('/api/teacher/classes/:id', requireTeacher, async (req: AuthedRequest, res) => {
    try {
      const auth = req.auth as TeacherSessionPayload;
      const classId = String(req.params.id || '');
      const cls = await findClassById(classId);
      if (!cls || cls.teacher_id !== auth.teacherId) {
        res.status(404).json({ error: 'کلاس یافت نشد.' });
        return;
      }
      closeLiveRoom(classId, 'کلاس توسط مدرس حذف شد.');
      await deleteClass(classId, auth.teacherId);
      res.json({ ok: true });
    } catch {
      res.status(500).json({ error: 'خطا در حذف کلاس' });
    }
  });

  app.get('/api/teacher/students', requireTeacher, async (req: AuthedRequest, res) => {
    try {
      const auth = req.auth as TeacherSessionPayload;
      const students = await listStudentsByTeacher(auth.teacherId);
      res.json({ students });
    } catch {
      res.status(500).json({ error: 'خطا در دریافت لیست دانش‌آموزان' });
    }
  });

  app.post(
    '/api/teacher/classes/:id/students',
    requireTeacher,
    async (req: AuthedRequest, res) => {
      try {
        const auth = req.auth as TeacherSessionPayload;
        const classId = String(req.params.id || '');
        const cls = await findClassById(classId);
        if (!cls || cls.teacher_id !== auth.teacherId) {
          res.status(404).json({ error: 'کلاس یافت نشد.' });
          return;
        }
        const name = typeof req.body?.name === 'string' ? req.body.name.trim() : '';
        const grade = typeof req.body?.grade === 'string' ? req.body.grade.trim() : 'پایه نهم';
        if (!name || name.length > 80) {
          res.status(400).json({ error: 'لطفاً نام دانش‌آموز را وارد کنید.' });
          return;
        }
        const student = await addStudentToClass({ classId, name, grade, micAllowed: false });
        await broadcastRoomState(classId);
        res.status(201).json({ student });
      } catch {
        res.status(500).json({ error: 'خطا در افزودن دانش‌آموز' });
      }
    }
  );

  app.patch(
    '/api/teacher/classes/:id/students/:studentId/mic',
    requireTeacher,
    async (req: AuthedRequest, res) => {
      try {
        const auth = req.auth as TeacherSessionPayload;
        const classId = String(req.params.id || '');
        const studentId = String(req.params.studentId || '');
        const cls = await findClassById(classId);
        if (!cls || cls.teacher_id !== auth.teacherId) {
          res.status(404).json({ error: 'کلاس یافت نشد.' });
          return;
        }
        const allowed = Boolean(req.body?.allowed);
        const updated = await updateStudentMic(classId, studentId, allowed);
        if (!updated) {
          res.status(404).json({ error: 'دانش‌آموز یافت نشد.' });
          return;
        }

        const roomMap = rooms.get(classId);
        if (roomMap) {
          for (const participant of roomMap.values()) {
            if (participant.userId === studentId && participant.role === 'student') {
              participant.micAllowed = allowed;
              if (!allowed) participant.micOn = false;
              io.to(participant.socketId).emit('permission:mic-updated', { allowed });
            }
          }
        }
        await broadcastRoomState(classId);
        res.json({ ok: true, allowed });
      } catch {
        res.status(500).json({ error: 'خطا در تغییر مجوز میکروفون' });
      }
    }
  );

  app.delete(
    '/api/teacher/classes/:id/students/:studentId',
    requireTeacher,
    async (req: AuthedRequest, res) => {
      try {
        const auth = req.auth as TeacherSessionPayload;
        const classId = String(req.params.id || '');
        const studentId = String(req.params.studentId || '');
        const cls = await findClassById(classId);
        if (!cls || cls.teacher_id !== auth.teacherId) {
          res.status(404).json({ error: 'کلاس یافت نشد.' });
          return;
        }

        const roomMap = rooms.get(classId);
        if (roomMap) {
          for (const [sid, participant] of Array.from(roomMap.entries())) {
            if (participant.userId === studentId && participant.role === 'student') {
              io.to(sid).emit('room:kicked', { reason: 'دسترسی شما به این کلاس حذف شد.' });
              io.sockets.sockets.get(sid)?.leave(`class:${classId}`);
              roomMap.delete(sid);
              io.to(`class:${classId}`).emit('room:peer-left', { socketId: sid });
            }
          }
        }

        await removeStudentFromClass(classId, studentId);
        await broadcastRoomState(classId);
        res.json({ ok: true });
      } catch {
        res.status(500).json({ error: 'خطا در حذف دانش‌آموز' });
      }
    }
  );

  // -------------------------------------------------------------------------
  // SOCKET.IO SIGNALING & AUTHORITATIVE CLASSROOM STATE
  // -------------------------------------------------------------------------
  io.use(async (socket, next) => {
    try {
      const token =
        typeof socket.handshake.auth?.token === 'string' ? socket.handshake.auth.token : '';
      const classId =
        typeof socket.handshake.auth?.classId === 'string' ? socket.handshake.auth.classId : '';
      const payload = verifySessionToken(token);
      if (!payload || !classId) {
        next(new Error('احراز هویت نامعتبر است.'));
        return;
      }

      const cls = await findClassById(classId);
      if (!cls || cls.status !== 'active') {
        next(new Error('کلاس فعال نیست یا یافت نشد.'));
        return;
      }

      if (payload.role === 'teacher') {
        if (cls.teacher_id !== payload.teacherId) {
          next(new Error('شما مجوز ورود به این کلاس را ندارید.'));
          return;
        }
      } else {
        if (payload.classId !== classId) {
          next(new Error('توکن شما متعلق به این کلاس نیست.'));
          return;
        }
        const stu = await findStudentInClass(classId, payload.studentId);
        if (!stu) {
          next(new Error('عضویت شما در این کلاس یافت نشد.'));
          return;
        }
      }

      socket.data.auth = payload;
      socket.data.classId = classId;
      next();
    } catch {
      next(new Error('خطا در اتصال به اتاق کلاس.'));
    }
  });

  io.on('connection', async (socket: Socket) => {
    const auth = socket.data.auth as SessionPayload;
    const classId = socket.data.classId as string;
    const roomChannel = `class:${classId}`;

    let initialMicAllowed = auth.role === 'teacher';
    if (auth.role === 'student') {
      const stu = await findStudentInClass(classId, auth.studentId);
      initialMicAllowed = Boolean(stu?.mic_allowed);
    }

    const participant: LiveParticipantState = {
      socketId: socket.id,
      userId: auth.sub,
      name: auth.name,
      role: auth.role,
      avatar: auth.role === 'student' ? auth.avatar : undefined,
      micAllowed: initialMicAllowed,
      micOn: false,
      cameraOn: false,
      handRaised: false,
      screenSharing: false,
      screenStreamId: null,
      online: true,
    };

    await socket.join(roomChannel);
    const roomMap = getRoomMap(classId);
    roomMap.set(socket.id, participant);

    // Send chat history to newly connected client
    const history = await listChatMessages(classId, 100);
    socket.emit('chat:history', {
      messages: history.map((m) => ({
        id: m.id,
        classId: m.class_id,
        senderName: m.sender_name,
        senderRole: m.sender_role,
        text: m.text,
        time: m.time_label,
      })),
    });

    await broadcastRoomState(classId);
    socket.to(roomChannel).emit('room:peer-joined', { socketId: socket.id });

    socket.on('media:update', async (payload: Partial<LiveParticipantState>) => {
      const current = roomMap.get(socket.id);
      if (!current) return;

      if (typeof payload?.micOn === 'boolean') {
        if (payload.micOn && current.role === 'student' && !current.micAllowed) {
          current.micOn = false;
          socket.emit('permission:denied', {
            reason: 'ابتدا باید مجوز میکروفون را از مدرس دریافت کنید.',
          });
        } else {
          current.micOn = payload.micOn;
        }
      }
      if (typeof payload?.cameraOn === 'boolean') {
        current.cameraOn = payload.cameraOn;
      }
      if (typeof payload?.handRaised === 'boolean') {
        current.handRaised = payload.handRaised;
      }
      if (typeof payload?.screenSharing === 'boolean') {
        if (payload.screenSharing && current.role !== 'teacher') {
          socket.emit('permission:denied', {
            reason: 'فقط مدرس مجاز به اشتراک‌گذاری صفحه است.',
          });
        } else {
          current.screenSharing = payload.screenSharing;
          current.screenStreamId = payload.screenSharing
            ? typeof payload.screenStreamId === 'string'
              ? payload.screenStreamId
              : null
            : null;
        }
      }

      await broadcastRoomState(classId);
    });

    socket.on(
      'teacher:set-student-mic',
      async (payload: { targetUserId?: string; allowed?: boolean }) => {
        if (auth.role !== 'teacher') return;
        const targetUserId = typeof payload?.targetUserId === 'string' ? payload.targetUserId : '';
        const allowed = Boolean(payload?.allowed);
        if (!targetUserId) return;

        await updateStudentMic(classId, targetUserId, allowed);
        for (const p of roomMap.values()) {
          if (p.userId === targetUserId && p.role === 'student') {
            p.micAllowed = allowed;
            if (!allowed) p.micOn = false;
            io.to(p.socketId).emit('permission:mic-updated', { allowed });
          }
        }
        await broadcastRoomState(classId);
      }
    );

    socket.on('teacher:mute-all', async () => {
      if (auth.role !== 'teacher') return;
      await muteAllStudentsInClass(classId);
      for (const p of roomMap.values()) {
        if (p.role === 'student') {
          p.micAllowed = false;
          p.micOn = false;
          io.to(p.socketId).emit('permission:mic-updated', { allowed: false });
        }
      }
      await broadcastRoomState(classId);
    });

    socket.on('teacher:set-global-chat', async (payload: { enabled?: boolean }) => {
      if (auth.role !== 'teacher') return;
      const enabled = Boolean(payload?.enabled);
      await updateClassGlobalChat(classId, auth.teacherId, enabled);
      await broadcastRoomState(classId);
    });

    socket.on('chat:send', async (payload: { text?: string }) => {
      const text = typeof payload?.text === 'string' ? payload.text.trim() : '';
      if (!text || text.length > 1000) return;

      const cls = await findClassById(classId);
      if (!cls || cls.status !== 'active') return;
      if (auth.role === 'student' && !cls.global_chat_enabled) {
        socket.emit('permission:denied', {
          reason: 'ارسال پیام متنی توسط مدرس غیرفعال شده است.',
        });
        return;
      }

      const timeLabel = formatPersianTimeNow();
      const saved = await addChatMessage({
        classId,
        senderName: auth.name,
        senderRole: auth.role,
        text,
        timeLabel,
      });

      io.to(roomChannel).emit('chat:message', {
        id: saved.id,
        classId: saved.class_id,
        senderUserId: auth.sub,
        senderName: saved.sender_name,
        senderRole: saved.sender_role,
        text: saved.text,
        time: saved.time_label,
      });
    });

    // WebRTC peer-to-peer signaling (strictly confined to same classroom)
    socket.on('webrtc:offer', (payload: { toSocketId?: string; sdp?: unknown }) => {
      const to = typeof payload?.toSocketId === 'string' ? payload.toSocketId : '';
      if (!to || !roomMap.has(to) || !payload?.sdp) return;
      io.to(to).emit('webrtc:offer', { fromSocketId: socket.id, sdp: payload.sdp });
    });

    socket.on('webrtc:answer', (payload: { toSocketId?: string; sdp?: unknown }) => {
      const to = typeof payload?.toSocketId === 'string' ? payload.toSocketId : '';
      if (!to || !roomMap.has(to) || !payload?.sdp) return;
      io.to(to).emit('webrtc:answer', { fromSocketId: socket.id, sdp: payload.sdp });
    });

    socket.on('webrtc:ice-candidate', (payload: { toSocketId?: string; candidate?: unknown }) => {
      const to = typeof payload?.toSocketId === 'string' ? payload.toSocketId : '';
      if (!to || !roomMap.has(to) || !payload?.candidate) return;
      io.to(to).emit('webrtc:ice-candidate', {
        fromSocketId: socket.id,
        candidate: payload.candidate,
      });
    });

    socket.on('disconnect', async () => {
      roomMap.delete(socket.id);
      if (roomMap.size === 0) {
        rooms.delete(classId);
      }
      socket.to(roomChannel).emit('room:peer-left', { socketId: socket.id });
      await broadcastRoomState(classId);
    });
  });

  // -------------------------------------------------------------------------
  // VITE DEV MIDDLEWARE OR PRODUCTION STATIC ASSETS
  // -------------------------------------------------------------------------
  if (!STANDALONE_BACKEND) {
    if (process.env.NODE_ENV !== 'production') {
      const { createServer: createViteServer } = await import('vite');
      const vite = await createViteServer({
        server: { middlewareMode: true, hmr: false },
        appType: 'spa',
      });
      app.use(vite.middlewares);
    } else {
      const distDir = path.resolve(process.cwd(), 'dist');
      if (fs.existsSync(distDir)) {
        app.use(express.static(distDir));
        app.get('*', (_req, res) => {
          res.sendFile(path.join(distDir, 'index.html'));
        });
      }
    }
  }

  httpServer.listen(PORT, '0.0.0.0', () => {
    console.log(`Kelasyar server listening on http://0.0.0.0:${PORT}`);
  });
}

main().catch((err) => {
  console.error('Failed to start Kelasyar server:', err);
  process.exit(1);
});
