// FindMe 서버: 화면(EJS) + /api/posts + 회원가입/로그인 + 채팅(Socket.IO)  (Express 5 + mysql2 + express-session)
// 설치: npm i express ejs mysql2 multer dotenv express-session express-mysql-session bcryptjs socket.io
// 실행: node server.js

require('dotenv').config();

const express = require('express');
const mysql = require('mysql2/promise');
const multer = require('multer');
const path = require('path');
const fs = require('fs');
const crypto = require('crypto');
const session = require('express-session');
const MySQLStore = require('express-mysql-session')(session);
const bcrypt = require('bcryptjs');
const http = require('http');
const { Server } = require('socket.io');

// ===== 설정 =====
const PORT = Number(process.env.PORT) || 3000;
const PUBLIC_DIR = path.join(__dirname, 'public');      // homepage.html, found.html, find.html ...
const UPLOAD_DIR = path.join(__dirname, 'uploads');     // 업로드 이미지 (public 밖에 둠)
const MAX_IMAGE_BYTES = 5 * 1024 * 1024;                // 5MB

const TYPES = ['found', 'find'];
const CATEGORIES = ['electronics', 'wallet', 'card', 'bag', 'clothes', 'etc'];
const STATUSES = ['open', 'resolved'];

const COOKIE_NAME = 'findme.sid';
const SESSION_MAX_AGE = 7 * 24 * 60 * 60 * 1000;        // 로그인 유지 7일
const IS_PROD = process.env.NODE_ENV === 'production';
const USERNAME_RE = /^[a-z0-9_]{4,20}$/;               // 아이디: 영문 소문자, 숫자, 밑줄 4~20자
const BCRYPT_ROUNDS = 12;

// 채팅
const CHAT_MAX_LEN = 1000;              // 메시지 최대 글자 수 (DB 컬럼 VARCHAR(1000) 과 같음)
const CHAT_PAGE_SIZE = 30;              // 지난 대화를 한 번에 불러오는 개수
const CHAT_SEND_LIMIT = 3;              // 한 사람이 1초에 보낼 수 있는 메시지 수

// 세션 서명 키. 운영에서는 반드시 .env 에 길고 무작위인 값을 넣을 것
let SESSION_SECRET = process.env.SESSION_SECRET;
if (!SESSION_SECRET) {
    if (IS_PROD) {
        console.error('SESSION_SECRET 환경변수가 필요합니다.');
        process.exit(1);
    }
    SESSION_SECRET = crypto.randomBytes(32).toString('hex');
    console.warn('SESSION_SECRET 이 없어 임시 키를 사용합니다. (서버를 다시 켜면 기존 로그인이 모두 풀립니다)');
}

fs.mkdirSync(UPLOAD_DIR, { recursive: true });

// ===== DB =====
const pool = mysql.createPool({
    host: process.env.DB_HOST || '127.0.0.1',
    port: Number(process.env.DB_PORT) || 3306,
    user: process.env.DB_USER || 'findme',
    password: process.env.DB_PASSWORD ?? process.env.MYSQL_PASSWORD,
    database: process.env.DB_NAME || 'findme',
    charset: 'utf8mb4',
    dateStrings: true,          // DATE 를 'YYYY-MM-DD' 문자열로 받음 (시간대 때문에 하루 밀리는 문제 방지)
    connectionLimit: 10
});

// ===== 유틸 =====
function httpError(status, message) {
    const err = new Error(message);
    err.status = status;
    return err;
}

// 쿼리스트링 값을 문자열 하나로 정리 (?q=a&q=b 같은 배열 입력 방어)
function str(value) {
    return typeof value === 'string' ? value.trim() : '';
}

function toPositiveInt(value, fallback, max = Number.MAX_SAFE_INTEGER) {
    const n = Number(value);
    if (!Number.isSafeInteger(n) || n < 1) return fallback;
    return Math.min(n, max);
}

// LIKE 의 와일드카드(%, _, \) 를 글자 그대로 검색하도록 이스케이프
function escapeLike(s) {
    return s.replace(/[\\%_]/g, '\\$&');
}

function isValidDate(s) {
    if (!/^\d{4}-\d{2}-\d{2}$/.test(s)) return false;
    const d = new Date(s + 'T00:00:00Z');
    return !isNaN(d) && d.toISOString().slice(0, 10) === s;
}

// ===== 로그인 보조 =====
// 없는 이메일도 비밀번호 검사와 같은 시간이 걸리게 해서, 응답 시간으로 가입 여부를 알아내지 못하게 함
const DUMMY_HASH = bcrypt.hashSync('findme-dummy-password', BCRYPT_ROUNDS);

// 로그인 실패 횟수 제한 (메모리 저장이라 서버를 다시 켜면 초기화됨)
const LOGIN_MAX_FAILS = 10;
const LOGIN_WINDOW_MS = 15 * 60 * 1000;
const loginFails = new Map();

function isLoginLocked(key) {
    const e = loginFails.get(key);
    if (!e) return false;
    if (e.resetAt < Date.now()) {
        loginFails.delete(key);
        return false;
    }
    return e.count >= LOGIN_MAX_FAILS;
}

function recordLoginFail(key) {
    const now = Date.now();
    const e = loginFails.get(key);
    if (!e || e.resetAt < now) loginFails.set(key, { count: 1, resetAt: now + LOGIN_WINDOW_MS });
    else e.count += 1;
}

setInterval(() => {
    const now = Date.now();
    for (const [key, e] of loginFails) if (e.resetAt < now) loginFails.delete(key);
}, 10 * 60 * 1000).unref();

// 로그인 성공 시 세션 ID 를 새로 발급 (세션 고정 공격 방어)
function startSession(req, userId) {
    return new Promise((resolve, reject) => {
        req.session.regenerate((err) => {
            if (err) return reject(err);
            req.session.userId = userId;
            req.session.save((err2) => (err2 ? reject(err2) : resolve()));
        });
    });
}

function requireLogin(req, res, next) {
    if (!req.session || !req.session.userId) throw httpError(401, '로그인이 필요합니다.');
    next();
}

// 파일 앞부분(매직 바이트)으로 실제 이미지인지 확인. 클라이언트가 보낸 MIME 은 믿지 않음
function detectImageExt(buf) {
    if (buf.length < 12) return null;
    if (buf[0] === 0xff && buf[1] === 0xd8 && buf[2] === 0xff) return 'jpg';
    if (buf.subarray(0, 8).equals(Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]))) return 'png';
    if (buf.subarray(0, 4).toString('ascii') === 'RIFF' && buf.subarray(8, 12).toString('ascii') === 'WEBP') return 'webp';
    return null;
}

const upload = multer({
    storage: multer.memoryStorage(),
    limits: { fileSize: MAX_IMAGE_BYTES, files: 1, fields: 10 }
});

const app = express();
app.disable('x-powered-by');

// 프록시(nginx 등) 뒤에서 돌릴 때만 TRUST_PROXY=1 로 설정 (HTTPS 쿠키, 클라이언트 IP 판별에 필요)
if (process.env.TRUST_PROXY) app.set('trust proxy', Number(process.env.TRUST_PROXY) || 1);

// 화면 템플릿 폴더: views/  (npm i ejs)
app.set('view engine', 'ejs');
app.set('views', path.join(__dirname, 'views'));

// ===== 세션 (API 요청에만 적용, 세션은 MySQL 의 sessions 테이블에 저장) =====
const sessionStore = new MySQLStore({
    clearExpired: true,
    checkExpirationInterval: 15 * 60 * 1000,
    expiration: SESSION_MAX_AGE
}, pool);

app.use('/api', express.json({ limit: '10kb' }));
// 같은 세션 설정을 HTTP API 와 Socket.IO(채팅) 가 함께 씀
const sessionMiddleware = session({
    name: COOKIE_NAME,
    secret: SESSION_SECRET,
    store: sessionStore,
    resave: false,
    saveUninitialized: false,
    cookie: {
        httpOnly: true,         // JS 에서 쿠키를 읽을 수 없음 (XSS 로 세션 탈취 방지)
        sameSite: 'lax',        // 다른 사이트에서 보낸 POST/웹소켓에는 쿠키가 실리지 않음 (CSRF 방어)
        secure: 'auto',         // HTTPS 접속일 때만 Secure 속성 적용
        maxAge: SESSION_MAX_AGE
    }
});
app.use('/api', sessionMiddleware);
app.use('/api', (req, res, next) => {
    res.set('Cache-Control', 'no-store');
    next();
});

// ===== API =====
const LIST_COLUMNS = 'id, type, category, title, content, location, occurred_at, status, image_url, created_at';

// ===== 인증 =====
// 현재 로그인 상태: GET /api/auth/me  (비로그인이어도 200, { user: null })
app.get('/api/auth/me', async (req, res) => {
    const id = req.session.userId;
    if (!id) return res.json({ user: null });

    const [rows] = await pool.query('SELECT id, nickname FROM users WHERE id = ?', [id]);
    if (rows.length === 0) {
        delete req.session.userId;      // 탈퇴 등으로 사라진 계정
        return res.json({ user: null });
    }
    res.json({ user: { id: rows[0].id, nickname: rows[0].nickname } });
});

// 회원가입: POST /api/auth/signup  { username, password, nickname }  (가입 후 바로 로그인 상태가 됨)
app.post('/api/auth/signup', async (req, res) => {
    const b = req.body || {};
    const username = str(b.username).toLowerCase();
    const nickname = str(b.nickname);
    const password = typeof b.password === 'string' ? b.password : '';     // 비밀번호는 trim 하지 않음

    if (!USERNAME_RE.test(username)) throw httpError(400, '아이디는 영문 소문자, 숫자, 밑줄(_) 4~20자로 입력해 주세요.');
    if (nickname.length < 2 || nickname.length > 20) throw httpError(400, '닉네임은 2~20자로 입력해 주세요.');
    // bcrypt 는 72바이트까지만 반영함 (한글은 글자당 3바이트)
    if (password.length < 8 || Buffer.byteLength(password) > 72) {
        throw httpError(400, '비밀번호는 8자 이상, 72바이트 이하로 입력해 주세요. (한글은 글자당 3바이트)');
    }

    const hash = await bcrypt.hash(password, BCRYPT_ROUNDS);
    let userId;
    try {
        const [result] = await pool.query(
            'INSERT INTO users (username, password, nickname) VALUES (?, ?, ?)',
            [username, hash, nickname]
        );
        userId = result.insertId;
    } catch (err) {
        if (err.code === 'ER_DUP_ENTRY') throw httpError(409, '이미 사용 중인 아이디입니다.');
        throw err;
    }

    await startSession(req, userId);
    res.status(201).json({ user: { id: userId, nickname } });
});

// 로그인: POST /api/auth/login  { username, password }
app.post('/api/auth/login', async (req, res) => {
    const b = req.body || {};
    const username = str(b.username).toLowerCase().slice(0, 50);
    const password = typeof b.password === 'string' ? b.password.slice(0, 200) : '';

    const key = `${req.ip}|${username}`;
    if (isLoginLocked(key)) throw httpError(429, '로그인 시도가 너무 많습니다. 잠시 후 다시 시도해 주세요.');

    const [rows] = await pool.query('SELECT id, password, nickname FROM users WHERE username = ?', [username]);
    const user = rows[0];
    const ok = await bcrypt.compare(password, user ? user.password : DUMMY_HASH);

    if (!user || !ok) {
        recordLoginFail(key);
        // 아이디가 없는지 비밀번호가 틀렸는지 알려주지 않음
        throw httpError(401, '아이디 또는 비밀번호가 올바르지 않습니다.');
    }

    loginFails.delete(key);
    await startSession(req, user.id);
    res.json({ user: { id: user.id, nickname: user.nickname } });
});

// 로그아웃: POST /api/auth/logout
app.post('/api/auth/logout', (req, res, next) => {
    req.session.destroy((err) => {
        if (err) return next(err);
        res.clearCookie(COOKIE_NAME, { httpOnly: true, sameSite: 'lax', path: '/' });
        res.json({ ok: true });
    });
});

// ===== 게시글 =====

// 목록: GET /api/posts?type=&category=&status=&q=&page=1&size=10
app.get('/api/posts', async (req, res) => {
    const where = [];
    const params = [];

    const type = str(req.query.type);
    if (type) {
        if (!TYPES.includes(type)) throw httpError(400, 'type 값이 올바르지 않습니다.');
        where.push('type = ?');
        params.push(type);
    }

    const category = str(req.query.category);
    if (category) {
        if (!CATEGORIES.includes(category)) throw httpError(400, 'category 값이 올바르지 않습니다.');
        where.push('category = ?');
        params.push(category);
    }

    const status = str(req.query.status);
    if (status) {
        if (!STATUSES.includes(status)) throw httpError(400, 'status 값이 올바르지 않습니다.');
        where.push('status = ?');
        params.push(status);
    }

    const q = str(req.query.q).slice(0, 100);
    if (q) {
        const like = `%${escapeLike(q)}%`;
        where.push('(title LIKE ? OR content LIKE ? OR location LIKE ?)');
        params.push(like, like, like);
    }

    const page = toPositiveInt(req.query.page, 1);
    const size = toPositiveInt(req.query.size, 10, 50);
    const whereSql = where.length ? 'WHERE ' + where.join(' AND ') : '';

    const [countRows] = await pool.query(`SELECT COUNT(*) AS total FROM posts ${whereSql}`, params);
    const total = Number(countRows[0].total);

    const [items] = await pool.query(
        `SELECT ${LIST_COLUMNS} FROM posts ${whereSql}
         ORDER BY created_at DESC, id DESC LIMIT ? OFFSET ?`,
        [...params, size, (page - 1) * size]
    );

    res.json({ items, total, page, size });
});

// 상세: GET /api/posts/:id
app.get('/api/posts/:id', async (req, res) => {
    const id = toPositiveInt(req.params.id, 0);
    if (!id) throw httpError(400, 'id 가 올바르지 않습니다.');

    const [rows] = await pool.query(
        `SELECT p.id, p.type, p.category, p.title, p.content, p.location, p.occurred_at,
                p.status, p.image_url, p.created_at, p.user_id, u.nickname AS author
           FROM posts p LEFT JOIN users u ON u.id = p.user_id
          WHERE p.id = ?`,
        [id]
    );
    if (rows.length === 0) throw httpError(404, '글을 찾을 수 없습니다.');

    // 작성자의 내부 id 는 숨기고, 내 글인지 여부만 알려줌 (수정/삭제 버튼 표시용)
    const { user_id: ownerId, ...post } = rows[0];
    post.is_mine = ownerId != null && Number(ownerId) === req.session.userId;

    // 채팅: 내 글이 아니고 작성자가 있는 글만 문의 가능. 이미 만든 방이 있으면 그 번호를 알려줌 (이어서 채팅하기)
    post.chat_room_id = null;
    if (req.session.userId && ownerId != null && !post.is_mine) {
        const [rooms] = await pool.query(
            'SELECT id FROM chat_rooms WHERE post_id = ? AND guest_id = ?',
            [id, req.session.userId]
        );
        if (rooms.length > 0) post.chat_room_id = rooms[0].id;
    }
    post.can_chat = ownerId != null && !post.is_mine && (post.status === 'open' || post.chat_room_id != null);
    res.json(post);
});

// ----- 게시글 쓰기 공통 도구 -----

// 폼 값을 검사해서 정리된 객체로 돌려줌 (등록과 수정이 같은 규칙을 씀)
function parsePostFields(b) {
    const f = {
        type: str(b.type),
        category: str(b.category),
        title: str(b.title),
        content: str(b.content),
        location: str(b.location),
        occurredAt: str(b.occurred_at)
    };
    if (!TYPES.includes(f.type)) throw httpError(400, 'type 값이 올바르지 않습니다.');
    if (!CATEGORIES.includes(f.category)) throw httpError(400, '카테고리를 선택해 주세요.');
    if (!f.title || f.title.length > 200) throw httpError(400, '제목은 1~200자로 입력해 주세요.');
    if (!f.content || f.content.length > 5000) throw httpError(400, '내용은 1~5000자로 입력해 주세요.');
    if (!f.location || f.location.length > 100) throw httpError(400, '장소는 1~100자로 입력해 주세요.');
    if (!isValidDate(f.occurredAt)) throw httpError(400, '날짜 형식이 올바르지 않습니다. (YYYY-MM-DD)');
    return f;
}

// 이미지를 검증하고 UUID 파일명으로 저장 (원본 파일명은 사용하지 않음)
async function saveUploadedImage(file) {
    const ext = detectImageExt(file.buffer);
    if (!ext) throw httpError(400, 'JPG, PNG, WEBP 이미지만 올릴 수 있습니다.');
    const filename = `${crypto.randomUUID()}.${ext}`;
    const savedPath = path.join(UPLOAD_DIR, filename);
    await fs.promises.writeFile(savedPath, file.buffer);
    return { imageUrl: `/uploads/${filename}`, savedPath };
}

// DB 의 image_url('/uploads/xxx.jpg') 로 uploads 폴더의 파일을 지움 (파일명만 쓰므로 폴더 밖은 건드리지 않음)
function removeUploadFile(imageUrl) {
    if (typeof imageUrl !== 'string' || !imageUrl.startsWith('/uploads/')) return;
    fs.promises.unlink(path.join(UPLOAD_DIR, path.basename(imageUrl))).catch(() => {});
}

// 수정/삭제할 글을 찾고 내 글인지 확인 (없으면 404, 남의 글이면 403)
async function loadOwnPost(req) {
    const id = toPositiveInt(req.params.id, 0);
    if (!id) throw httpError(400, 'id 가 올바르지 않습니다.');
    const [rows] = await pool.query('SELECT id, user_id, image_url FROM posts WHERE id = ?', [id]);
    if (rows.length === 0) throw httpError(404, '글을 찾을 수 없습니다.');
    const post = rows[0];
    if (post.user_id == null || Number(post.user_id) !== req.session.userId) {
        throw httpError(403, '내 글만 고치거나 지울 수 있습니다.');
    }
    return post;
}

// ----- 게시글 등록/수정/상태변경/삭제 -----

// 등록: POST /api/posts (로그인 필요, multipart/form-data, 이미지 필드명 'image')
// 로그인 확인을 먼저 해서, 비로그인 요청의 이미지는 아예 받지 않음
app.post('/api/posts', requireLogin, upload.single('image'), async (req, res) => {
    const f = parsePostFields(req.body || {});
    const saved = req.file ? await saveUploadedImage(req.file) : null;

    try {
        const [result] = await pool.query(
            `INSERT INTO posts (user_id, type, category, title, content, location, occurred_at, image_url)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
            [req.session.userId, f.type, f.category, f.title, f.content, f.location, f.occurredAt, saved ? saved.imageUrl : null]
        );
        res.status(201).json({ id: result.insertId });
    } catch (err) {
        // DB 저장에 실패하면 방금 저장한 이미지도 지움
        if (saved) fs.promises.unlink(saved.savedPath).catch(() => {});
        throw err;
    }
});

// 수정: PATCH /api/posts/:id (내 글만, multipart/form-data)
//   새 사진을 보내면 교체, remove_image=1 이면 사진만 삭제, 둘 다 없으면 기존 사진 유지
app.patch('/api/posts/:id', requireLogin, upload.single('image'), async (req, res) => {
    const post = await loadOwnPost(req);
    const b = req.body || {};
    const f = parsePostFields(b);

    let imageUrl = post.image_url;
    let saved = null;
    if (req.file) {
        saved = await saveUploadedImage(req.file);
        imageUrl = saved.imageUrl;
    } else if (str(b.remove_image) === '1') {
        imageUrl = null;
    }

    try {
        await pool.query(
            `UPDATE posts SET type = ?, category = ?, title = ?, content = ?, location = ?, occurred_at = ?, image_url = ?
              WHERE id = ?`,
            [f.type, f.category, f.title, f.content, f.location, f.occurredAt, imageUrl, post.id]
        );
    } catch (err) {
        if (saved) fs.promises.unlink(saved.savedPath).catch(() => {});
        throw err;
    }

    if (imageUrl !== post.image_url) removeUploadFile(post.image_url);   // 바뀐 옛 사진 파일 정리
    res.json({ id: post.id });
});

// 반환 완료 처리: PATCH /api/posts/:id/resolve (내 글만)  { status: 'open' } 을 보내면 다시 진행 중으로 되돌림
app.patch('/api/posts/:id/resolve', requireLogin, async (req, res) => {
    const post = await loadOwnPost(req);
    const b = req.body || {};
    const status = b.status === undefined ? 'resolved' : str(b.status);
    if (!STATUSES.includes(status)) throw httpError(400, 'status 값이 올바르지 않습니다.');

    await pool.query('UPDATE posts SET status = ? WHERE id = ?', [status, post.id]);
    res.json({ id: post.id, status });
});

// 삭제: DELETE /api/posts/:id (내 글만). 사진 파일도 함께 지움. 이 글의 채팅방과 메시지는 DB 가 같이 지움(CASCADE)
app.delete('/api/posts/:id', requireLogin, async (req, res) => {
    const post = await loadOwnPost(req);
    await pool.query('DELETE FROM posts WHERE id = ?', [post.id]);
    removeUploadFile(post.image_url);
    res.json({ ok: true });
});

// ===== 채팅 =====
// 글 하나에 1:1 방 하나. 글 작성자(owner)와 문의한 사람(guest)만 들어갈 수 있다.
// 지난 대화는 REST 로, 실시간 전달은 Socket.IO 로 처리한다. 반환 완료된 글의 방은 읽기 전용.
const server = http.createServer(app);
const io = new Server(server);          // 같은 주소에서 서빙하므로 CORS 설정은 필요 없음
io.engine.use(sessionMiddleware);       // 소켓 연결에서도 로그인 세션을 읽음

// 채팅 테이블 (db/init/03-chat.sql 과 같은 정의). 서버가 켜질 때 없으면 만든다.
async function ensureChatTables() {
    await pool.query(`
        CREATE TABLE IF NOT EXISTS chat_rooms (
            id              BIGINT AUTO_INCREMENT PRIMARY KEY,
            post_id         BIGINT NOT NULL,
            owner_id        BIGINT NOT NULL,
            guest_id        BIGINT NOT NULL,
            owner_last_read BIGINT NOT NULL DEFAULT 0,
            guest_last_read BIGINT NOT NULL DEFAULT 0,
            last_message_at DATETIME NULL,
            created_at      DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
            UNIQUE KEY uq_post_guest (post_id, guest_id),
            FOREIGN KEY (post_id)  REFERENCES posts(id) ON DELETE CASCADE,
            FOREIGN KEY (owner_id) REFERENCES users(id) ON DELETE CASCADE,
            FOREIGN KEY (guest_id) REFERENCES users(id) ON DELETE CASCADE,
            INDEX idx_owner (owner_id, last_message_at),
            INDEX idx_guest (guest_id, last_message_at)
        ) CHARACTER SET utf8mb4`);
    await pool.query(`
        CREATE TABLE IF NOT EXISTS chat_messages (
            id         BIGINT AUTO_INCREMENT PRIMARY KEY,
            room_id    BIGINT NOT NULL,
            sender_id  BIGINT NOT NULL,
            body       VARCHAR(1000) NOT NULL,
            created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (room_id)   REFERENCES chat_rooms(id) ON DELETE CASCADE,
            FOREIGN KEY (sender_id) REFERENCES users(id) ON DELETE CASCADE,
            INDEX idx_room (room_id, id)
        ) CHARACTER SET utf8mb4`);
}

// 내가 참여한 방이면 방 정보를, 아니면 null (없는 방과 남의 방을 구분하지 않음 → 방 번호 추측 방지)
async function loadRoomForUser(roomId, userId) {
    const [rows] = await pool.query(
        `SELECT r.id, r.post_id, r.owner_id, r.guest_id,
                p.title AS post_title, p.type AS post_type, p.status AS post_status,
                o.nickname AS owner_nickname, g.nickname AS guest_nickname
           FROM chat_rooms r
           JOIN posts p ON p.id = r.post_id
           JOIN users o ON o.id = r.owner_id
           JOIN users g ON g.id = r.guest_id
          WHERE r.id = ?`,
        [roomId]
    );
    const room = rows[0];
    if (!room) return null;
    if (Number(room.owner_id) !== userId && Number(room.guest_id) !== userId) return null;
    return room;
}

function otherUserId(room, userId) {
    return Number(room.owner_id) === userId ? Number(room.guest_id) : Number(room.owner_id);
}

function readColumn(room, userId) {
    return Number(room.owner_id) === userId ? 'owner_last_read' : 'guest_last_read';
}

// 메시지 전송 횟수 제한 (메모리 저장, 서버를 다시 켜면 초기화)
const chatBuckets = new Map();
function allowChatSend(userId) {
    const now = Date.now();
    const e = chatBuckets.get(userId);
    if (!e || now - e.start > 1000) {
        chatBuckets.set(userId, { start: now, count: 1 });
        return true;
    }
    e.count += 1;
    return e.count <= CHAT_SEND_LIMIT;
}
setInterval(() => {
    const now = Date.now();
    for (const [key, e] of chatBuckets) if (now - e.start > 60 * 1000) chatBuckets.delete(key);
}, 5 * 60 * 1000).unref();

// 메시지 저장 + 방에 있는 사람들에게 실시간 전달 (소켓과 REST 가 같이 씀)
async function sendChatMessage(roomId, userId, rawBody) {
    const body = typeof rawBody === 'string' ? rawBody.trim() : '';
    if (!body) throw httpError(400, '메시지를 입력해 주세요.');
    if (body.length > CHAT_MAX_LEN) throw httpError(400, `메시지는 ${CHAT_MAX_LEN}자 이하로 입력해 주세요.`);
    if (!allowChatSend(userId)) throw httpError(429, '메시지를 너무 빠르게 보내고 있습니다.');

    const room = await loadRoomForUser(roomId, userId);
    if (!room) throw httpError(404, '채팅방을 찾을 수 없습니다.');
    if (room.post_status === 'resolved') throw httpError(403, '반환 완료된 글의 채팅은 읽기만 할 수 있습니다.');

    const [result] = await pool.query(
        'INSERT INTO chat_messages (room_id, sender_id, body) VALUES (?, ?, ?)',
        [roomId, userId, body]
    );
    const [rows] = await pool.query('SELECT created_at FROM chat_messages WHERE id = ?', [result.insertId]);
    const createdAt = rows[0].created_at;

    // 마지막 대화 시각 갱신 + 내가 보낸 메시지까지는 읽은 것으로 처리 (readCol 은 위 함수가 고르는 고정 값)
    const readCol = readColumn(room, userId);
    await pool.query(
        `UPDATE chat_rooms SET last_message_at = ?, ${readCol} = GREATEST(${readCol}, ?) WHERE id = ?`,
        [createdAt, result.insertId, roomId]
    );

    const message = { id: result.insertId, room_id: roomId, sender_id: userId, body, created_at: createdAt };
    io.to(`room:${roomId}`).emit('message', message);                               // 방을 열어 둔 사람들
    io.to(`user:${otherUserId(room, userId)}`).emit('notify', { room_id: roomId });  // 상대의 안 읽은 수 갱신용
    return message;
}

// 읽음 처리: 지금까지 온 메시지를 모두 읽은 것으로 표시
async function markChatRead(roomId, userId) {
    const room = await loadRoomForUser(roomId, userId);
    if (!room) return false;
    const readCol = readColumn(room, userId);
    await pool.query(
        `UPDATE chat_rooms SET ${readCol} = (SELECT COALESCE(MAX(id), 0) FROM chat_messages WHERE room_id = ?) WHERE id = ?`,
        [roomId, roomId]
    );
    return true;
}

// 채팅 시작: POST /api/posts/:id/chat  → { id: 방 번호 }  (이미 방이 있으면 그 방을 돌려줌)
app.post('/api/posts/:id/chat', requireLogin, async (req, res) => {
    const postId = toPositiveInt(req.params.id, 0);
    if (!postId) throw httpError(400, 'id 가 올바르지 않습니다.');
    const userId = req.session.userId;

    const [rows] = await pool.query('SELECT id, user_id, status FROM posts WHERE id = ?', [postId]);
    if (rows.length === 0) throw httpError(404, '글을 찾을 수 없습니다.');
    const post = rows[0];
    if (post.user_id == null) throw httpError(400, '작성자 정보가 없는 글이라 채팅할 수 없습니다.');
    if (Number(post.user_id) === userId) throw httpError(400, '내 글에는 채팅을 시작할 수 없습니다.');

    const findRoom = async () => {
        const [rooms] = await pool.query('SELECT id FROM chat_rooms WHERE post_id = ? AND guest_id = ?', [postId, userId]);
        return rooms[0] || null;
    };

    const existing = await findRoom();
    if (existing) return res.json({ id: existing.id });
    if (post.status === 'resolved') throw httpError(400, '반환 완료된 글에는 새 채팅을 시작할 수 없습니다.');

    try {
        const [result] = await pool.query(
            'INSERT INTO chat_rooms (post_id, owner_id, guest_id) VALUES (?, ?, ?)',
            [postId, post.user_id, userId]
        );
        res.status(201).json({ id: result.insertId });
    } catch (err) {
        if (err.code === 'ER_DUP_ENTRY') {          // 거의 동시에 두 번 눌렀을 때
            const again = await findRoom();
            if (again) return res.json({ id: again.id });
        }
        throw err;
    }
});

// 안 읽은 메시지 총 개수 (메뉴 배지용, 비로그인이면 0): GET /api/chats/unread
app.get('/api/chats/unread', async (req, res) => {
    const userId = req.session.userId;
    if (!userId) return res.json({ count: 0 });

    const [rows] = await pool.query(
        `SELECT COUNT(*) AS n
           FROM chat_messages m
           JOIN chat_rooms r ON r.id = m.room_id
          WHERE m.sender_id <> ?
            AND ((r.owner_id = ? AND m.id > r.owner_last_read)
              OR (r.guest_id = ? AND m.id > r.guest_last_read))`,
        [userId, userId, userId]
    );
    res.json({ count: Number(rows[0].n) });
});

// 내 채팅방 목록: GET /api/chats
app.get('/api/chats', requireLogin, async (req, res) => {
    const uid = req.session.userId;
    const [rows] = await pool.query(
        `SELECT r.id, r.post_id, p.title AS post_title, p.type AS post_type, p.status AS post_status,
                IF(r.owner_id = ?, g.nickname, o.nickname) AS other_nickname,
                r.last_message_at,
                (SELECT m.body FROM chat_messages m WHERE m.room_id = r.id ORDER BY m.id DESC LIMIT 1) AS last_message,
                (SELECT COUNT(*) FROM chat_messages m
                  WHERE m.room_id = r.id AND m.sender_id <> ?
                    AND m.id > IF(r.owner_id = ?, r.owner_last_read, r.guest_last_read)) AS unread
           FROM chat_rooms r
           JOIN posts p ON p.id = r.post_id
           JOIN users o ON o.id = r.owner_id
           JOIN users g ON g.id = r.guest_id
          WHERE r.owner_id = ? OR r.guest_id = ?
          ORDER BY COALESCE(r.last_message_at, r.created_at) DESC, r.id DESC
          LIMIT 100`,
        [uid, uid, uid, uid, uid]
    );
    res.json({
        items: rows.map((r) => ({
            id: r.id,
            post_id: r.post_id,
            post_title: r.post_title,
            post_type: r.post_type,
            post_status: r.post_status,
            other_nickname: r.other_nickname,
            last_message: r.last_message,
            last_message_at: r.last_message_at,
            unread: Number(r.unread)
        }))
    });
});

// 방 정보: GET /api/chats/:id  (대화 화면의 제목, 상대 닉네임, 내 id, 읽기 전용 여부)
app.get('/api/chats/:id', requireLogin, async (req, res) => {
    const roomId = toPositiveInt(req.params.id, 0);
    const userId = req.session.userId;
    const room = roomId ? await loadRoomForUser(roomId, userId) : null;
    if (!room) throw httpError(404, '채팅방을 찾을 수 없습니다.');

    res.json({
        id: room.id,
        me: userId,
        post: { id: room.post_id, title: room.post_title, type: room.post_type, status: room.post_status },
        other_nickname: Number(room.owner_id) === userId ? room.guest_nickname : room.owner_nickname,
        read_only: room.post_status === 'resolved'
    });
});

// 지난 대화: GET /api/chats/:id/messages?before=<메시지 id>&size=30  (오래된 순으로 돌려줌)
// before 없이 부르면 가장 최근 대화이므로 읽음 처리도 함께 한다.
app.get('/api/chats/:id/messages', requireLogin, async (req, res) => {
    const roomId = toPositiveInt(req.params.id, 0);
    const userId = req.session.userId;
    const room = roomId ? await loadRoomForUser(roomId, userId) : null;
    if (!room) throw httpError(404, '채팅방을 찾을 수 없습니다.');

    const before = toPositiveInt(req.query.before, 0);
    const size = toPositiveInt(req.query.size, CHAT_PAGE_SIZE, 100);
    const params = [roomId];
    let cond = '';
    if (before) {
        cond = 'AND id < ?';
        params.push(before);
    }
    params.push(size + 1);      // 하나 더 읽어서 이전 대화가 더 있는지 알아냄

    const [rows] = await pool.query(
        `SELECT id, sender_id, body, created_at FROM chat_messages
          WHERE room_id = ? ${cond} ORDER BY id DESC LIMIT ?`,
        params
    );
    const hasMore = rows.length > size;
    const items = rows.slice(0, size).reverse();

    if (!before) await markChatRead(roomId, userId);
    res.json({ items, has_more: hasMore });
});

// 메시지 보내기(소켓이 안 될 때의 대체 경로): POST /api/chats/:id/messages  { body }
// 방에 들어와 있는 소켓에는 같은 메시지가 'message' 이벤트로도 가므로, 화면에서는 id 로 중복을 걸러야 한다.
app.post('/api/chats/:id/messages', requireLogin, async (req, res) => {
    const roomId = toPositiveInt(req.params.id, 0);
    if (!roomId) throw httpError(404, '채팅방을 찾을 수 없습니다.');
    const b = req.body || {};
    const message = await sendChatMessage(roomId, req.session.userId, b.body);
    res.status(201).json(message);
});

// 읽음 처리: POST /api/chats/:id/read
app.post('/api/chats/:id/read', requireLogin, async (req, res) => {
    const roomId = toPositiveInt(req.params.id, 0);
    const ok = roomId ? await markChatRead(roomId, req.session.userId) : false;
    if (!ok) throw httpError(404, '채팅방을 찾을 수 없습니다.');
    res.json({ ok: true });
});

// ----- 실시간(Socket.IO) -----
// 클라이언트: <script src="/socket.io/socket.io.js"></script>  →  const socket = io();
//   socket.emit('join', roomId, (res) => ...)                 방 입장 (참여자만 가능)
//   socket.emit('send', { room_id, body }, (res) => ...)      메시지 전송
//   socket.emit('read', roomId)                               읽음 처리
//   socket.on('message', (msg) => ...)                        방에 새 메시지 도착
//   socket.on('notify', ({ room_id }) => ...)                 (방을 안 열어 둬도) 내게 온 새 메시지 알림
io.use((socket, next) => {
    const sess = socket.request.session;
    if (sess && sess.userId) return next();
    next(new Error('unauthorized'));            // 로그인하지 않은 연결은 거절
});

// 연결이 열려 있는 동안 로그아웃/계정 변경이 있었을 수 있으므로, 이벤트마다 세션을 다시 읽어서 확인
function currentSocketUser(socket) {
    return new Promise((resolve) => {
        const sess = socket.request.session;
        if (!sess || typeof sess.reload !== 'function') return resolve(null);
        sess.reload((err) => {
            const fresh = socket.request.session;      // reload 가 새 세션 객체로 바꿔 놓음
            resolve(err || !fresh || !fresh.userId ? null : fresh.userId);
        });
    });
}

io.on('connection', (socket) => {
    socket.join(`user:${socket.request.session.userId}`);

    const failReply = (reply, err) => {
        const known = err && err.status && err.status < 500;
        if (!known) console.error(err);
        reply({ ok: false, message: known ? err.message : '처리하지 못했습니다.' });
    };

    socket.on('join', async (roomId, ack) => {
        const reply = typeof ack === 'function' ? ack : () => {};
        try {
            const userId = await currentSocketUser(socket);
            if (!userId) {
                reply({ ok: false, message: '로그인이 필요합니다.' });
                return socket.disconnect(true);
            }
            const id = toPositiveInt(roomId, 0);
            const room = id ? await loadRoomForUser(id, userId) : null;
            if (!room) return reply({ ok: false, message: '채팅방을 찾을 수 없습니다.' });
            await socket.join(`room:${id}`);
            reply({ ok: true });
        } catch (err) {
            failReply(reply, err);
        }
    });

    socket.on('send', async (payload, ack) => {
        const reply = typeof ack === 'function' ? ack : () => {};
        try {
            const userId = await currentSocketUser(socket);
            if (!userId) {
                reply({ ok: false, message: '로그인이 필요합니다.' });
                return socket.disconnect(true);
            }
            const data = payload && typeof payload === 'object' ? payload : {};
            const roomId = toPositiveInt(data.room_id, 0);
            if (!roomId) throw httpError(400, '채팅방이 올바르지 않습니다.');
            const message = await sendChatMessage(roomId, userId, data.body);
            await socket.join(`room:${roomId}`);
            reply({ ok: true, message });
        } catch (err) {
            failReply(reply, err);
        }
    });

    socket.on('read', async (roomId) => {
        try {
            const userId = await currentSocketUser(socket);
            const id = toPositiveInt(roomId, 0);
            if (userId && id) await markChatRead(id, userId);
        } catch (err) {
            console.error(err);
        }
    });
});

// 헬스체크: GET /api/health
app.get('/api/health', async (req, res) => {
    await pool.query('SELECT 1');
    res.json({ ok: true });
});

// 없는 API 는 HTML 이 아니라 JSON 404 로 응답
app.use('/api', (req, res) => {
    res.status(404).json({ message: '존재하지 않는 API 입니다.' });
});

// ===== 화면 (EJS) =====
// 주소는 예전 .html 그대로 둠 → 페이지 안의 링크와 auth.js 를 고치지 않아도 된다. (views/ 의 .ejs 를 렌더링)
// 정적 파일보다 먼저 등록하므로, public/ 에 예전 HTML 이 남아 있어도 이쪽이 우선한다.
app.get('/', (req, res) => res.render('homepage'));
for (const name of ['homepage', 'found', 'find', 'write', 'detail']) {
    app.get(`/${name}.html`, (req, res) => res.render(name));
}
app.get('/mypage', (req, res) => res.render('mypage'));        // 마이페이지: 내 채팅방 목록 (로그인 확인은 화면에서 /api/auth/me 로 함)
app.get('/chats', (req, res) => res.redirect(301, '/mypage'));  // 예전 주소
app.get('/chat/:id', (req, res) => {
    const roomId = toPositiveInt(req.params.id, 0);
    if (!roomId) return res.status(404).send('페이지를 찾을 수 없습니다.');
    res.render('chat', { roomId });         // chat.ejs 에서 <%= roomId %> 로 사용
});

// ===== 정적 파일 (public/: login.html, signup.html, js/, models/) =====
// 다른 페이지들이 index.html 로 링크를 걸고 있어서 / 로 연결
app.get('/index.html', (req, res) => res.redirect(301, '/'));

app.use('/uploads', express.static(UPLOAD_DIR, {
    index: false,
    setHeaders: (res) => res.setHeader('X-Content-Type-Options', 'nosniff')
}));

app.use(express.static(PUBLIC_DIR, {
    index: false,               // '/' 는 위의 EJS 라우트가 처리
    extensions: ['html']        // '/login' 으로도 접속 가능
}));

app.use((req, res) => {
    res.status(404).send('페이지를 찾을 수 없습니다.');
});

// ===== 에러 처리 =====
app.use((err, req, res, next) => {
    let status = err.status || 500;
    let message = err.message;

    if (err instanceof multer.MulterError) {
        status = 400;
        message = err.code === 'LIMIT_FILE_SIZE'
            ? `이미지는 ${MAX_IMAGE_BYTES / 1024 / 1024}MB 이하만 올릴 수 있습니다.`
            : '업로드 요청이 올바르지 않습니다.';
    }

    if (err.type === 'entity.parse.failed' || err.type === 'entity.too.large') {
        status = 400;
        message = '요청 형식이 올바르지 않습니다.';
    }

    if (status >= 500) {
        console.error(err);
        message = '서버 오류가 발생했습니다.';   // 내부 정보(SQL 오류 등)는 응답에 노출하지 않음
    }

    if (req.path.startsWith('/api')) return res.status(status).json({ message });
    res.status(status).send(message);
});

// ===== 시작 =====
server.listen(PORT, async () => {
    console.log(`FindMe: http://localhost:${PORT}`);
    try {
        await pool.query('SELECT 1');
        console.log('MySQL 연결 성공');
        await ensureChatTables();
    } catch (err) {
        console.warn('MySQL 연결 또는 채팅 테이블 준비 실패 (HTML 은 정상 서빙, API 는 오류 응답):', err.code || err.message);
    }
});