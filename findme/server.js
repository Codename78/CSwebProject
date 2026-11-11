// FindMe 서버: HTML 서빙 + /api/posts + 회원가입/로그인 (Express 5 + mysql2 + express-session)
// 설치: npm i express mysql2 multer dotenv express-session express-mysql-session bcryptjs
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

// ===== 설정 =====
const PORT = Number(process.env.PORT) || 8080;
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

// ===== 세션 (API 요청에만 적용, 세션은 MySQL 의 sessions 테이블에 저장) =====
const sessionStore = new MySQLStore({
    clearExpired: true,
    checkExpirationInterval: 15 * 60 * 1000,
    expiration: SESSION_MAX_AGE
}, pool);

app.use('/api', express.json({ limit: '10kb' }));
app.use('/api', session({
    name: COOKIE_NAME,
    secret: SESSION_SECRET,
    store: sessionStore,
    resave: false,
    saveUninitialized: false,
    cookie: {
        httpOnly: true,         // JS 에서 쿠키를 읽을 수 없음 (XSS 로 세션 탈취 방지)
        sameSite: 'lax',        // 다른 사이트에서 보낸 POST 에는 쿠키가 실리지 않음 (CSRF 방어)
        secure: 'auto',         // HTTPS 접속일 때만 Secure 속성 적용
        maxAge: SESSION_MAX_AGE
    }
}));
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
    res.json(post);
});

// 등록: POST /api/posts (로그인 필요, multipart/form-data, 이미지 필드명 'image')
// 로그인 확인을 먼저 해서, 비로그인 요청의 이미지는 아예 받지 않음
app.post('/api/posts', requireLogin, upload.single('image'), async (req, res) => {
    const b = req.body || {};
    const type = str(b.type);
    const category = str(b.category);
    const title = str(b.title);
    const content = str(b.content);
    const location = str(b.location);
    const occurredAt = str(b.occurred_at);

    if (!TYPES.includes(type)) throw httpError(400, 'type 값이 올바르지 않습니다.');
    if (!CATEGORIES.includes(category)) throw httpError(400, '카테고리를 선택해 주세요.');
    if (!title || title.length > 200) throw httpError(400, '제목은 1~200자로 입력해 주세요.');
    if (!content || content.length > 5000) throw httpError(400, '내용은 1~5000자로 입력해 주세요.');
    if (!location || location.length > 100) throw httpError(400, '장소는 1~100자로 입력해 주세요.');
    if (!isValidDate(occurredAt)) throw httpError(400, '날짜 형식이 올바르지 않습니다. (YYYY-MM-DD)');

    // 이미지 검증 후 UUID 파일명으로 저장 (원본 파일명은 사용하지 않음)
    let imageUrl = null;
    let savedPath = null;
    if (req.file) {
        const ext = detectImageExt(req.file.buffer);
        if (!ext) throw httpError(400, 'JPG, PNG, WEBP 이미지만 올릴 수 있습니다.');
        const filename = `${crypto.randomUUID()}.${ext}`;
        savedPath = path.join(UPLOAD_DIR, filename);
        await fs.promises.writeFile(savedPath, req.file.buffer);
        imageUrl = `/uploads/${filename}`;
    }

    try {
        const [result] = await pool.query(
            `INSERT INTO posts (user_id, type, category, title, content, location, occurred_at, image_url)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
            [req.session.userId, type, category, title, content, location, occurredAt, imageUrl]
        );
        res.status(201).json({ id: result.insertId });
    } catch (err) {
        // DB 저장에 실패하면 방금 저장한 이미지도 지움
        if (savedPath) fs.promises.unlink(savedPath).catch(() => {});
        throw err;
    }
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

// ===== 정적 파일 =====
// 다른 페이지들이 index.html 로 링크를 걸고 있어서 homepage.html 로 연결
app.get('/index.html', (req, res) => res.redirect(301, '/'));

app.use('/uploads', express.static(UPLOAD_DIR, {
    index: false,
    setHeaders: (res) => res.setHeader('X-Content-Type-Options', 'nosniff')
}));

app.use(express.static(PUBLIC_DIR, {
    index: 'homepage.html',     // '/' 접속 시 homepage.html
    extensions: ['html']        // '/found' 로도 접속 가능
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
app.listen(PORT, async () => {
    console.log(`FindMe: http://localhost:${PORT}`);
    try {
        await pool.query('SELECT 1');
        console.log('MySQL 연결 성공');
    } catch (err) {
        console.warn('MySQL 연결 실패 (HTML 은 정상 서빙, API 는 오류 응답):', err.code || err.message);
    }
});