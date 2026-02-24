const express = require("express");
const cors = require("cors");
const path = require("path");
const fs = require("fs");
const multer = require("multer");

// ✅ Security libs
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");

const app = express();
app.use(cors());
app.use(express.json());

const PORT = 4000;
const ADMIN_KEY = "Azamatcan13"; // никому не показывай

// ✅ JWT secret (жакшысы: .env менен. Азырынча fallback калтырдым)
const JWT_SECRET = process.env.JWT_SECRET || "CHANGE_ME_SUPER_SECRET_123";

// ===== Статика =====
const publicDir = path.join(__dirname, "public");
const pdfDir = path.join(publicDir, "pdfs");
fs.mkdirSync(pdfDir, { recursive: true });
app.use("/static", express.static(publicDir));

// ===== Хранилище в файле (чтобы 100 тестов не пропадали) =====
const dataDir = path.join(__dirname, "data");
const testsFile = path.join(dataDir, "tests.json");
const usersFile = path.join(dataDir, "users.json");
const resultsFile = path.join(dataDir, "results.json");
fs.mkdirSync(dataDir, { recursive: true });

// ===== Универсальные helpers для JSON массивов =====
function loadJsonArray(filePath) {
  try {
    if (!fs.existsSync(filePath)) return [];
    const raw = fs.readFileSync(filePath, "utf-8");
    const data = JSON.parse(raw);
    return Array.isArray(data) ? data : [];
  } catch {
    return [];
  }
}
function saveJsonArray(filePath, arr) {
  fs.writeFileSync(filePath, JSON.stringify(arr, null, 2), "utf-8");
}

// ===== Тесты =====
let tests = loadJsonArray(testsFile);
let nextTestId = tests.reduce((m, t) => Math.max(m, Number(t.id) || 0), 0) + 1;

function saveTestsToDisk() {
  saveJsonArray(testsFile, tests);
}

// ===== Пользователи (в файле) =====
let users = loadJsonArray(usersFile);

// ===== Результаты (в файле) =====
let results = loadJsonArray(resultsFile);

// ===== Multer для PDF =====
const storage = multer.diskStorage({
  destination: (req, file, cb) => cb(null, pdfDir),
  filename: (req, file, cb) => {
    const safe = Date.now() + "-" + file.originalname.replace(/\s+/g, "_");
    cb(null, safe);
  }
});
const upload = multer({
  storage,
  limits: { fileSize: 25 * 1024 * 1024 },
  fileFilter: (req, file, cb) => {
    if (file.mimetype !== "application/pdf") return cb(new Error("Нужен PDF файл"));
    cb(null, true);
  }
});

// ===== Админ защита (СОХРАНИЛИ как было) =====
function requireAdmin(req, res, next) {
  const key = req.header("x-admin-key");
  if (!key || key !== ADMIN_KEY) {
    return res.status(403).json({ message: "Доступ запрещён (неверный admin key)" });
  }
  next();
}

// ===== JWT Auth middleware (НОВЫЙ) =====
function requireAuth(req, res, next) {
  const auth = req.header("authorization") || "";
  const parts = auth.split(" ");
  const token = (parts.length === 2 && parts[0] === "Bearer") ? parts[1] : null;

  if (!token) return res.status(401).json({ message: "Авторизация керек (token жок)" });

  try {
    const payload = jwt.verify(token, JWT_SECRET);
    req.user = payload; // {id,email,role}
    next();
  } catch {
    return res.status(401).json({ message: "Token жараксыз же мөөнөтү бүттү" });
  }
}

function requireAdminJWT(req, res, next) {
  if (!req.user || req.user.role !== "admin") {
    return res.status(403).json({ message: "Админ гана кире алат" });
  }
  next();
}

// ===== helpers (auth) =====
function isValidGmail(email) {
  if (!email) return false;
  const e = String(email).trim().toLowerCase();
  return /^[a-z0-9._%+-]+@gmail\.com$/.test(e);
}

function signToken(user) {
  return jwt.sign(
    { id: user.id, email: user.email, role: user.role || "student" },
    JWT_SECRET,
    { expiresIn: "7d" }
  );
}

// ===== Health =====
app.get("/health", (req, res) => {
  res.json({ message: "Backend работает 🚀" });
});

// ===== Регистрация (bcrypt + gmail + token) =====
app.post("/auth/register", async (req, res) => {
  try {
    const {
      firstName, lastName,
      region, district, cityOrVillage,
      school, grade,
      email, password
    } = req.body;

    if (!email || !password) return res.status(400).json({ message: "Email и пароль обязательны" });

    if (!isValidGmail(email)) {
      return res.status(400).json({ message: "Gmail гана: мисалы name@gmail.com" });
    }

    const normalizedEmail = String(email).trim().toLowerCase();

    if (users.some(u => String(u.email).toLowerCase() === normalizedEmail)) {
      return res.status(400).json({ message: "Пользователь уже существует" });
    }

    const passwordHash = await bcrypt.hash(String(password), 10);

    const newUser = {
      id: Date.now(),
      firstName: firstName || "",
      lastName: lastName || "",
      region: region || "",
      district: district || "",
      cityOrVillage: cityOrVillage || "",
      school: school || "",
      grade: grade || "",
      email: normalizedEmail,
      passwordHash,
      role: "student"
    };

    users.push(newUser);
    saveJsonArray(usersFile, users);

    const token = signToken(newUser);

    const safeUser = { ...newUser };
    delete safeUser.passwordHash;

    res.json({ message: "Регистрация успешна ✅", user: safeUser, token });
  } catch (e) {
    res.status(400).json({ message: e.message || "Ошибка регистрации" });
  }
});

// ===== Вход (bcrypt + token + авто-миграция старых users) =====
app.post("/auth/login", async (req, res) => {
  try {
    const { email, password } = req.body;

    if (!email || !password) return res.status(400).json({ message: "Email жана пароль керек" });

    const normalizedEmail = String(email).trim().toLowerCase();
    const user = users.find(u => String(u.email).toLowerCase() === normalizedEmail);

    if (!user) return res.status(401).json({ message: "Неверный email или пароль" });

    // ✅ миграция: если старый user имел поле password (plaintext), перенесём в hash
    if (!user.passwordHash && user.password) {
      user.passwordHash = await bcrypt.hash(String(user.password), 10);
      delete user.password;
      saveJsonArray(usersFile, users);
    }

    const ok = await bcrypt.compare(String(password), String(user.passwordHash || ""));
    if (!ok) return res.status(401).json({ message: "Неверный email или пароль" });

    const token = signToken(user);

    const safeUser = { ...user };
    delete safeUser.passwordHash;

    res.json({ message: "Вход успешен ✅", user: safeUser, token });
  } catch (e) {
    res.status(400).json({ message: e.message || "Ошибка входа" });
  }
});

// ===== (ПУБЛИЧНО) список тестов для учеников =====
app.get("/tests", (req, res) => {
  res.json(tests.map(t => ({
    id: t.id,
    name: t.name,
    pdfUrl: t.pdfUrl,
    videoUrl: t.videoUrl,
    totalQuestions: Array.isArray(t.sections)
      ? t.sections.reduce((s, x) => s + (x.numQuestions || 0), 0)
      : 0,
    hasAllKeys: Array.isArray(t.sections)
      ? t.sections.every(s => !!s.answerKey)
      : false
  })));
});

// ===== (АДМИН) Создать тест (5 бөлүк шаблон) =====
// ✅ оставили requireAdmin (x-admin-key), чтобы твой admin-upload.html НЕ сломался
// 👉 позже, если хочешь, переключим на requireAuth + requireAdminJWT
app.post("/admin/tests", requireAdmin, upload.single("pdf"), (req, res) => {
  try {
    const name = (req.body.name || "").trim();
    const videoUrl = (req.body.videoUrl || "").trim() || null;
    if (!name) return res.status(400).json({ message: "name обязателен" });

    const pdfUrl = req.file ? `/static/pdfs/${req.file.filename}` : null;

    const test = {
      id: nextTestId++,
      name,
      pdfUrl,
      videoUrl,
      sections: [
        { key: "kolonka",  nameKy: "Математика (колонка)",      numQuestions: 30, optionsCount: 4, timeMinutes: 30, answerKey: null },
        { key: "klassika", nameKy: "Математика (классика)",     numQuestions: 30, optionsCount: 5, timeMinutes: 60, answerKey: null },
        { key: "analogia", nameKy: "Кыргыз тили (аналогия)",    numQuestions: 30, optionsCount: 4, timeMinutes: 30, answerKey: null },
        { key: "okuu",     nameKy: "Окуу жана түшүнүү",         numQuestions: 30, optionsCount: 4, timeMinutes: 60, answerKey: null },
        { key: "gramm",    nameKy: "Кыргыз тили (грамматика)",  numQuestions: 30, optionsCount: 4, timeMinutes: 35, answerKey: null },
      ]
    };

    tests.push(test);
    saveTestsToDisk();

    res.json({ message: "Тест создан ✅", test: adminSafeTest(test) });
  } catch (e) {
    res.status(400).json({ message: e.message || "Ошибка создания теста" });
  }
});

// ===== (АДМИН) список тестов =====
app.get("/admin/tests", requireAdmin, (req, res) => {
  res.json(tests.map(adminSafeTest));
});

// ===== (АДМИН) обновить PDF/видео теста =====
app.put("/admin/tests/:id", requireAdmin, upload.single("pdf"), (req, res) => {
  try {
    const id = parseInt(req.params.id, 10);
    const test = tests.find(t => Number(t.id) === id);
    if (!test) return res.status(404).json({ message: "Тест не найден" });

    if (req.file) test.pdfUrl = `/static/pdfs/${req.file.filename}`;

    const v = (req.body.videoUrl || "").trim();
    if (v) test.videoUrl = v;

    saveTestsToDisk();
    res.json({ message: "Тест обновлён ✅", test: adminSafeTest(test) });
  } catch (e) {
    res.status(400).json({ message: e.message || "Ошибка обновления" });
  }
});

// ===== (АДМИН) ключи по секциям =====
app.put("/admin/tests/:id/keys", requireAdmin, (req, res) => {
  try {
    const id = parseInt(req.params.id, 10);
    const test = tests.find(t => Number(t.id) === id);
    if (!test) return res.status(404).json({ message: "Тест не найден" });

    const keysObj = req.body?.keys;
    if (!keysObj || typeof keysObj !== "object") {
      return res.status(400).json({ message: "Нужно тело: { keys: { ... } }" });
    }

    for (const sec of test.sections) {
      const raw = (keysObj[sec.key] || "").trim();
      if (!raw) continue;
      sec.answerKey = parseKeyKyOrLatin(raw, sec.numQuestions, sec.optionsCount);
    }

    saveTestsToDisk();
    res.json({ message: "Ключи обновлены ✅", test: adminSafeTest(test) });
  } catch (e) {
    res.status(400).json({ message: e.message || "Ошибка ключей" });
  }
});

// ===== (УЧЕНИК) получить тест (без ключей) =====
app.get("/tests/:id", (req, res) => {
  const id = parseInt(req.params.id, 10);
  const test = tests.find(t => Number(t.id) === id);
  if (!test) return res.status(404).json({ message: "Тест не найден" });

  res.json({
    id: test.id,
    name: test.name,
    pdfUrl: test.pdfUrl,
    videoUrl: test.videoUrl,
    sections: test.sections.map(s => ({
      key: s.key,
      nameKy: s.nameKy,
      numQuestions: s.numQuestions,
      optionsCount: s.optionsCount,
      timeMinutes: s.timeMinutes,
      canScore: !!s.answerKey
    }))
  });
});

// ===== (УЧЕНИК) отправить ответы по всем секциям =====
// ✅ теперь submit защищён JWT: userId беребиз токенден, фронттон userId талап кылынбайт
app.post("/tests/:id/submit", requireAuth, (req, res) => {
  const id = parseInt(req.params.id, 10);
  const test = tests.find(t => Number(t.id) === id);
  if (!test) return res.status(404).json({ message: "Тест не найден" });

  const userId = Number(req.user.id);
  const { answersBySection } = req.body;

  // ✅ проверка пользователя
  const u = users.find(x => Number(x.id) === Number(userId));
  if (!u) return res.status(400).json({ message: "Колдонуучу табылган жок" });

  if (!answersBySection || typeof answersBySection !== "object") {
    return res.status(400).json({ message: "Нужно answersBySection объект" });
  }

  const sectionResults = [];
  let totalCorrect = 0;
  let totalQuestions = 0;
  let scoredSections = 0;

  for (const sec of test.sections) {
    const arr = answersBySection[sec.key];
    if (!Array.isArray(arr) || arr.length !== sec.numQuestions) {
      return res.status(400).json({ message: `Неверные ответы для секции ${sec.key} (нужно ${sec.numQuestions})` });
    }

    totalQuestions += sec.numQuestions;

    if (!sec.answerKey) {
      sectionResults.push({ key: sec.key, nameKy: sec.nameKy, scored: false, correct: null, total: sec.numQuestions });
      continue;
    }

    scoredSections++;
    let correct = 0;
    for (let i = 0; i < sec.numQuestions; i++) {
      if (arr[i] === sec.answerKey[i]) correct++;
    }
    totalCorrect += correct;

    sectionResults.push({ key: sec.key, nameKy: sec.nameKy, scored: true, correct, total: sec.numQuestions });
  }

  const allScored = scoredSections === test.sections.length;

  // ✅ Сохраняем результат на диск
  const record = {
    id: Date.now(),
    userId,
    testId: test.id,
    createdAt: new Date().toISOString(),
    sectionResults,
    totalCorrect: allScored ? totalCorrect : null,
    totalQuestions
  };
  results.push(record);
  saveJsonArray(resultsFile, results);

  res.json({
    message: allScored ? "Тест проверен ✅" : "Ответы приняты. Некоторые ключи ещё не загружены, балл частичный.",
    userId,
    testId: test.id,
    totalCorrect: allScored ? totalCorrect : null,
    totalQuestions,
    sectionResults,
    videoUrl: test.videoUrl
  });
});

// ===== (УЧЕНИК) История тестов (для кабинета) =====
// ✅ защищено JWT: өз тарыхыңды гана көрөсүң (админ болсо баарын көрө алат)
app.get("/users/:id/history", requireAuth, (req, res) => {
  const userId = Number(req.params.id);
  const me = Number(req.user.id);
  const isAdmin = req.user.role === "admin";

  if (!isAdmin && me !== userId) {
    return res.status(403).json({ message: "Башканын тарыхын көрүүгө болбойт" });
  }

  const user = users.find(u => Number(u.id) === userId);
  if (!user) return res.status(404).json({ message: "Колдонуучу табылган жок" });

  const my = results
    .filter(r => Number(r.userId) === userId)
    .sort((a, b) => new Date(b.createdAt) - new Date(a.createdAt))
    .slice(0, 50);

  res.json(my);
});

// ===== (ПУБЛИЧНО) Leaderboard =====
app.get("/leaderboard", (req, res) => {
  const best = new Map();

  for (const r of results) {
    if (r.totalCorrect == null) continue;
    const prev = best.get(r.userId);
    if (!prev || r.totalCorrect > prev.totalCorrect) {
      best.set(r.userId, r);
    }
  }

  const list = Array.from(best.values())
    .map(r => {
      const u = users.find(x => Number(x.id) === Number(r.userId));
      return {
        userId: r.userId,
        name: u ? `${u.firstName || ""} ${u.lastName || ""}`.trim() : "Unknown",
        region: u?.region || "",
        score: r.totalCorrect,
        total: r.totalQuestions,
        testId: r.testId
      };
    })
    .sort((a, b) => b.score - a.score)
    .slice(0, 100);

  res.json(list);
});

// ===== 404 =====
app.use((req, res) => res.status(404).json({ message: "Маршрут не найден" }));

app.listen(PORT, () => {
  console.log("=================================");
  console.log("🚀 Сервер успешно запущен!");
  console.log(`👉 http://localhost:${PORT}/health`);
  console.log(`👉 (public) http://localhost:${PORT}/tests`);
  console.log("ADMIN endpoints защищены x-admin-key");
  console.log("JWT активен: /tests/:id/submit жана /users/:id/history корголгон");
  console.log("Хранилище:");
  console.log(" - backend/data/tests.json");
  console.log(" - backend/data/users.json");
  console.log(" - backend/data/results.json");
  console.log("=================================");
});

// ===== helpers =====
function adminSafeTest(test) {
  return {
    id: test.id,
    name: test.name,
    pdfUrl: test.pdfUrl,
    videoUrl: test.videoUrl,
    sections: test.sections.map(s => ({
      key: s.key,
      nameKy: s.nameKy,
      numQuestions: s.numQuestions,
      optionsCount: s.optionsCount,
      timeMinutes: s.timeMinutes,
      hasKey: !!s.answerKey
    }))
  };
}

function parseKeyKyOrLatin(raw, numQuestions, optionsCount) {
  const cleaned = String(raw).replace(/\s+/g, "").toUpperCase();
  const kyMap = { "А": 0, "Б": 1, "В": 2, "Г": 3, "Д": 4 };
  const enMap = { "A": 0, "B": 1, "C": 2, "D": 3, "E": 4 };

  if (cleaned.length !== numQuestions) {
    throw new Error(`Ключ должен быть длиной ровно ${numQuestions} символов`);
  }

  const arr = [];
  for (const ch of cleaned) {
    let idx = null;
    if (kyMap[ch] !== undefined) idx = kyMap[ch];
    else if (enMap[ch] !== undefined) idx = enMap[ch];
    else throw new Error(`Недопустимый символ в ключе: ${ch}. Используй АБВГ(Д)`);

    if (idx >= optionsCount) throw new Error(`Буква ${ch} недопустима (вариантов ${optionsCount})`);
    arr.push(idx);
  }
  return arr;
}