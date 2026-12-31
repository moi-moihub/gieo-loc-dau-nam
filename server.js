require('dotenv').config();

const express = require('express');
const mongoose = require('mongoose');
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');

const app = express();
const PORT = Number(process.env.PORT || 3000);
const MONGODB_URI = (process.env.MONGODB_URI || '').trim();
const DEFAULT_UNLOCK_ISO = '2027-02-06T00:00:00+07:00'; // 00:00 Mùng 1 Tết Đinh Mùi 2027 (UTC+7)
const UNLOCK_AT_ISO = process.env.UNLOCK_AT_ISO || DEFAULT_UNLOCK_ISO;
const UNLOCK_AT_MS = Date.parse(UNLOCK_AT_ISO);
const MAX_WISHES_PER_TREE = Number(process.env.MAX_WISHES_PER_TREE || 200);
const RATE_LIMIT_PER_MIN = Number(process.env.RATE_LIMIT_PER_MIN || 20);
const TREE_SLOTS = 42;

if (Number.isNaN(UNLOCK_AT_MS)) {
  throw new Error(`Giá trị UNLOCK_AT_ISO không hợp lệ: ${UNLOCK_AT_ISO}`);
}

const VALID_THEMES = new Set(['dao', 'mai', 'quat']);

const VALID_ENVELOPES = new Set([
  'red_gold',
  'blossom',
  'lantern',
  'crane',
  'jade',
  'royal',
]);

const VALID_STICKERS = new Set([
  '❤️', '🍀', '🧸', '😊', '⭐', '💌', '🌻', '🌸', '🧧', '🏮', '🍊', '✨',
]);

app.set('trust proxy', 1);
app.use(express.json({ limit: '64kb' }));

app.use((req, res, next) => {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'SAMEORIGIN');
  res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
  next();
});

// Rate limiter nhẹ theo IP cho route ghi
const ipBuckets = new Map();
function writeRateLimit(req, res, next) {
  const now = Date.now();
  const key = req.ip || 'unknown';
  const entry = ipBuckets.get(key) || { count: 0, resetAt: now + 60_000 };
  if (now > entry.resetAt) {
    entry.count = 0;
    entry.resetAt = now + 60_000;
  }
  entry.count += 1;
  ipBuckets.set(key, entry);
  if (entry.count > RATE_LIMIT_PER_MIN) {
    return res.status(429).json({ error: 'Bạn thao tác hơi nhanh, thử lại sau ít giây nhé.' });
  }
  return next();
}

setInterval(() => {
  const now = Date.now();
  for (const [k, v] of ipBuckets.entries()) {
    if (now > v.resetAt) ipBuckets.delete(k);
  }
}, 5 * 60_000).unref();

// Helpers
const SLUG_CHARS = 'abcdefghjkmnpqrstuvwxyz23456789';
const CODE_CHARS = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';

function randomFrom(charset, length) {
  const bytes = crypto.randomBytes(length);
  let out = '';
  for (let i = 0; i < length; i += 1) {
    out += charset[bytes[i] % charset.length];
  }
  return out;
}

function generateSlug() {
  return randomFrom(SLUG_CHARS, 8);
}

// Chuẩn hóa tên người dùng tiếng Việt thành link ngắn không dấu (vd: "Lan Anh" -> "lan-anh")
function toShortSlug(raw) {
  const cleaned = String(raw || '')
    .normalize('NFD')
    .replace(/[\u0300-\u036f]/g, '')
    .replace(/đ/g, 'd')
    .replace(/Đ/g, 'D')
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 22);
  return cleaned;
}

function cleanSlugParam(raw) {
  return String(raw || '')
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9-]/g, '')
    .slice(0, 32);
}

function generateAccessCode() {
  return `TET-${randomFrom(CODE_CHARS, 4)}-${randomFrom(CODE_CHARS, 4)}`;
}

function generateSenderToken() {
  return crypto.randomBytes(20).toString('hex');
}

function sha256Hex(value) {
  return crypto.createHash('sha256').update(String(value || '')).digest('hex');
}

function normalizeCode(code) {
  return String(code || '').trim().toUpperCase().replace(/\s+/g, '');
}

function hashAccessCode(code, salt = crypto.randomBytes(16).toString('hex')) {
  const hash = crypto
    .createHash('sha256')
    .update(`${salt}:${normalizeCode(code)}`)
    .digest('hex');
  return `${salt}:${hash}`;
}

function verifyAccessCode(code, stored) {
  if (!code || !stored || !stored.includes(':')) return false;
  const [salt, expectedHex] = stored.split(':');
  const actualHex = crypto
    .createHash('sha256')
    .update(`${salt}:${normalizeCode(code)}`)
    .digest('hex');
  const a = Buffer.from(actualHex, 'hex');
  const b = Buffer.from(expectedHex, 'hex');
  if (a.length !== b.length) return false;
  return crypto.timingSafeEqual(a, b);
}

function parseSenderTokenHashes(req) {
  const raw = req.get('x-sender-tokens') || '';
  const set = new Set();
  raw
    .split(',')
    .map((s) => s.trim())
    .filter((s) => s.length >= 16 && s.length <= 128)
    .slice(0, 60)
    .forEach((tok) => set.add(sha256Hex(tok)));
  return set;
}

function sanitizeText(input, maxLen) {
  return String(input || '')
    .replace(/\u0000/g, '')
    .trim()
    .slice(0, maxLen);
}

function isUnlockedNow() {
  return Date.now() >= UNLOCK_AT_MS;
}

// ---------- Lưu trữ: MongoDB Atlas hoặc JSON cục bộ ----------
let storageMode = 'json';
let TetTreeModel = null;
let TetWishModel = null;

const DATA_DIR = path.join(__dirname, 'data');
const DB_FILE = path.join(DATA_DIR, 'db.json');

function loadJsonDb() {
  if (!fs.existsSync(DATA_DIR)) fs.mkdirSync(DATA_DIR, { recursive: true });
  if (!fs.existsSync(DB_FILE)) {
    const initial = { trees: [], wishes: [] };
    fs.writeFileSync(DB_FILE, JSON.stringify(initial, null, 2), 'utf8');
    return initial;
  }
  try {
    return JSON.parse(fs.readFileSync(DB_FILE, 'utf8'));
  } catch {
    return { trees: [], wishes: [] };
  }
}

function saveJsonDb(db) {
  if (!fs.existsSync(DATA_DIR)) fs.mkdirSync(DATA_DIR, { recursive: true });
  const tmp = `${DB_FILE}.tmp`;
  fs.writeFileSync(tmp, JSON.stringify(db, null, 2), 'utf8');
  fs.renameSync(tmp, DB_FILE);
}

async function initStorage() {
  if (MONGODB_URI) {
    const treeSchema = new mongoose.Schema(
      {
        slug: { type: String, required: true, unique: true, index: true },
        ownerName: { type: String, required: true },
        title: { type: String, required: true },
        treeTheme: { type: String, default: 'dao' },
        isPublic: { type: Boolean, default: true, index: true },
        selfNote: { type: String, default: '' },
        accessCodeHash: { type: String, required: true },
      },
      { timestamps: true }
    );

    const wishSchema = new mongoose.Schema(
      {
        treeSlug: { type: String, required: true, index: true },
        senderName: { type: String, required: true },
        isAnonymous: { type: Boolean, default: false },
        message: { type: String, required: true },
        envelopeStyle: { type: String, default: 'red_gold' },
        sticker: { type: String, default: '🌸' },
        slotIndex: { type: Number, default: 0 },
        senderTokenHash: { type: String, default: '' },
        hearts: { type: Number, default: 0 },
        isHidden: { type: Boolean, default: false },
      },
      { timestamps: true }
    );

    TetTreeModel = mongoose.models.TetTree || mongoose.model('TetTree', treeSchema);
    TetWishModel = mongoose.models.TetWish || mongoose.model('TetWish', wishSchema);

    await mongoose.connect(MONGODB_URI, { serverSelectionTimeoutMS: 10_000 });
    storageMode = 'mongodb';
    console.log('✅ Đã kết nối MongoDB Atlas');
  } else {
    loadJsonDb();
    storageMode = 'json';
    console.log('ℹ️ Chưa cấu hình MONGODB_URI — đang lưu cục bộ tại data/db.json');
  }
}

const repo = {
  async findTreeBySlug(slug) {
    if (storageMode === 'mongodb') return TetTreeModel.findOne({ slug }).lean();
    const db = loadJsonDb();
    return db.trees.find((t) => t.slug === slug) || null;
  },

  async listPublicTrees() {
    if (storageMode === 'mongodb') {
      const trees = await TetTreeModel.find({ isPublic: { $ne: false } })
        .sort({ createdAt: -1 })
        .limit(60)
        .lean();
      if (!trees.length) return [];
      const slugs = trees.map((t) => t.slug);
      const counts = await TetWishModel.aggregate([
        { $match: { treeSlug: { $in: slugs }, isHidden: { $ne: true } } },
        { $group: { _id: '$treeSlug', count: { $sum: 1 } } },
      ]);
      const countMap = new Map(counts.map((c) => [c._id, c.count]));
      return trees.map((t) => ({
        slug: t.slug,
        ownerName: t.ownerName,
        title: t.title,
        treeTheme: VALID_THEMES.has(t.treeTheme) ? t.treeTheme : 'dao',
        wishCount: countMap.get(t.slug) || 0,
      }));
    }
    const db = loadJsonDb();
    return db.trees
      .filter((t) => t.isPublic !== false)
      .slice(-60)
      .reverse()
      .map((t) => ({
        slug: t.slug,
        ownerName: t.ownerName,
        title: t.title,
        treeTheme: VALID_THEMES.has(t.treeTheme) ? t.treeTheme : 'dao',
        wishCount: db.wishes.filter((w) => w.treeSlug === t.slug && !w.isHidden).length,
      }));
  },

  async createTree({ slug, ownerName, title, treeTheme, isPublic, accessCodeHash }) {
    if (storageMode === 'mongodb') {
      const doc = await TetTreeModel.create({
        slug,
        ownerName,
        title,
        treeTheme,
        isPublic,
        selfNote: '',
        accessCodeHash,
      });
      return doc.toObject();
    }
    const db = loadJsonDb();
    const record = {
      _id: crypto.randomUUID(),
      slug,
      ownerName,
      title,
      treeTheme,
      isPublic,
      selfNote: '',
      accessCodeHash,
      createdAt: new Date().toISOString(),
    };
    db.trees.push(record);
    saveJsonDb(db);
    return record;
  },

  async updateTree(slug, patch) {
    if (storageMode === 'mongodb') {
      return TetTreeModel.findOneAndUpdate(
        { slug },
        { $set: patch },
        { new: true }
      ).lean();
    }
    const db = loadJsonDb();
    const tree = db.trees.find((t) => t.slug === slug);
    if (!tree) return null;
    Object.assign(tree, patch);
    saveJsonDb(db);
    return tree;
  },

  async listWishesByTree(slug) {
    if (storageMode === 'mongodb') {
      return TetWishModel.find({ treeSlug: slug }).sort({ createdAt: 1 }).lean();
    }
    const db = loadJsonDb();
    return db.wishes
      .filter((w) => w.treeSlug === slug)
      .sort((a, b) => Date.parse(a.createdAt) - Date.parse(b.createdAt));
  },

  async findWish(slug, wishId) {
    if (storageMode === 'mongodb') {
      if (!mongoose.Types.ObjectId.isValid(wishId)) return null;
      return TetWishModel.findOne({ _id: wishId, treeSlug: slug }).lean();
    }
    const db = loadJsonDb();
    return db.wishes.find((w) => w._id === wishId && w.treeSlug === slug) || null;
  },

  async countWishesByTree(slug) {
    if (storageMode === 'mongodb') return TetWishModel.countDocuments({ treeSlug: slug });
    const db = loadJsonDb();
    return db.wishes.filter((w) => w.treeSlug === slug).length;
  },

  async createWish(data) {
    if (storageMode === 'mongodb') {
      const doc = await TetWishModel.create(data);
      return doc.toObject();
    }
    const db = loadJsonDb();
    const record = {
      _id: crypto.randomUUID(),
      ...data,
      hearts: 0,
      isHidden: false,
      createdAt: new Date().toISOString(),
    };
    db.wishes.push(record);
    saveJsonDb(db);
    return record;
  },

  async addHeart(slug, wishId) {
    if (storageMode === 'mongodb') {
      if (!mongoose.Types.ObjectId.isValid(wishId)) return null;
      return TetWishModel.findOneAndUpdate(
        { _id: wishId, treeSlug: slug },
        { $inc: { hearts: 1 } },
        { new: true }
      ).lean();
    }
    const db = loadJsonDb();
    const wish = db.wishes.find((w) => w._id === wishId && w.treeSlug === slug);
    if (!wish) return null;
    wish.hearts = Number(wish.hearts || 0) + 1;
    saveJsonDb(db);
    return wish;
  },

  async toggleWishHidden(slug, wishId, isHidden) {
    if (storageMode === 'mongodb') {
      if (!mongoose.Types.ObjectId.isValid(wishId)) return null;
      return TetWishModel.findOneAndUpdate(
        { _id: wishId, treeSlug: slug },
        { $set: { isHidden: Boolean(isHidden) } },
        { new: true }
      ).lean();
    }
    const db = loadJsonDb();
    const wish = db.wishes.find((w) => w._id === wishId && w.treeSlug === slug);
    if (!wish) return null;
    wish.isHidden = Boolean(isHidden);
    saveJsonDb(db);
    return wish;
  },

  async deleteWish(slug, wishId) {
    if (storageMode === 'mongodb') {
      if (!mongoose.Types.ObjectId.isValid(wishId)) return false;
      const result = await TetWishModel.deleteOne({ _id: wishId, treeSlug: slug });
      return result.deletedCount > 0;
    }
    const db = loadJsonDb();
    const idx = db.wishes.findIndex((w) => w._id === wishId && w.treeSlug === slug);
    if (idx === -1) return false;
    db.wishes.splice(idx, 1);
    saveJsonDb(db);
    return true;
  },
};

// ---------- API Routes ----------
app.get('/health', (req, res) => {
  res.json({
    ok: true,
    storage: storageMode,
    unlockAt: new Date(UNLOCK_AT_MS).toISOString(),
    serverNow: new Date().toISOString(),
  });
});

app.get('/api/meta', (req, res) => {
  res.json({
    unlockAt: new Date(UNLOCK_AT_MS).toISOString(),
    serverNow: new Date().toISOString(),
    isUnlocked: isUnlockedNow(),
    maxWishesPerTree: MAX_WISHES_PER_TREE,
  });
});

// Phố xuân nhỏ: danh sách cây công khai (trộn nhẹ cho công bằng)
app.get('/api/trees/public', async (req, res) => {
  try {
    const list = await repo.listPublicTrees();
    // Ưu tiên cây ít lời chúc hơn kèm chút ngẫu nhiên để ai cũng nhận được lộc
    const shuffled = list
      .map((t) => ({ t, score: t.wishCount * 0.4 + Math.random() * 5 }))
      .sort((a, b) => a.score - b.score)
      .map((x) => x.t)
      .slice(0, 24);
    return res.json({ trees: shuffled, total: list.length });
  } catch (err) {
    console.error('listPublicTrees error:', err);
    return res.status(500).json({ error: 'Không thể tải danh sách Phố xuân nhỏ.' });
  }
});

// Xông đất: chọn ngẫu nhiên 1 cây công khai để ghé chúc Tết
app.get('/api/trees/random', async (req, res) => {
  try {
    const exclude = cleanSlugParam(req.query.exclude);
    const list = await repo.listPublicTrees();
    const pool = list.length > 1 && exclude ? list.filter((t) => t.slug !== exclude) : list;
    if (!pool.length) {
      return res.status(404).json({ error: 'Chưa có cây nào trên Phố xuân nhỏ, bạn hãy trồng cây đầu tiên nhé!' });
    }
    const picked = pool[crypto.randomInt(0, pool.length)];
    return res.json(picked);
  } catch (err) {
    console.error('randomTree error:', err);
    return res.status(500).json({ error: 'Không thể chọn cây ngẫu nhiên lúc này.' });
  }
});

// Tạo cây mới (mặc định công khai + tự tạo link ngắn từ tên user)
app.post('/api/trees', writeRateLimit, async (req, res) => {
  try {
    const ownerName = sanitizeText(req.body?.ownerName, 40);
    if (!ownerName) return res.status(400).json({ error: 'Vui lòng nhập tên của bạn.' });

    const treeTheme = VALID_THEMES.has(req.body?.treeTheme) ? req.body.treeTheme : 'dao';
    const themeLabel = treeTheme === 'mai' ? 'Cây mai' : treeTheme === 'quat' ? 'Cây quất' : 'Cây đào';
    const rawTitle = sanitizeText(req.body?.title, 70);
    const title = rawTitle || `${themeLabel} đầu năm của ${ownerName}`;

    const customRaw = sanitizeText(req.body?.customSlug, 28);
    const baseSlug = toShortSlug(customRaw || ownerName) || generateSlug();

    let slug = baseSlug;
    let suffix = 2;
    while (await repo.findTreeBySlug(slug)) {
      if (suffix > 99) {
        slug = `${baseSlug.slice(0, 16)}-${generateSlug().slice(0, 4)}`;
        break;
      }
      slug = `${baseSlug}-${suffix}`;
      suffix += 1;
    }

    const accessCode = generateAccessCode();
    const accessCodeHash = hashAccessCode(accessCode);

    const tree = await repo.createTree({
      slug,
      ownerName,
      title,
      treeTheme,
      isPublic: true,
      accessCodeHash,
    });
    return res.status(201).json({
      slug: tree.slug,
      ownerName: tree.ownerName,
      title: tree.title,
      treeTheme: tree.treeTheme,
      isPublic: true,
      accessCode,
      sharePath: `/c/${tree.slug}`,
      unlockAt: new Date(UNLOCK_AT_MS).toISOString(),
    });
  } catch (err) {
    console.error('createTree error:', err);
    return res.status(500).json({ error: 'Không thể tạo cây lúc này, bạn thử lại nhé.' });
  }
});

app.post('/api/trees/:slug/verify', writeRateLimit, async (req, res) => {
  try {
    const slug = cleanSlugParam(req.params.slug);
    const tree = await repo.findTreeBySlug(slug);
    if (!tree) return res.status(404).json({ error: 'Không tìm thấy cây này.' });

    const code = req.body?.accessCode || req.get('x-access-code');
    if (!verifyAccessCode(code, tree.accessCodeHash)) {
      return res.status(401).json({ error: 'Mã truy cập không đúng.' });
    }
    return res.json({ ok: true, ownerName: tree.ownerName, title: tree.title });
  } catch (err) {
    console.error('verify error:', err);
    return res.status(500).json({ error: 'Lỗi xác thực.' });
  }
});

// Chủ cây sửa tên cây, đổi loại cây (dao/mai/quat), bật/tắt công khai trên Phố xuân nhỏ
app.patch('/api/trees/:slug', writeRateLimit, async (req, res) => {
  try {
    const slug = cleanSlugParam(req.params.slug);
    const tree = await repo.findTreeBySlug(slug);
    if (!tree) return res.status(404).json({ error: 'Không tìm thấy cây này.' });

    if (!verifyAccessCode(req.get('x-access-code'), tree.accessCodeHash)) {
      return res.status(401).json({ error: 'Mã truy cập không hợp lệ.' });
    }

    const patch = {};
    if (req.body?.title !== undefined) {
      const title = sanitizeText(req.body.title, 70);
      if (!title || title.length < 2) {
        return res.status(400).json({ error: 'Tên cây phải có ít nhất 2 ký tự.' });
      }
      patch.title = title;
    }
    if (req.body?.treeTheme !== undefined && VALID_THEMES.has(req.body.treeTheme)) {
      patch.treeTheme = req.body.treeTheme;
    }
    if (req.body?.isPublic !== undefined) {
      patch.isPublic = Boolean(req.body.isPublic);
    }

    if (!Object.keys(patch).length) {
      return res.status(400).json({ error: 'Không có thông tin cần cập nhật.' });
    }

    const updated = await repo.updateTree(slug, patch);
    return res.json({
      slug: updated.slug,
      title: updated.title,
      treeTheme: VALID_THEMES.has(updated.treeTheme) ? updated.treeTheme : 'dao',
      isPublic: updated.isPublic !== false,
    });
  } catch (err) {
    console.error('updateTree error:', err);
    return res.status(500).json({ error: 'Không thể cập nhật cây lúc này.' });
  }
});

// Lời nhắn "Tất niên" (chủ cây tự gửi bản thân mở lúc Giao thừa)
app.patch('/api/trees/:slug/self-note', writeRateLimit, async (req, res) => {
  try {
    if (isUnlockedNow()) {
      return res.status(403).json({ error: 'Đã qua Giao thừa nên bao lì xì Tất niên đã mở khóa rồi!' });
    }
    const slug = cleanSlugParam(req.params.slug);
    const tree = await repo.findTreeBySlug(slug);
    if (!tree) return res.status(404).json({ error: 'Không tìm thấy cây này.' });

    if (!verifyAccessCode(req.get('x-access-code'), tree.accessCodeHash)) {
      return res.status(401).json({ error: 'Chỉ chủ cây mới viết được bao lì xì Tất niên.' });
    }

    const selfNote = sanitizeText(req.body?.selfNote, 600);
    await repo.updateTree(slug, { selfNote });
    return res.json({ ok: true, hasSelfNote: Boolean(selfNote) });
  } catch (err) {
    console.error('selfNote error:', err);
    return res.status(500).json({ error: 'Chưa lưu được lời nhắn Tất niên.' });
  }
});

// Lấy thông tin cây: khóa thật phía server trước Giao thừa
app.get('/api/trees/:slug', async (req, res) => {
  try {
    const slug = cleanSlugParam(req.params.slug);
    const tree = await repo.findTreeBySlug(slug);
    if (!tree) return res.status(404).json({ error: 'Không tìm thấy cây này.' });

    const isOwner = verifyAccessCode(req.get('x-access-code'), tree.accessCodeHash);
    const senderHashes = parseSenderTokenHashes(req);
    const unlocked = isUnlockedNow();

    const allWishes = await repo.listWishesByTree(slug);
    const visibleWishes = isOwner ? allWishes : allWishes.filter((w) => !w.isHidden);

    return res.json({
      slug: tree.slug,
      ownerName: tree.ownerName,
      title: tree.title,
      treeTheme: VALID_THEMES.has(tree.treeTheme) ? tree.treeTheme : 'dao',
      isPublic: tree.isPublic !== false,
      hasSelfNote: Boolean(tree.selfNote && String(tree.selfNote).trim()),
      ...(unlocked && isOwner ? { selfNote: tree.selfNote || '' } : {}),
      serverNow: new Date().toISOString(),
      unlockAt: new Date(UNLOCK_AT_MS).toISOString(),
      isUnlocked: unlocked,
      isOwner,
      wishCount: visibleWishes.length,
      maxWishesPerTree: MAX_WISHES_PER_TREE,
      envelopes: visibleWishes.map((w) => {
        const isMine = Boolean(w.senderTokenHash && senderHashes.has(w.senderTokenHash));
        const canRead = unlocked && (isOwner || isMine);
        return {
          id: String(w._id),
          envelopeStyle: w.envelopeStyle,
          sticker: w.sticker,
          slotIndex: w.slotIndex,
          isHidden: Boolean(w.isHidden),
          hearts: Number(w.hearts || 0),
          isMine,
          canRead,
          createdAt: w.createdAt,
          ...(canRead
            ? {
                senderName: w.isAnonymous ? 'Ẩn danh' : w.senderName,
                isAnonymous: Boolean(w.isAnonymous),
                message: w.message,
              }
            : {}),
        };
      }),
    });
  } catch (err) {
    console.error('getTree error:', err);
    return res.status(500).json({ error: 'Không thể tải cây lúc này.' });
  }
});

// Gửi lời chúc mới (chọn vị trí ngẫu nhiên không trùng)
app.post('/api/trees/:slug/wishes', writeRateLimit, async (req, res) => {
  try {
    if (isUnlockedNow()) {
      return res.status(403).json({
        error: 'Đã qua giờ Giao thừa, cây đã đóng nhận lời chúc mới rồi!',
      });
    }

    const slug = cleanSlugParam(req.params.slug);
    const tree = await repo.findTreeBySlug(slug);
    if (!tree) return res.status(404).json({ error: 'Không tìm thấy cây này.' });

    const count = await repo.countWishesByTree(slug);
    if (count >= MAX_WISHES_PER_TREE) {
      return res.status(400).json({ error: 'Cây đã kín bao lì xì rồi!' });
    }

    const message = sanitizeText(req.body?.message, 600);
    if (!message || message.length < 2) {
      return res.status(400).json({ error: 'Vui lòng viết lời chúc ít nhất 2 ký tự.' });
    }

    const isAnonymous = Boolean(req.body?.isAnonymous);
    const rawSender = sanitizeText(req.body?.senderName, 36);
    const senderName = isAnonymous ? 'Ẩn danh' : rawSender || 'Một người bạn';

    const envelopeStyle = VALID_ENVELOPES.has(req.body?.envelopeStyle)
      ? req.body.envelopeStyle
      : 'red_gold';
    const sticker = VALID_STICKERS.has(req.body?.sticker) ? req.body.sticker : '🌸';

    const senderToken = generateSenderToken();
    const senderTokenHash = sha256Hex(senderToken);

    const existingWishes = await repo.listWishesByTree(slug);
    const usedSlots = new Set(existingWishes.map((w) => w.slotIndex));
    const availableSlots = [];
    for (let i = 0; i < TREE_SLOTS; i += 1) {
      if (!usedSlots.has(i)) availableSlots.push(i);
    }
    const slotIndex = availableSlots.length > 0
      ? availableSlots[crypto.randomInt(0, availableSlots.length)]
      : crypto.randomInt(0, TREE_SLOTS);

    const wish = await repo.createWish({
      treeSlug: slug,
      senderName,
      isAnonymous,
      message,
      envelopeStyle,
      sticker,
      slotIndex,
      senderTokenHash,
    });

    return res.status(201).json({
      id: String(wish._id),
      senderToken,
      envelopeStyle: wish.envelopeStyle,
      sticker: wish.sticker,
      slotIndex: wish.slotIndex,
      createdAt: wish.createdAt,
      wishCount: count + 1,
    });
  } catch (err) {
    console.error('createWish error:', err);
    return res.status(500).json({ error: 'Chưa gửi được lời chúc, bạn thử lại nhé.' });
  }
});

// Thả tim
app.post('/api/trees/:slug/wishes/:wishId/heart', writeRateLimit, async (req, res) => {
  try {
    if (!isUnlockedNow()) {
      return res.status(403).json({ error: 'Chưa đến Giao thừa nên chưa thả tim được nhé.' });
    }
    const slug = cleanSlugParam(req.params.slug);
    const tree = await repo.findTreeBySlug(slug);
    if (!tree) return res.status(404).json({ error: 'Không tìm thấy cây này.' });

    const wish = await repo.findWish(slug, req.params.wishId);
    if (!wish) return res.status(404).json({ error: 'Không tìm thấy lời chúc.' });

    const isOwner = verifyAccessCode(req.get('x-access-code'), tree.accessCodeHash);
    const senderHashes = parseSenderTokenHashes(req);
    const isMine = Boolean(wish.senderTokenHash && senderHashes.has(wish.senderTokenHash));

    if (!isOwner && !isMine) {
      return res.status(403).json({ error: 'Bạn chỉ có thể thả tim lời chúc mà bạn xem được.' });
    }

    const updated = await repo.addHeart(slug, req.params.wishId);
    return res.json({ id: String(updated._id), hearts: Number(updated.hearts || 0) });
  } catch (err) {
    console.error('heart error:', err);
    return res.status(500).json({ error: 'Chưa thả tim được, bạn thử lại nhé.' });
  }
});

// Chủ cây ẩn / hiện
app.patch('/api/trees/:slug/wishes/:wishId', writeRateLimit, async (req, res) => {
  try {
    const slug = cleanSlugParam(req.params.slug);
    const tree = await repo.findTreeBySlug(slug);
    if (!tree) return res.status(404).json({ error: 'Không tìm thấy cây này.' });

    if (!verifyAccessCode(req.get('x-access-code'), tree.accessCodeHash)) {
      return res.status(401).json({ error: 'Mã truy cập không hợp lệ.' });
    }

    const updated = await repo.toggleWishHidden(slug, req.params.wishId, req.body?.isHidden);
    if (!updated) return res.status(404).json({ error: 'Không tìm thấy lời chúc.' });

    return res.json({ id: String(updated._id), isHidden: Boolean(updated.isHidden) });
  } catch (err) {
    console.error('patchWish error:', err);
    return res.status(500).json({ error: 'Không thể cập nhật lời chúc.' });
  }
});

// Chủ cây xóa
app.delete('/api/trees/:slug/wishes/:wishId', writeRateLimit, async (req, res) => {
  try {
    const slug = cleanSlugParam(req.params.slug);
    const tree = await repo.findTreeBySlug(slug);
    if (!tree) return res.status(404).json({ error: 'Không tìm thấy cây này.' });

    if (!verifyAccessCode(req.get('x-access-code'), tree.accessCodeHash)) {
      return res.status(401).json({ error: 'Mã truy cập không hợp lệ.' });
    }

    const deleted = await repo.deleteWish(slug, req.params.wishId);
    if (!deleted) return res.status(404).json({ error: 'Không tìm thấy lời chúc.' });

    return res.json({ ok: true });
  } catch (err) {
    console.error('deleteWish error:', err);
    return res.status(500).json({ error: 'Không thể xóa lời chúc.' });
  }
});

// Static frontend
app.use(express.static(path.join(__dirname, 'public')));

app.get('/c/:slug', (req, res) => {
  res.sendFile(path.join(__dirname, 'public', 'index.html'));
});

app.get('*', (req, res) => {
  if (req.path.startsWith('/api/')) {
    return res.status(404).json({ error: 'API không tồn tại.' });
  }
  return res.sendFile(path.join(__dirname, 'public', 'index.html'));
});

initStorage()
  .then(() => {
    app.listen(PORT, () => {
      console.log(`🌸 Gieo Lộc Đầu Năm đang chạy tại http://localhost:${PORT}`);
      console.log(`🧧 Mốc mở khóa: ${new Date(UNLOCK_AT_MS).toISOString()} (${UNLOCK_AT_ISO})`);
    });
  })
  .catch((err) => {
    console.error('Không thể khởi tạo cơ sở dữ liệu:', err);
    process.exit(1);
  });