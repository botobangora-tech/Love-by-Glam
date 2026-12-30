const express = require("express");
const multer = require("multer");
const bcrypt = require("bcryptjs");
const crypto = require("crypto");
const fs = require("fs");
const path = require("path");

const app = express();
const PORT = process.env.PORT || 3000;
const DATA = path.join(__dirname, "data");
const UPLOADS = path.join(__dirname, "private_uploads");
fs.mkdirSync(DATA, { recursive: true });
fs.mkdirSync(UPLOADS, { recursive: true });
const DB = path.join(DATA, "letters.json");
if (!fs.existsSync(DB)) fs.writeFileSync(DB, "[]");

app.use(express.json({ limit: "1mb" }));
app.use(express.static(path.join(__dirname, "public")));

const storage = multer.diskStorage({
  destination: (_, __, cb) => cb(null, UPLOADS),
  filename: (_, file, cb) => cb(null, crypto.randomUUID() + path.extname(file.originalname).slice(0, 10))
});
const upload = multer({
  storage,
  limits: { fileSize: 8 * 1024 * 1024, files: 2 },
  fileFilter: (_, file, cb) => {
    const ok = file.mimetype.startsWith("image/") || file.mimetype.startsWith("audio/");
    cb(ok ? null : new Error("Only image and audio files are allowed."), ok);
  }
});

const readLetters = () => JSON.parse(fs.readFileSync(DB, "utf8"));
const saveLetters = (items) => fs.writeFileSync(DB, JSON.stringify(items, null, 2));

app.post("/api/letters", upload.fields([{ name: "photo", maxCount: 1 }, { name: "music", maxCount: 1 }]), async (req, res) => {
  try {
    const { sender, recipient, message, password, unlockAt } = req.body;
    if (!sender || !recipient || !message || !password || !unlockAt) {
      return res.status(400).json({ error: "Please complete all required fields." });
    }
    if (new Date(unlockAt).getTime() <= Date.now()) {
      return res.status(400).json({ error: "Choose a future opening date and time." });
    }
    if (password.length < 6) return res.status(400).json({ error: "Use a password of at least 6 characters." });

    const id = crypto.randomUUID();
    const files = req.files || {};
    const letter = {
      id, sender, recipient, message, unlockAt: new Date(unlockAt).toISOString(),
      passwordHash: await bcrypt.hash(password, 12),
      photo: files.photo?.[0]?.filename || null,
      music: files.music?.[0]?.filename || null
    };
    const letters = readLetters();
    letters.push(letter);
    saveLetters(letters);
    res.json({ id, link: `${req.protocol}://${req.get("host")}/letter/${id}` });
  } catch {
    res.status(500).json({ error: "Could not create the letter." });
  }
});

app.get("/letter/:id", (_, res) => res.sendFile(path.join(__dirname, "public", "index.html")));

app.post("/api/letters/:id/open", async (req, res) => {
  const letter = readLetters().find(x => x.id === req.params.id);
  if (!letter) return res.status(404).json({ error: "This letter was not found." });
  if (!(await bcrypt.compare(String(req.body.password || ""), letter.passwordHash))) {
    return res.status(401).json({ error: "That password is not correct." });
  }
  if (Date.now() < new Date(letter.unlockAt).getTime()) {
    return res.status(403).json({ error: "This letter is still sealed.", unlockAt: letter.unlockAt });
  }
  const token = crypto.randomBytes(24).toString("hex");
  global.accessTokens ||= new Map();
  global.accessTokens.set(token, { id: letter.id, expires: Date.now() + 10 * 60 * 1000 });
  res.json({
    sender: letter.sender, recipient: letter.recipient, message: letter.message,
    photo: letter.photo ? `/api/media/${letter.id}/photo?token=${token}` : null,
    music: letter.music ? `/api/media/${letter.id}/music?token=${token}` : null
  });
});

app.get("/api/media/:id/:kind", (req, res) => {
  const token = global.accessTokens?.get(req.query.token);
  if (!token || token.id !== req.params.id || token.expires < Date.now()) return res.sendStatus(403);
  const letter = readLetters().find(x => x.id === req.params.id);
  const filename = letter && letter[req.params.kind];
  if (!filename || !["photo", "music"].includes(req.params.kind)) return res.sendStatus(404);
  res.sendFile(path.join(UPLOADS, filename));
});

app.listen(PORT, () => console.log(`Love by Glam running on port ${PORT}`));
