const express = require("express");
const multer = require("multer");
const path = require("path");
const fs = require("fs");
const { randomBytes, randomInt } = require("crypto");

const app = express();
const port = process.env.PORT || 3000;
const lockers = new Map();
const reservations = new Map();
const expiryOptions = new Set([30, 60, 180]);
const uploadDirectory = path.join(__dirname, "uploads");
const reservationLifetime = 5 * 60 * 1000;
const maxEncryptedFileSize = 10 * 1024 * 1024 + 28;

if (!process.env.RECAPTCHA_SECRET_KEY) {
  const message = "RECAPTCHA_SECRET_KEY is not set.";
  if (process.env.NODE_ENV === "production") {
    console.error(`${message} PIN creation will fail closed.`);
  } else {
    console.warn(`${message} reCAPTCHA verification is disabled for local development.`);
  }
}

fs.mkdirSync(uploadDirectory, { recursive: true });

const upload = multer({
  storage: multer.diskStorage({
    destination: uploadDirectory,
    filename: (req, file, callback) => callback(null, randomBytes(16).toString("hex"))
  }),
  limits: {
    fileSize: maxEncryptedFileSize,
    files: 1
  }
});

app.use(express.json({ limit: "50kb" }));
const staticFiles = express.static(__dirname, { dotfiles: "ignore" });
const allowedStaticPaths = new Set(["/", "/index.html", "/ssuet-logo.png"]);

app.use((req, res, next) => {
  if ((req.method === "GET" || req.method === "HEAD") && allowedStaticPaths.has(req.path)) {
    return staticFiles(req, res, next);
  }
  return next();
});

app.get("/api/config", (req, res) => {
  const recaptchaEnabled = Boolean(process.env.RECAPTCHA_SECRET_KEY)
    || process.env.NODE_ENV === "production";
  return res.json({ recaptchaEnabled });
});

async function removeStoredFile(filePath) {
  if (!filePath) return;
  try {
    await fs.promises.unlink(filePath);
  } catch (error) {
    if (error.code !== "ENOENT") {
      console.error(`Unable to remove uploaded file ${filePath}:`, error);
    }
  }
}

function removeLocker(pin, entry) {
  if (lockers.get(pin) !== entry) return;
  lockers.delete(pin);
  clearTimeout(entry.timeout);
  void removeStoredFile(entry.filePath);
}

function removeReservation(pin, reservation) {
  if (reservations.get(pin) !== reservation) return;
  reservations.delete(pin);
  clearTimeout(reservation.timeout);
}

function findActiveReservation(pin) {
  const reservation = reservations.get(pin);
  if (reservation && reservation.expiresAt <= Date.now()) {
    removeReservation(pin, reservation);
    return null;
  }
  return reservation;
}

function findActiveLocker(pin) {
  const entry = lockers.get(pin);
  if (entry && entry.expiresAt <= Date.now()) {
    removeLocker(pin, entry);
    return null;
  }
  return entry;
}

function parseUpload(req, res, next) {
  if (!req.is("multipart/form-data")) return next();

  upload.single("file")(req, res, (error) => {
    if (!error) return next();

    const tooLarge = error instanceof multer.MulterError && error.code === "LIMIT_FILE_SIZE";
    return res.status(tooLarge ? 413 : 400).json({
      error: tooLarge ? "Files must be 10 MB or smaller." : error.message
    });
  });
}

async function verifyRecaptcha(token) {
  const secret = process.env.RECAPTCHA_SECRET_KEY;
  if (!secret) {
    return process.env.NODE_ENV === "production"
      ? { valid: false, unavailable: true }
      : { valid: true, unavailable: false };
  }
  if (typeof token !== "string" || !token) {
    return { valid: false, unavailable: false };
  }

  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), 5000);
  try {
    const response = await fetch("https://www.google.com/recaptcha/api/siteverify", {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({ secret, response: token }),
      signal: controller.signal
    });
    if (!response.ok) {
      throw new Error(`Google returned HTTP ${response.status}.`);
    }

    const result = await response.json();
    return { valid: result.success === true, unavailable: false };
  } catch (error) {
    console.error("reCAPTCHA verification request failed:", error);
    return { valid: false, unavailable: true };
  } finally {
    clearTimeout(timeout);
  }
}

app.post("/api/lock/reserve", async (req, res) => {
  const verification = await verifyRecaptcha(req.body && req.body.recaptchaToken);
  if (!verification.valid) {
    return res.status(verification.unavailable ? 503 : 400).json({
      error: verification.unavailable
        ? "reCAPTCHA verification is unavailable. Please try again later."
        : "Complete the reCAPTCHA check before generating a PIN."
    });
  }

  let pin;
  for (let attempt = 0; attempt < 100; attempt += 1) {
    const candidate = String(randomInt(0, 1000000)).padStart(6, "0");
    if (!lockers.has(candidate) && !reservations.has(candidate)) {
      pin = candidate;
      break;
    }
  }

  if (!pin) {
    return res.status(503).json({ error: "PINs are temporarily unavailable. Please try again." });
  }

  const reservation = {
    salt: randomBytes(16).toString("base64"),
    expiresAt: Date.now() + reservationLifetime,
    timeout: null
  };
  reservation.timeout = setTimeout(() => removeReservation(pin, reservation), reservationLifetime);
  reservations.set(pin, reservation);

  return res.status(201).json({ pin, salt: reservation.salt });
});

app.post("/api/lock", parseUpload, async (req, res) => {
  const { pin, code, fileMetadata, expiryMinutes } = req.body || {};
  const expiry = Number(expiryMinutes);

  if (typeof pin !== "string" || !/^\d{6}$/.test(pin)) {
    await removeStoredFile(req.file && req.file.path);
    return res.status(400).json({ error: "A valid reserved PIN is required." });
  }

  const reservation = findActiveReservation(pin);
  if (!reservation) {
    await removeStoredFile(req.file && req.file.path);
    return res.status(404).json({ error: "That PIN reservation expired. Please create a new PIN." });
  }

  if (typeof code !== "string" || !code || typeof fileMetadata !== "string" || !fileMetadata) {
    await removeStoredFile(req.file && req.file.path);
    return res.status(400).json({ error: "Paste code or attach a file before creating a PIN." });
  }

  if (!expiryOptions.has(expiry)) {
    await removeStoredFile(req.file && req.file.path);
    return res.status(400).json({ error: "Choose a valid expiry time." });
  }

  const entry = {
    code,
    fileMetadata,
    salt: reservation.salt,
    filePath: req.file ? req.file.path : null,
    expiresAt: Date.now() + expiry * 60 * 1000,
    timeout: null
  };
  entry.timeout = setTimeout(() => removeLocker(pin, entry), expiry * 60 * 1000);
  removeReservation(pin, reservation);
  lockers.set(pin, entry);

  return res.status(201).json({ pin, expiresAt: entry.expiresAt, hasFile: Boolean(entry.filePath) });
});

app.get("/api/lock/:pin", (req, res) => {
  if (!/^\d{6}$/.test(req.params.pin)) {
    return res.status(400).json({ error: "PINs must contain exactly 6 digits." });
  }

  const entry = findActiveLocker(req.params.pin);
  if (!entry) {
    return res.status(404).json({ error: "That PIN was not found or has expired." });
  }

  return res.json({
    code: entry.code,
    fileMetadata: entry.fileMetadata,
    salt: entry.salt,
    expiresAt: entry.expiresAt,
    hasFile: Boolean(entry.filePath)
  });
});

app.get("/api/lock/:pin/file", (req, res) => {
  if (!/^\d{6}$/.test(req.params.pin)) {
    return res.status(400).json({ error: "PINs must contain exactly 6 digits." });
  }

  const entry = findActiveLocker(req.params.pin);
  if (!entry) {
    return res.status(404).json({ error: "That PIN was not found or has expired." });
  }
  if (!entry.filePath) {
    return res.status(404).json({ error: "There is no file attached to this PIN." });
  }

  return res.download(entry.filePath, "encrypted.bin", (error) => {
    if (!error) return;
    if (res.headersSent) {
      console.error("File download failed after response started:", error);
      return;
    }
    console.error("File download failed:", error);
    res.status(500).json({ error: "Unable to download the attached file." });
  });
});

app.listen(port, () => {
  console.log(`SSUET Lab Locker is running at http://localhost:${port}`);
});
