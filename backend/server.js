const express = require("express");
const cors = require("cors");
const bcrypt = require("bcryptjs");
const speakeasy = require("speakeasy");
const QRCode = require("qrcode");

const app = express();
app.use(cors());
app.use(express.json());

let users = []; // Demo DB

// ---------------- REGISTER ----------------
app.post("/register", async (req, res) => {
  const { username, password } = req.body;

  const hashed = await bcrypt.hash(password, 10);

  const secret = speakeasy.generateSecret({
    length: 20,
    name: `2FA-Demo (${username})`
  });

  users.push({
    username,
    password: hashed,
    secret: secret.base32
  });

  const qr = await QRCode.toDataURL(secret.otpauth_url);

  res.json({
    message: "User registered",
    qr
  });
});

// ---------------- LOGIN ----------------
app.post("/login", async (req, res) => {
  const { username, password } = req.body;

  const user = users.find(u => u.username === username);
  if (!user) return res.status(401).json({ error: "User not found" });

  const valid = await bcrypt.compare(password, user.password);
  if (!valid) return res.status(401).json({ error: "Invalid password" });

  res.json({ message: "Password verified" });
});

// ---------------- VERIFY OTP ----------------
app.post("/verify-otp", (req, res) => {
  const { username, token } = req.body;

  const user = users.find(u => u.username === username);

  const verified = speakeasy.totp.verify({
    secret: user.secret,
    encoding: "base32",
    token,
    window: 1
  });

  if (!verified)
    return res.status(401).json({ error: "Invalid OTP" });

  res.json({ message: "2FA SUCCESS 🎉" });
});

app.listen(5000, () => {
  console.log("2FA Server running on http://localhost:5000");
});
