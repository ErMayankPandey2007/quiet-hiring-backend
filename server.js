require("dotenv").config();
const express = require("express");
const cors = require("cors");
const fs = require("fs");
const path = require("path");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");
const multer = require("multer");
const mongoose = require("mongoose");

const app = express();
const PORT = process.env.PORT || 5000;
const JWT_SECRET = process.env.JWT_SECRET || "quiet-hiring-super-secret-key-2026";
const MONGO_URI =
  process.env.MONGO_URI ||
  "mongodb+srv://aayuptechnologies_db_user:t9a4mbgdpwlGUIzP@cluster0.xkwgx1b.mongodb.net/QuietHiring?appName=Cluster0";

app.use(
  cors({
    origin: [
      "https://quiethiring.tech",
      "https://www.quiethiring.tech",
      "https://quiet-hiring-panel.vercel.app",
      "http://localhost:3000",
      "http://localhost:5173",
    ],
    credentials: true,
  })
);
app.use(express.json({ limit: "10mb" }));

// Ensure uploads directory exists
const uploadsDir = path.join(__dirname, "uploads");
if (!fs.existsSync(uploadsDir)) fs.mkdirSync(uploadsDir, { recursive: true });
app.use("/uploads", express.static(uploadsDir));

// --- MONGOOSE SCHEMAS ---
const adminSchema = new mongoose.Schema({
  name: { type: String, default: "Quiet Hiring Admin" },
  email: { type: String, required: true, unique: true },
  passwordHash: { type: String, required: true },
});

const settingSchema = new mongoose.Schema({
  marqueeEnabled: { type: Boolean, default: true },
  marqueeText: {
    type: String,
    default:
      "100% Free Candidate Job Assistance • Zero Placement Fee • Join Our Official WhatsApp Channel for Daily Job Updates!",
  },
  modalImageUrl: { type: String, default: "" },
  modalMode: { type: String, default: "form" },
  modalAspect: { type: String, default: "horizontal" },
  modalBadge: { type: String, default: "100% Free Job Assistance" },
  modalTitle: { type: String, default: "Looking for Your Next Job?" },
  modalSubtitle: {
    type: String,
    default: "Quick enquiry bhejein ya hamara WhatsApp Channel join karein — ₹0 Placement Fee.",
  },
});

const enquirySchema = new mongoose.Schema(
  {
    name: { type: String, required: true },
    phone: { type: String, required: true },
    role: { type: String, default: "Not specified" },
    status: { type: String, default: "New" },
  },
  { timestamps: true }
);

const Admin = mongoose.model("Admin", adminSchema);
const Setting = mongoose.model("Setting", settingSchema);
const Enquiry = mongoose.model("Enquiry", enquirySchema);

async function seedDefaults() {
  const adminExists = await Admin.findOne({ email: "admin@quithiring.com" });
  if (!adminExists) {
    await Admin.create({
      name: "Quiet Hiring Admin",
      email: "admin@quithiring.com",
      passwordHash: bcrypt.hashSync("admin123", 10),
    });
  }
  const settingExists = await Setting.findOne();
  if (!settingExists) {
    await Setting.create({});
  }
}

mongoose
  .connect(MONGO_URI)
  .then(async () => {
    console.log("Connected to MongoDB Atlas (QuietHiring)");
    await seedDefaults();
  })
  .catch((err) => {
    console.error("MongoDB connection error:", err.message);
  });

// Multer memory storage for Base64 image uploads
const upload = multer({
  storage: multer.memoryStorage(),
  limits: { fileSize: 5 * 1024 * 1024 },
});

// Auth Middleware
function authMiddleware(req, res, next) {
  const authHeader = req.headers.authorization;
  if (!authHeader || !authHeader.startsWith("Bearer ")) {
    return res.status(401).json({ error: "Unauthorized" });
  }
  const token = authHeader.split(" ")[1];
  try {
    const decoded = jwt.verify(token, JWT_SECRET);
    req.admin = decoded;
    next();
  } catch {
    return res.status(401).json({ error: "Invalid or expired token" });
  }
}

// --- PUBLIC ROUTES ---

app.get("/api/settings", async (_req, res) => {
  const setting = (await Setting.findOne()) || (await Setting.create({}));
  res.json(setting);
});

app.post("/api/enquiries", async (req, res) => {
  const { name, phone, role } = req.body;
  if (!name || !phone) {
    return res.status(400).json({ error: "Name and phone are required." });
  }
  const enquiry = await Enquiry.create({
    name: String(name).trim(),
    phone: String(phone).trim(),
    role: role ? String(role).trim() : "Not specified",
    status: "New",
  });
  res.status(201).json({
    message: "Enquiry saved",
    enquiry: { ...enquiry.toObject(), id: enquiry._id.toString() },
  });
});

// --- ADMIN AUTH ROUTES ---

app.post("/api/auth/login", async (req, res) => {
  const { email, password } = req.body;
  const admin = await Admin.findOne({ email });
  if (!admin || !bcrypt.compareSync(password || "", admin.passwordHash)) {
    return res.status(401).json({ error: "Invalid email or password" });
  }
  const token = jwt.sign({ id: admin._id, email: admin.email }, JWT_SECRET, {
    expiresIn: "7d",
  });
  res.json({
    token,
    admin: { name: admin.name, email: admin.email },
  });
});

app.get("/api/auth/me", authMiddleware, async (req, res) => {
  const admin = await Admin.findById(req.admin.id).select("-passwordHash");
  if (!admin) return res.status(404).json({ error: "Admin not found" });
  res.json({ name: admin.name, email: admin.email });
});

app.put("/api/auth/profile", authMiddleware, async (req, res) => {
  const { name, email } = req.body;
  const admin = await Admin.findById(req.admin.id);
  if (!admin) return res.status(404).json({ error: "Admin not found" });
  if (name) admin.name = String(name).trim();
  if (email) admin.email = String(email).trim();
  await admin.save();
  res.json({
    message: "Profile updated",
    admin: { name: admin.name, email: admin.email },
  });
});

app.put("/api/auth/change-password", authMiddleware, async (req, res) => {
  const { currentPassword, newPassword } = req.body;
  const admin = await Admin.findById(req.admin.id);
  if (!admin || !bcrypt.compareSync(currentPassword || "", admin.passwordHash)) {
    return res.status(400).json({ error: "Current password is incorrect" });
  }
  if (!newPassword || newPassword.length < 6) {
    return res
      .status(400)
      .json({ error: "New password must be at least 6 characters" });
  }
  admin.passwordHash = bcrypt.hashSync(newPassword, 10);
  await admin.save();
  res.json({ message: "Password changed successfully" });
});

// --- PROTECTED ADMIN ROUTES ---

app.get("/api/enquiries", authMiddleware, async (_req, res) => {
  const list = await Enquiry.find().sort({ createdAt: -1 });
  res.json(list.map((e) => ({ ...e.toObject(), id: e._id.toString() })));
});

app.patch("/api/enquiries/:id", authMiddleware, async (req, res) => {
  const { id } = req.params;
  const { status } = req.body;
  const updated = await Enquiry.findByIdAndUpdate(
    id,
    { status: status || "Contacted" },
    { new: true }
  );
  if (!updated) return res.status(404).json({ error: "Enquiry not found" });
  res.json({ ...updated.toObject(), id: updated._id.toString() });
});

app.delete("/api/enquiries/:id", authMiddleware, async (req, res) => {
  await Enquiry.findByIdAndDelete(req.params.id);
  res.json({ message: "Deleted" });
});

app.put("/api/settings", authMiddleware, async (req, res) => {
  const {
    marqueeEnabled,
    marqueeText,
    modalImageUrl,
    modalMode,
    modalAspect,
    modalBadge,
    modalTitle,
    modalSubtitle,
  } = req.body;
  let setting = await Setting.findOne();
  if (!setting) setting = new Setting();
  if (typeof marqueeEnabled === "boolean") setting.marqueeEnabled = marqueeEnabled;
  if (typeof marqueeText === "string") setting.marqueeText = marqueeText;
  if (typeof modalImageUrl === "string") setting.modalImageUrl = modalImageUrl;
  if (modalMode === "form" || modalMode === "banner") setting.modalMode = modalMode;
  if (modalAspect === "horizontal" || modalAspect === "vertical") setting.modalAspect = modalAspect;
  if (typeof modalBadge === "string") setting.modalBadge = modalBadge;
  if (typeof modalTitle === "string") setting.modalTitle = modalTitle;
  if (typeof modalSubtitle === "string") setting.modalSubtitle = modalSubtitle;
  await setting.save();
  res.json(setting);
});

app.post(
  "/api/upload-modal-image",
  authMiddleware,
  upload.single("image"),
  async (req, res) => {
    if (!req.file) {
      return res.status(400).json({ error: "No image file uploaded" });
    }
    const base64 = req.file.buffer.toString("base64");
    const imageUrl = `data:${req.file.mimetype};base64,${base64}`;
    let setting = await Setting.findOne();
    if (!setting) setting = new Setting();
    setting.modalImageUrl = imageUrl;
    await setting.save();
    res.json({ imageUrl });
  }
);

app.listen(PORT, () => {
  console.log(`Quiet Hiring Backend running on http://localhost:${PORT}`);
});
