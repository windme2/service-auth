const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const { PrismaClient } = require('@prisma/client');
const { generateTokens } = require('../utils/jwt');

const prisma = new PrismaClient();

// 1. Register (สมัครสมาชิก)
exports.register = async (req, res) => {
  try {
    const { email, password, name } = req.body;

    // เช็คว่ามีอีเมลนี้หรือยัง
    const existingUser = await prisma.user.findUnique({ where: { email } });
    if (existingUser) {
      return res.status(400).json({ error: "Email already exists" });
    }

    // เข้ารหัสพาสเวิร์ด
    const hashedPassword = await bcrypt.hash(password, 10);

    // บันทึกลงฐานข้อมูล
    const newUser = await prisma.user.create({
      data: {
        email,
        password: hashedPassword,
        name,
      },
    });

    res.status(201).json({ message: "User registered successfully", userId: newUser.id });
  } catch (error) {
    console.error(error);
    res.status(500).json({ error: "Internal server error" });
  }
};

// 2. Login (เข้าสู่ระบบ)
exports.login = async (req, res) => {
  try {
    const { email, password } = req.body;

    // หา User
    const user = await prisma.user.findUnique({ where: { email } });
    if (!user) {
      return res.status(401).json({ error: "Invalid email or password" });
    }

    // เช็คพาสเวิร์ด
    const isPasswordValid = await bcrypt.compare(password, user.password);
    if (!isPasswordValid) {
      return res.status(401).json({ error: "Invalid email or password" });
    }

    // สร้าง Token
    const { accessToken, refreshToken } = generateTokens(user);

    // เก็บ Refresh Token ลงฐานข้อมูล
    await prisma.user.update({
      where: { id: user.id },
      data: { refreshToken },
    });

    // ส่ง Refresh Token ไปทาง Cookie (HttpOnly)
    res.cookie('refreshToken', refreshToken, {
      httpOnly: true, // JavaScript เข้าถึงไม่ได้ (ป้องกัน XSS)
      secure: process.env.NODE_ENV === 'production', // ใช้ true เมื่อเป็น HTTPS
      sameSite: 'strict', // ป้องกัน CSRF
      maxAge: 7 * 24 * 60 * 60 * 1000, // 7 วัน
    });

    // ส่ง Access Token กลับไปให้ Client
    res.json({
      accessToken,
      user: { id: user.id, email: user.email, name: user.name, role: user.role },
    });
  } catch (error) {
    console.error(error);
    res.status(500).json({ error: "Internal server error" });
  }
};

// 3. Refresh Token (ขอ Access Token ใหม่)
exports.refreshToken = async (req, res) => {
  try {
    const cookies = req.cookies;
    if (!cookies?.refreshToken) {
      return res.status(401).json({ error: "No refresh token provided" });
    }

    const refreshToken = cookies.refreshToken;

    // ตรวจสอบ Token ว่าถูกต้องไหม
    const payload = jwt.verify(refreshToken, process.env.JWT_REFRESH_SECRET);

    // หา User ที่มี Refresh Token นี้ใน DB
    const user = await prisma.user.findFirst({
      where: { id: payload.id, refreshToken },
    });

    if (!user) {
      return res.status(403).json({ error: "Invalid refresh token" });
    }

    // สร้าง Token คู่ใหม่ (Rotate Token)
    const newTokens = generateTokens(user);

    // อัปเดต Refresh Token ใหม่ลง DB
    await prisma.user.update({
      where: { id: user.id },
      data: { refreshToken: newTokens.refreshToken },
    });

    // ส่ง Cookie ใหม่
    res.cookie('refreshToken', newTokens.refreshToken, {
      httpOnly: true,
      secure: process.env.NODE_ENV === 'production',
      sameSite: 'strict',
      maxAge: 7 * 24 * 60 * 60 * 1000,
    });

    // ส่ง Access Token ใหม่
    res.json({ accessToken: newTokens.accessToken });

  } catch (error) {
    console.error(error);
    if (error.name === 'JsonWebTokenError') {
        return res.status(403).json({ error: "Invalid refresh token" });
    }
    res.status(500).json({ error: "Internal server error" });
  }
};

// 4. Logout (ออกจากระบบ)
exports.logout = async (req, res) => {
  try {
    const cookies = req.cookies;
    if (!cookies?.refreshToken) {
        // ไม่มีคุกกี้ก็จบเลย ถือว่าออกแล้ว
        return res.status(204).send(); 
    }

    const refreshToken = cookies.refreshToken;
    
    // หา user เจ้าของ token เพื่อลบ token ออกจาก db
    const user = await prisma.user.findFirst({ where: { refreshToken } });
    if (user) {
      await prisma.user.update({
        where: { id: user.id },
        data: { refreshToken: null }, // ลบออก
      });
    }

    // ลบ Cookie
    res.clearCookie('refreshToken', {
      httpOnly: true,
      secure: process.env.NODE_ENV === 'production',
      sameSite: 'strict',
    });

    res.json({ message: "Logged out successfully" });
  } catch (error) {
    console.error(error);
    res.status(500).json({ error: "Internal server error" });
  }
};