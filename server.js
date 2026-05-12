require('dotenv').config();
const express = require('express');
const cors = require('cors');
const cookieParser = require('cookie-parser');
const helmet = require('helmet');
const authRoutes = require('./src/routes/authRoutes');
const { verifyToken } = require('./src/middlewares/authMiddleware');

const app = express();
const PORT = process.env.PORT || 5000;

// Security Middlewares
app.use(helmet());
app.use(cors({
  origin: 'http://localhost:3000', // อนุญาตให้ Frontend ยิงมาหา
  credentials: true // อนุญาตให้รับ-ส่ง Cookie
}));
app.use(express.json());
app.use(cookieParser());

// Routes
app.use('/api/auth', authRoutes);

// ตัวอย่าง Route ที่ต้องล็อกอิน (Protected Route)
app.get('/api/me', verifyToken, (req, res) => {
  res.json({ 
    message: "เข้าถึงข้อมูลได้แล้ว!", 
    user: req.user 
  });
});

app.listen(PORT, () => {
  console.log(`Server is running on port ${PORT} 🚀`);
});