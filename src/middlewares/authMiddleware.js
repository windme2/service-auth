const jwt = require('jsonwebtoken');

exports.verifyToken = (req, res, next) => {
  const authHeader = req.headers['authorization'];
  // Token จะมาในรูปแบบ "Bearer <token>" เราต้องตัดคำว่า Bearer ออก
  const token = authHeader && authHeader.split(' ')[1];

  if (!token) {
    return res.status(401).json({ error: "Access denied. No token provided." });
  }

  jwt.verify(token, process.env.JWT_ACCESS_SECRET, (err, user) => {
    if (err) {
      return res.status(403).json({ error: "Invalid or expired token." });
    }
    req.user = user; // แปะข้อมูล user ไว้ใน request เพื่อให้ Controller เอาไปใช้ต่อ
    next();
  });
};