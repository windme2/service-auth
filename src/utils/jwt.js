const jwt = require('jsonwebtoken');

exports.generateTokens = (user) => {
  // 1. สร้าง Access Token (อายุสั้น 15 นาที)
  const accessToken = jwt.sign(
    { id: user.id, role: user.role },
    process.env.JWT_ACCESS_SECRET,
    { expiresIn: '15m' }
  );

  // 2. สร้าง Refresh Token (อายุยาว 7 วัน)
  const refreshToken = jwt.sign(
    { id: user.id },
    process.env.JWT_REFRESH_SECRET,
    { expiresIn: '7d' }
  );

  return { accessToken, refreshToken };
};