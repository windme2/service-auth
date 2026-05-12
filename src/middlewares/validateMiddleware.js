exports.validate = (schema) => (req, res, next) => {
  try {
    // ใช้ Zod ตรวจสอบ req.body
    schema.parse(req.body);
    next(); // ถ้าผ่าน ให้ไปต่อ
  } catch (error) {
    // ถ้าไม่ผ่าน ส่ง Error กลับไปเลย
    // จัดรูปแบบ Error ให้อ่านง่ายขึ้น
    const errorMessages = error.errors.map(err => err.message).join(', ');
    res.status(400).json({ error: errorMessages });
  }
};