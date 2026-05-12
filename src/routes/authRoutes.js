const express = require('express');
const router = express.Router();
const { register, login, refreshToken, logout } = require('../controllers/authController');
const { validate } = require('../middlewares/validateMiddleware');
const { registerSchema, loginSchema } = require('../schemas/authSchema');

// กำหนดเส้นทางและเสียบ Middleware
router.post('/register', validate(registerSchema), register);
router.post('/login', validate(loginSchema), login);
router.post('/refresh-token', refreshToken);
router.post('/logout', logout);

module.exports = router;