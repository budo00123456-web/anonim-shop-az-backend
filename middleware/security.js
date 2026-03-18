const rateLimit = require('express-rate-limit');
const helmet = require('helmet');
const xss = require('xss');

// ============================================
// HELMET - Security Headers
// ============================================
const helmetConfig = helmet({
  contentSecurityPolicy: {
    directives: {
      defaultSrc: ["'self'"],
      scriptSrc: ["'self'"],
      styleSrc: ["'self'", "'unsafe-inline'", "https://fonts.googleapis.com"],
      fontSrc: ["'self'", "https://fonts.gstatic.com"],
      imgSrc: ["'self'", "data:", "blob:"],
      connectSrc: ["'self'", "wss:"],
      frameSrc: ["'none'"],
      objectSrc: ["'none'"],
      upgradeInsecureRequests: [],
    },
  },
  crossOriginEmbedderPolicy: true,
  crossOriginOpenerPolicy: true,
  crossOriginResourcePolicy: { policy: "same-origin" },
  dnsPrefetchControl: { allow: false },
  frameguard: { action: 'deny' },
  hidePoweredBy: true,
  hsts: { maxAge: 31536000, includeSubDomains: true, preload: true },
  ieNoOpen: true,
  noSniff: true,
  referrerPolicy: { policy: 'strict-origin-when-cross-origin' },
  xssFilter: true,
});

// ============================================
// RATE LIMITERS
// ============================================
const generalLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 100,
  standardHeaders: true,
  legacyHeaders: false,
  message: { error: 'Too many requests. Please try again later.' },
  skip: (req) => req.ip === '127.0.0.1',
});

const authLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 10,
  standardHeaders: true,
  legacyHeaders: false,
  message: { error: 'Too many login attempts. Please try again in 15 minutes.' },
  keyGenerator: (req) => req.ip + ':auth',
});

const messageLimiter = rateLimit({
  windowMs: 1 * 60 * 1000,
  max: 30,
  message: { error: 'Message rate limit exceeded.' },
});

const uploadLimiter = rateLimit({
  windowMs: 60 * 60 * 1000,
  max: 20,
  message: { error: 'Upload limit exceeded. Try again in an hour.' },
});

// ============================================
// XSS SANITIZER
// ============================================
const xssOptions = {
  whiteList: {},
  stripIgnoreTag: true,
  stripIgnoreTagBody: ['script', 'style'],
};

const sanitizeInput = (data) => {
  if (typeof data === 'string') {
    return xss(data.trim(), xssOptions);
  }
  if (typeof data === 'object' && data !== null) {
    const sanitized = {};
    for (const key in data) {
      if (Object.prototype.hasOwnProperty.call(data, key)) {
        sanitized[key] = sanitizeInput(data[key]);
      }
    }
    return sanitized;
  }
  return data;
};

const xssMiddleware = (req, res, next) => {
  if (req.body) req.body = sanitizeInput(req.body);
  if (req.query) req.query = sanitizeInput(req.query);
  if (req.params) req.params = sanitizeInput(req.params);
  next();
};

// ============================================
// SQL INJECTION PATTERN DETECTOR
// (Extra layer - main protection is parameterized queries)
// ============================================
const sqlPatterns = [
  /(\b(SELECT|INSERT|UPDATE|DELETE|DROP|CREATE|ALTER|EXEC|UNION|SCRIPT)\b)/gi,
  /(--|\/\*|\*\/|xp_|WAITFOR|BENCHMARK|SLEEP)/gi,
  /('|(\\')|(;)|(\\;))/g,
];

const sqlInjectionDetector = (req, res, next) => {
  const checkValue = (val) => {
    if (typeof val !== 'string') return false;
    return sqlPatterns.some(pattern => pattern.test(val));
  };

  const checkObject = (obj) => {
    if (!obj) return false;
    return Object.values(obj).some(v => 
      typeof v === 'string' ? checkValue(v) : 
      typeof v === 'object' ? checkObject(v) : false
    );
  };

  // Allow normal queries but log suspicious ones
  if (checkObject(req.body) || checkObject(req.query)) {
    console.warn(`⚠️  Suspicious SQL pattern detected from IP: ${req.ip} | Path: ${req.path}`);
    // Don't block legitimate searches but sanitize heavily
  }

  next();
};

// ============================================
// NO-CACHE for sensitive routes
// ============================================
const noCache = (req, res, next) => {
  res.setHeader('Cache-Control', 'no-store, no-cache, must-revalidate, proxy-revalidate');
  res.setHeader('Pragma', 'no-cache');
  res.setHeader('Expires', '0');
  next();
};

module.exports = {
  helmetConfig,
  generalLimiter,
  authLimiter,
  messageLimiter,
  uploadLimiter,
  xssMiddleware,
  sqlInjectionDetector,
  noCache,
};
