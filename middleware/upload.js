const multer = require('multer');
const sharp = require('sharp');
const path = require('path');
const fs = require('fs');
const { v4: uuidv4 } = require('uuid');

const ALLOWED_MIME_TYPES = ['image/jpeg', 'image/png', 'image/webp', 'image/gif'];
const MAX_SIZE = parseInt(process.env.MAX_FILE_SIZE) || 5 * 1024 * 1024; // 5MB

// Ensure upload dirs exist
const uploadDirs = ['./uploads/avatars', './uploads/posts', './uploads/messages'];
uploadDirs.forEach(dir => {
  if (!fs.existsSync(dir)) fs.mkdirSync(dir, { recursive: true });
});

// Memory storage - process before saving
const storage = multer.memoryStorage();

const fileFilter = (req, file, cb) => {
  if (!ALLOWED_MIME_TYPES.includes(file.mimetype)) {
    return cb(new Error('Only JPEG, PNG, WebP, GIF images are allowed.'), false);
  }
  cb(null, true);
};

const upload = multer({
  storage,
  fileFilter,
  limits: {
    fileSize: MAX_SIZE,
    files: 5,
  },
});

// Process and save avatar
const processAvatar = async (buffer, userId) => {
  const filename = `avatar_${userId}_${uuidv4()}.webp`;
  const filepath = path.join('./uploads/avatars', filename);

  await sharp(buffer)
    .resize(200, 200, { fit: 'cover', position: 'center' })
    .webp({ quality: 85 })
    .toFile(filepath);

  return `/uploads/avatars/${filename}`;
};

// Process post images
const processPostImage = async (buffer) => {
  const filename = `post_${uuidv4()}.webp`;
  const filepath = path.join('./uploads/posts', filename);

  await sharp(buffer)
    .resize(800, 800, { fit: 'inside', withoutEnlargement: true })
    .webp({ quality: 80 })
    .toFile(filepath);

  return `/uploads/posts/${filename}`;
};

// Process message images
const processMessageImage = async (buffer) => {
  const filename = `msg_${uuidv4()}.webp`;
  const filepath = path.join('./uploads/messages', filename);

  await sharp(buffer)
    .resize(600, 600, { fit: 'inside', withoutEnlargement: true })
    .webp({ quality: 75 })
    .toFile(filepath);

  return `/uploads/messages/${filename}`;
};

// Delete old file
const deleteFile = (filePath) => {
  if (!filePath) return;
  const fullPath = '.' + filePath;
  if (fs.existsSync(fullPath)) {
    fs.unlink(fullPath, (err) => {
      if (err) console.error('File delete error:', err);
    });
  }
};

module.exports = { upload, processAvatar, processPostImage, processMessageImage, deleteFile };
