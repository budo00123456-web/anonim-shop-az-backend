const express = require('express');
const router = express.Router();
const { body, param, validationResult } = require('express-validator');
const { query } = require('../config/database');
const { authenticate } = require('../middleware/auth');
const { upload, processMessageImage } = require('../middleware/upload');
const { messageLimiter, uploadLimiter } = require('../middleware/security');

// ============================================
// GET conversations list
// GET /api/messages/conversations
// ============================================
router.get('/conversations', authenticate, async (req, res) => {
  try {
    const result = await query(
      `SELECT
          c.id,
          CASE WHEN c.user1_id = $1 THEN u2.id ELSE u1.id END as partner_id,
          CASE WHEN c.user1_id = $1 THEN u2.username ELSE u1.username END as partner_username,
          CASE WHEN c.user1_id = $1 THEN u2.avatar_url ELSE u1.avatar_url END as partner_avatar,
          CASE WHEN c.user1_id = $1 THEN 
            CASE WHEN u2.last_seen > NOW() - INTERVAL '5 minutes' THEN true ELSE false END
          ELSE 
            CASE WHEN u1.last_seen > NOW() - INTERVAL '5 minutes' THEN true ELSE false END
          END as partner_online,
          m.content as last_message,
          m.message_type as last_message_type,
          m.sender_id as last_sender_id,
          m.created_at as last_message_time,
          m.is_read,
          (SELECT COUNT(*) FROM messages 
           WHERE receiver_id = $1 
           AND sender_id = CASE WHEN c.user1_id = $1 THEN c.user2_id ELSE c.user1_id END
           AND is_read = FALSE) as unread_count
       FROM conversations c
       JOIN users u1 ON u1.id = c.user1_id
       JOIN users u2 ON u2.id = c.user2_id
       LEFT JOIN messages m ON m.id = c.last_message_id
       WHERE (c.user1_id = $1 OR c.user2_id = $1)
         AND u1.is_banned = FALSE AND u2.is_banned = FALSE
       ORDER BY c.last_activity DESC
       LIMIT 50`,
      [req.user.id]
    );

    res.json({ conversations: result.rows });
  } catch (error) {
    console.error('Get conversations error:', error);
    res.status(500).json({ error: 'Failed to get conversations.' });
  }
});

// ============================================
// GET messages with a user
// GET /api/messages/:username
// ============================================
router.get('/:username', authenticate, async (req, res) => {
  const username = req.params.username.replace(/[^a-zA-Z0-9_]/g, '').substring(0, 32);
  const page = Math.max(1, parseInt(req.query.page) || 1);
  const limit = 30;
  const offset = (page - 1) * limit;

  try {
    const partnerResult = await query(
      'SELECT id, username, avatar_url FROM users WHERE LOWER(username) = LOWER($1) AND is_banned = FALSE',
      [username]
    );

    if (partnerResult.rows.length === 0) return res.status(404).json({ error: 'User not found.' });

    const partner = partnerResult.rows[0];

    if (partner.id === req.user.id) return res.status(400).json({ error: 'Cannot message yourself.' });

    const result = await query(
      `SELECT id, sender_id, receiver_id, content, image_url, message_type, is_read, created_at
       FROM messages
       WHERE ((sender_id = $1 AND receiver_id = $2 AND is_deleted_sender = FALSE)
           OR (sender_id = $2 AND receiver_id = $1 AND is_deleted_receiver = FALSE))
       ORDER BY created_at DESC
       LIMIT $3 OFFSET $4`,
      [req.user.id, partner.id, limit, offset]
    );

    // Mark received messages as read
    query(
      `UPDATE messages SET is_read = TRUE
       WHERE sender_id = $1 AND receiver_id = $2 AND is_read = FALSE`,
      [partner.id, req.user.id]
    ).catch(() => {});

    res.json({
      messages: result.rows.reverse(),
      partner,
      hasMore: result.rows.length === limit,
      page,
    });
  } catch (error) {
    console.error('Get messages error:', error);
    res.status(500).json({ error: 'Failed to get messages.' });
  }
});

// ============================================
// SEND text message
// POST /api/messages/:username
// ============================================
router.post('/:username',
  authenticate,
  messageLimiter,
  [
    body('content')
      .optional()
      .isLength({ min: 1, max: 2000 })
      .withMessage('Message must be 1-2000 characters.'),
  ],
  async (req, res) => {
    const errors = validationResult(req);
    if (!errors.isEmpty()) return res.status(400).json({ error: errors.array()[0].msg });

    const username = req.params.username.replace(/[^a-zA-Z0-9_]/g, '').substring(0, 32);
    const { content } = req.body;

    if (!content || !content.trim()) {
      return res.status(400).json({ error: 'Message content required.' });
    }

    try {
      const partnerResult = await query(
        'SELECT id FROM users WHERE LOWER(username) = LOWER($1) AND is_banned = FALSE',
        [username]
      );

      if (partnerResult.rows.length === 0) return res.status(404).json({ error: 'User not found.' });

      const partnerId = partnerResult.rows[0].id;
      if (partnerId === req.user.id) return res.status(400).json({ error: 'Cannot message yourself.' });

      // Insert message
      const msgResult = await query(
        `INSERT INTO messages (sender_id, receiver_id, content, message_type)
         VALUES ($1, $2, $3, 'text')
         RETURNING id, sender_id, receiver_id, content, message_type, is_read, created_at`,
        [req.user.id, partnerId, content.trim()]
      );

      const message = msgResult.rows[0];

      // Update or create conversation
      await query('SELECT get_or_create_conversation($1, $2)', [req.user.id, partnerId]);
      await query(
        `UPDATE conversations SET last_message_id = $1, last_activity = NOW()
         WHERE (user1_id = $2 AND user2_id = $3) OR (user1_id = $3 AND user2_id = $2)`,
        [message.id, req.user.id, partnerId]
      );

      res.status(201).json({ message });
    } catch (error) {
      console.error('Send message error:', error);
      res.status(500).json({ error: 'Failed to send message.' });
    }
  }
);

// ============================================
// SEND image message
// POST /api/messages/:username/image
// ============================================
router.post('/:username/image',
  authenticate,
  uploadLimiter,
  upload.single('image'),
  async (req, res) => {
    if (!req.file) return res.status(400).json({ error: 'No image provided.' });

    const username = req.params.username.replace(/[^a-zA-Z0-9_]/g, '').substring(0, 32);

    try {
      const partnerResult = await query(
        'SELECT id FROM users WHERE LOWER(username) = LOWER($1) AND is_banned = FALSE',
        [username]
      );

      if (partnerResult.rows.length === 0) return res.status(404).json({ error: 'User not found.' });

      const partnerId = partnerResult.rows[0].id;
      if (partnerId === req.user.id) return res.status(400).json({ error: 'Cannot message yourself.' });

      const imageUrl = await processMessageImage(req.file.buffer);

      const msgResult = await query(
        `INSERT INTO messages (sender_id, receiver_id, content, image_url, message_type)
         VALUES ($1, $2, $3, $4, 'image')
         RETURNING id, sender_id, receiver_id, content, image_url, message_type, is_read, created_at`,
        [req.user.id, partnerId, req.body.caption || null, imageUrl]
      );

      const message = msgResult.rows[0];

      await query('SELECT get_or_create_conversation($1, $2)', [req.user.id, partnerId]);
      await query(
        `UPDATE conversations SET last_message_id = $1, last_activity = NOW()
         WHERE (user1_id = $2 AND user2_id = $3) OR (user1_id = $3 AND user2_id = $2)`,
        [message.id, req.user.id, partnerId]
      );

      res.status(201).json({ message });
    } catch (error) {
      console.error('Send image error:', error);
      res.status(500).json({ error: 'Failed to send image.' });
    }
  }
);

// ============================================
// DELETE message (for self)
// DELETE /api/messages/message/:id
// ============================================
router.delete('/message/:id',
  authenticate,
  [param('id').isUUID()],
  async (req, res) => {
    try {
      const result = await query(
        'SELECT sender_id, receiver_id FROM messages WHERE id = $1',
        [req.params.id]
      );

      if (result.rows.length === 0) return res.status(404).json({ error: 'Message not found.' });

      const msg = result.rows[0];

      if (msg.sender_id === req.user.id) {
        await query('UPDATE messages SET is_deleted_sender = TRUE WHERE id = $1', [req.params.id]);
      } else if (msg.receiver_id === req.user.id) {
        await query('UPDATE messages SET is_deleted_receiver = TRUE WHERE id = $1', [req.params.id]);
      } else {
        return res.status(403).json({ error: 'Not authorized.' });
      }

      res.json({ message: 'Message deleted.' });
    } catch (error) {
      res.status(500).json({ error: 'Failed to delete message.' });
    }
  }
);

// ============================================
// GET unread count
// GET /api/messages/unread/count
// ============================================
router.get('/unread/count', authenticate, async (req, res) => {
  try {
    const result = await query(
      'SELECT COUNT(*) as count FROM messages WHERE receiver_id = $1 AND is_read = FALSE',
      [req.user.id]
    );
    res.json({ count: parseInt(result.rows[0].count) });
  } catch (error) {
    res.status(500).json({ error: 'Failed to get unread count.' });
  }
});

module.exports = router;
