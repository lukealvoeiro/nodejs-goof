const express = require('express');

module.exports = function usersRouter(pool) {
  const router = express.Router();
  router.use((req, res, next) => pool ? next() : res.sendStatus(503));

  router.get('/', async (req, res, next) => {
    try {
      const [users] = await pool.execute('SELECT id, name, address, role FROM users WHERE id = ?', [1]);
      res.json(users);
    } catch (err) {
      next(err);
    }
  });

  router.post('/', async (req, res, next) => {
    const { name, address, role } = req.body || {};
    if (![name, address].every((value) => typeof value === 'string' && value.length <= 255) ||
        !['user', 'admin'].includes(role)) return res.sendStatus(400);
    try {
      await pool.execute('INSERT INTO users (name, address, role) VALUES (?, ?, ?)', [name, address, role]);
      res.sendStatus(200);
    } catch (err) {
      next(err);
    }
  });

  return router;
};
