const { readFileSync } = require('node:fs');
const mysql = require('mysql2/promise');

async function connectMysql() {
  const pool = mysql.createPool({
    host: process.env.MYSQL_HOST || '127.0.0.1',
    port: Number(process.env.MYSQL_PORT || 3306),
    user: process.env.MYSQL_USER || 'goof',
    password: process.env.MYSQL_PASSWORD,
    database: process.env.MYSQL_DATABASE || 'acme',
    ssl: process.env.MYSQL_CA_FILE ? { ca: readFileSync(process.env.MYSQL_CA_FILE) } : undefined,
    connectTimeout: 5000,
    connectionLimit: 10,
    queueLimit: 100
  });

  try {
    await pool.query(`CREATE TABLE IF NOT EXISTS users (
      id INT NOT NULL AUTO_INCREMENT PRIMARY KEY,
      name VARCHAR(255) NOT NULL,
      address VARCHAR(255) NOT NULL,
      role VARCHAR(255) NOT NULL
    )`);
    return pool;
  } catch (err) {
    await pool.end();
    if (process.env.MYSQL_HOST) throw err;
    console.warn('MySQL unavailable. The users API will return 503.');
    return null;
  }
}

module.exports = { connectMysql };
