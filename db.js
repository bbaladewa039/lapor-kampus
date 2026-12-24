const mysql = require('mysql2');

const isCloud = Boolean(process.env.DB_HOST);

const db = mysql.createPool({
    host: process.env.DB_HOST || 'localhost',
    port: process.env.DB_PORT ? Number(process.env.DB_PORT) : 3306,
    user: process.env.DB_USER || 'root',
    password: process.env.DB_PASSWORD || 'dewa0965',
    database: process.env.DB_NAME || 'db_pengaduan_kampus',
    waitForConnections: true,
    connectionLimit: 5,
    ssl: isCloud ? { minVersion: 'TLSv1.2', rejectUnauthorized: true } : undefined
});

module.exports = db;
