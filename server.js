require('dotenv').config();
const express = require('express');
const cors = require('cors');
const db = require('./db');
const bcrypt = require('bcryptjs');
const nodemailer = require('nodemailer');

const app = express();
const PORT = 3000;

const multer = require('multer');
const path = require('path');
const fs = require('fs');

// Konfigurasi Nodemailer (Gmail App Password dari .env / Vercel Env)
const transporter = nodemailer.createTransport({
    host: 'smtp.gmail.com',
    port: 587,
    secure: false, // WAJIB false untuk port 587
    auth: {
        user: process.env.EMAIL_USER,
        pass: process.env.EMAIL_PASS
    }
});



// Helper: kirim email OTP 6 digit
async function kirimEmailOTP(emailTujuan, kodeOtp, tipe) {
    const judul = tipe === 'register'
        ? 'Kode OTP Pendaftaran - LaporKampus2'
        : 'Kode OTP Reset Password - LaporKampus2';
    const pesan = tipe === 'register'
        ? 'Gunakan kode OTP berikut untuk menyelesaikan pendaftaran akun LaporKampus2 Anda:'
        : 'Gunakan kode OTP berikut untuk mengatur ulang kata sandi akun LaporKampus2 Anda:';

    await transporter.sendMail({
        from: `"LaporKampus2" <${process.env.EMAIL_USER}>`,
        to: emailTujuan,
        subject: judul,
        html: `
            <div style="font-family:sans-serif; max-width:480px; margin:auto; padding:20px; border:1px solid #eee; border-radius:10px;">
                <h2 style="color:#e06d2c; margin-top:0;">${judul}</h2>
                <p style="color:#444;">${pesan}</p>
                <div style="font-size:32px; font-weight:bold; letter-spacing:8px; text-align:center; padding:14px; background:#f9f5f0; border-radius:8px; margin:20px 0;">
                    ${kodeOtp}
                </div>
                <p style="color:#777; font-size:12px;">Kode ini berlaku selama <b>5 menit</b>. Jangan bagikan kode ini kepada siapa pun.</p>
            </div>
        `
    });
}

// Konfigurasi multer menggunakan memoryStorage (aman untuk Vercel serverless)
const storage = multer.memoryStorage();
const upload = multer({
    storage: storage,
    limits: { fileSize: 2 * 1024 * 1024 } // Maksimal 2MB per foto
});

// Helper: ubah file buffer dari multer menjadi Base64 Data URL
function filesToBase64(files) {
    if (!files || !files.length) return [];
    return files.map(f => `data:${f.mimetype};base64,${f.buffer.toString('base64')}`);
}

// Helper: baca foto_bukti (bisa JSON array multi-foto atau 1 string lama)
function parseFotos(val) {
    if (!val) return [];
    try {
        const parsed = JSON.parse(val);
        return Array.isArray(parsed) ? parsed : [val];
    } catch {
        return [val];
    }
}

// Helper untuk menghapus file foto fisik jika ada (lewati jika Base64)
function hapusFileFoto(fotoPath) {
    if (!fotoPath || fotoPath.startsWith('data:')) return;
    const fullPath = path.join(__dirname, 'public', fotoPath);
    if (fs.existsSync(fullPath)) {
        fs.unlink(fullPath, (err) => {
            if (err) console.error('Gagal menghapus file foto:', err.message);
        });
    }
}

// Helper: cek kecocokan password (mendukung bcrypt hash & teks biasa lama)
async function verifikasiPassword(inputPassword, storedPassword) {
    if (storedPassword && storedPassword.startsWith('$2')) {
        return await bcrypt.compare(inputPassword, storedPassword);
    }
    return inputPassword === storedPassword;
}

app.use(cors());
app.use(express.json({ limit: '15mb' }));
app.use(express.urlencoded({ extended: true, limit: '15mb' }));
app.use(express.static('public'));

// 1. API Login (validasi email, password bcrypt, & role sesuai tab)
app.post('/api/login', (req, res) => {
    const { email, password, role } = req.body;
    const query = 'SELECT id_user, nama, email, password, role, nim FROM users WHERE email = ?';
    db.query(query, [email], async (err, results) => {
        if (err) return res.status(500).json({ error: err.message });
        if (results.length === 0) {
            return res.status(401).json({ message: 'Email atau password salah!' });
        }

        const user = results[0];
        const cocok = await verifikasiPassword(password, user.password);
        if (!cocok) {
            return res.status(401).json({ message: 'Email atau password salah!' });
        }

        if (role && user.role !== role) {
            const label = { mahasiswa: 'Mahasiswa', dosen: 'Dosen', admin: 'Sarpras' };
            return res.status(403).json({
                message: `Akun ini terdaftar sebagai ${label[user.role] || user.role}. Silakan pilih tab ${label[user.role] || user.role} untuk masuk!`
            });
        }

        // Jangan kirim hash password ke frontend
        const { password: _, ...safeUser } = user;
        res.json({ message: 'Login berhasil!', user: safeUser });
    });
});

// A. API Kirim OTP (untuk Register maupun Lupa Password)
app.post('/api/send-otp', (req, res) => {
    const { email, tipe } = req.body; // tipe: 'register' | 'reset'
    if (!email || !['register', 'reset'].includes(tipe)) {
        return res.status(400).json({ message: 'Email dan tipe OTP wajib diisi!' });
    }

    db.query('SELECT id_user FROM users WHERE email = ?', [email], (err, results) => {
        if (err) return res.status(500).json({ error: err.message });

        if (tipe === 'register' && results.length > 0) {
            return res.status(400).json({ message: 'Email sudah terdaftar!' });
        }
        if (tipe === 'reset' && results.length === 0) {
            return res.status(404).json({ message: 'Email tidak ditemukan!' });
        }

        const kodeOtp = String(Math.floor(100000 + Math.random() * 900000));
        const expiredAt = new Date(Date.now() + 5 * 60 * 1000); // Berlaku 5 menit

        db.query('DELETE FROM otp_codes WHERE email = ? AND tipe = ?', [email, tipe], () => {
            db.query(
                'INSERT INTO otp_codes (email, kode_otp, tipe, expired_at) VALUES (?, ?, ?, ?)',
                [email, kodeOtp, tipe, expiredAt],
                async (err2) => {
                    if (err2) return res.status(500).json({ error: err2.message });
                    try {
                        await kirimEmailOTP(email, kodeOtp, tipe);
                        res.json({ message: 'Kode OTP berhasil dikirim ke email!' });
                    } catch (mailErr) {
                        console.error('Gagal kirim email:', mailErr.message);
                        res.status(500).json({ message: 'Gagal mengirim email OTP. Cek konfigurasi EMAIL_USER & EMAIL_PASS.' });
                    }
                }
            );
        });
    });
});

// B. API Lupa Password + Verifikasi OTP
app.post('/api/reset-password-otp', (req, res) => {
    const { email, kode_otp, password_baru } = req.body;
    if (!email || !kode_otp || !password_baru) {
        return res.status(400).json({ message: 'Semua field wajib diisi!' });
    }

    const qCek = `
        SELECT id FROM otp_codes
        WHERE email = ? AND kode_otp = ? AND tipe = 'reset' AND expired_at > NOW()
        LIMIT 1
    `;
    db.query(qCek, [email, kode_otp], async (err, results) => {
        if (err) return res.status(500).json({ error: err.message });
        if (!results.length) {
            return res.status(400).json({ message: 'Kode OTP salah atau sudah kadaluarsa!' });
        }

        try {
            const hashedBaru = await bcrypt.hash(password_baru, 10);
            db.query('UPDATE users SET password = ? WHERE email = ?', [hashedBaru, email], (err2) => {
                if (err2) return res.status(500).json({ error: err2.message });
                db.query('DELETE FROM otp_codes WHERE email = ? AND tipe = "reset"', [email]);
                res.json({ message: 'Password berhasil direset! Silakan login.' });
            });
        } catch (hashErr) {
            res.status(500).json({ error: hashErr.message });
        }
    });
});

// 2. API Register Mahasiswa / Dosen (Wajib Verifikasi OTP Email + Enkripsi bcrypt)
app.post('/api/register', (req, res) => {
    const { nama, email, password, nim, role, kode_otp } = req.body;
    const validRole = role === 'dosen' ? 'dosen' : 'mahasiswa';

    if (!kode_otp) {
        return res.status(400).json({ message: 'Kode OTP wajib diisi!' });
    }

    const qCek = `
        SELECT id FROM otp_codes
        WHERE email = ? AND kode_otp = ? AND tipe = 'register' AND expired_at > NOW()
        LIMIT 1
    `;
    db.query(qCek, [email, kode_otp], async (err, results) => {
        if (err) return res.status(500).json({ error: err.message });
        if (!results.length) {
            return res.status(400).json({ message: 'Kode OTP salah atau sudah kadaluarsa!' });
        }

        try {
            const hashedPassword = await bcrypt.hash(password, 10);
            const query = 'INSERT INTO users (nama, email, password, role, nim) VALUES (?, ?, ?, ?, ?)';
            db.query(query, [nama, email, hashedPassword, validRole, nim], (err2) => {
                if (err2) {
                    if (err2.code === 'ER_DUP_ENTRY') return res.status(400).json({ message: 'Email sudah terdaftar!' });
                    return res.status(500).json({ error: err2.message });
                }
                db.query('DELETE FROM otp_codes WHERE email = ? AND tipe = "register"', [email]);
                res.json({ message: 'Registrasi berhasil! Silakan login.' });
            });
        } catch (hashErr) {
            res.status(500).json({ error: hashErr.message });
        }
    });
});

// 3. API Ambil Kategori Fasilitas
app.get('/api/kategori', (req, res) => {
    db.query('SELECT * FROM kategori_fasilitas', (err, results) => {
        if (err) return res.status(500).json({ error: err.message });
        res.json(results);
    });
});

// 4. API Ambil Semua Pengaduan (Admin) atau Per User (Mahasiswa / Dosen)
app.get('/api/pengaduan', (req, res) => {
    const { id_user } = req.query;
    let query = `
        SELECT p.*, u.nama AS nama_pelapor, u.nim, u.role AS role_pelapor, k.nama_kategori
        FROM pengaduan p
        JOIN users u ON p.id_user = u.id_user
        JOIN kategori_fasilitas k ON p.id_kategori = k.id_kategori
    `;
    const params = [];
    if (id_user) {
        query += ' WHERE p.id_user = ?';
        params.push(id_user);
    }
    query += ' ORDER BY p.created_at DESC';

    db.query(query, params, (err, results) => {
        if (err) return res.status(500).json({ error: err.message });
        res.json(results);
    });
});

// 5. API Tambah Pengaduan (Multi Foto Base64, maks 5 + Opsi Anonim)
app.post('/api/pengaduan', upload.array('foto_bukti', 5), (req, res) => {
    const { id_user, id_kategori, judul_pengaduan, lokasi, deskripsi, is_anonim } = req.body;
    const anonimVal = is_anonim == '1' || is_anonim === true || is_anonim === 'true' ? 1 : 0;
    const base64Fotos = filesToBase64(req.files);
    const foto_bukti = base64Fotos.length ? JSON.stringify(base64Fotos) : null;

    const query = `
        INSERT INTO pengaduan (id_user, id_kategori, judul_pengaduan, lokasi, deskripsi, is_anonim, foto_bukti)
        VALUES (?, ?, ?, ?, ?, ?, ?)
    `;
    db.query(query, [id_user, id_kategori, judul_pengaduan, lokasi, deskripsi, anonimVal, foto_bukti], (err, result) => {
        if (err) return res.status(500).json({ error: err.message });
        res.json({ message: 'Pengaduan berhasil dikirim!', id: result.insertId });
    });
});

// 6. API Update Status & Tanggapan (Admin)
app.put('/api/pengaduan/:id', (req, res) => {
    const { status, tanggapan_admin } = req.body;
    const query = 'UPDATE pengaduan SET status = ?, tanggapan_admin = ? WHERE id_pengaduan = ?';
    db.query(query, [status, tanggapan_admin, req.params.id], (err) => {
        if (err) return res.status(500).json({ error: err.message });
        res.json({ message: 'Status dan tanggapan berhasil diperbarui!' });
    });
});

// 7. API Hapus Pengaduan (Admin / Mahasiswa) + Hapus Semua File Foto Lama
app.delete('/api/pengaduan/:id', (req, res) => {
    db.query('SELECT foto_bukti FROM pengaduan WHERE id_pengaduan = ?', [req.params.id], (err, results) => {
        if (err) return res.status(500).json({ error: err.message });
        const fotoLama = results.length ? results[0].foto_bukti : null;

        db.query('DELETE FROM pengaduan WHERE id_pengaduan = ?', [req.params.id], (err2) => {
            if (err2) return res.status(500).json({ error: err2.message });
            parseFotos(fotoLama).forEach(f => hapusFileFoto(f));
            res.json({ message: 'Pengaduan berhasil dihapus!' });
        });
    });
});

// 8. API Tambah Kategori (Admin)
app.post('/api/kategori', (req, res) => {
    const { nama_kategori, deskripsi } = req.body;
    const query = 'INSERT INTO kategori_fasilitas (nama_kategori, deskripsi) VALUES (?, ?)';
    db.query(query, [nama_kategori, deskripsi], (err, result) => {
        if (err) return res.status(500).json({ error: err.message });
        res.json({ message: 'Kategori berhasil ditambahkan!', id: result.insertId });
    });
});

// 9. API Edit Kategori (Admin)
app.put('/api/kategori/:id', (req, res) => {
    const { nama_kategori, deskripsi } = req.body;
    const query = 'UPDATE kategori_fasilitas SET nama_kategori = ?, deskripsi = ? WHERE id_kategori = ?';
    db.query(query, [nama_kategori, deskripsi, req.params.id], (err) => {
        if (err) return res.status(500).json({ error: err.message });
        res.json({ message: 'Kategori berhasil diperbarui!' });
    });
});

// 10. API Hapus Kategori (Admin)
app.delete('/api/kategori/:id', (req, res) => {
    db.query('DELETE FROM kategori_fasilitas WHERE id_kategori = ?', [req.params.id], (err) => {
        if (err) return res.status(500).json({ error: err.message });
        res.json({ message: 'Kategori berhasil dihapus!' });
    });
});

// 11. API Edit Profil (Semua Role)
app.put('/api/users/:id/profil', (req, res) => {
    const { nama, nim } = req.body;
    const query = 'UPDATE users SET nama = ?, nim = ? WHERE id_user = ?';
    db.query(query, [nama, nim, req.params.id], (err) => {
        if (err) return res.status(500).json({ error: err.message });
        res.json({ message: 'Profil berhasil diperbarui!' });
    });
});

// 12. API Ganti Password (Semua Role - Enkripsi bcrypt)
app.put('/api/users/:id/password', (req, res) => {
    const { password_lama, password_baru } = req.body;
    db.query('SELECT password FROM users WHERE id_user = ?', [req.params.id], async (err, results) => {
        if (err) return res.status(500).json({ error: err.message });
        if (!results.length) {
            return res.status(404).json({ message: 'Akun tidak ditemukan!' });
        }

        const cocok = await verifikasiPassword(password_lama, results[0].password);
        if (!cocok) {
            return res.status(400).json({ message: 'Password lama tidak sesuai!' });
        }

        try {
            const hashedBaru = await bcrypt.hash(password_baru, 10);
            db.query('UPDATE users SET password = ? WHERE id_user = ?', [hashedBaru, req.params.id], (err2) => {
                if (err2) return res.status(500).json({ error: err2.message });
                res.json({ message: 'Password berhasil diganti!' });
            });
        } catch (hashErr) {
            res.status(500).json({ error: hashErr.message });
        }
    });
});

// 13. API Edit Pengaduan (Khusus status "Menunggu" oleh Pelapor) + Multi Foto Base64 + Opsi Anonim
app.put('/api/pengaduan/:id/edit', upload.array('foto_bukti', 5), (req, res) => {
    const { id_kategori, judul_pengaduan, lokasi, deskripsi, is_anonim, keep_fotos } = req.body;
    const anonimVal = is_anonim == '1' || is_anonim === true || is_anonim === 'true' ? 1 : 0;

    db.query('SELECT status, foto_bukti FROM pengaduan WHERE id_pengaduan = ?', [req.params.id], (err, results) => {
        if (err) return res.status(500).json({ error: err.message });
        if (!results.length) return res.status(404).json({ message: 'Laporan tidak ditemukan.' });
        if (results[0].status !== 'Menunggu') {
            return res.status(400).json({ message: 'Laporan yang sudah diproses tidak dapat diedit!' });
        }

        const oldFotos = parseFotos(results[0].foto_bukti);
        const kept = keep_fotos ? JSON.parse(keep_fotos) : [];

        // Hapus file fisik foto lama (hanya jika bukan Base64) yang tidak dipertahankan
        oldFotos.filter(f => !kept.includes(f)).forEach(f => hapusFileFoto(f));

        const newFotos = filesToBase64(req.files);
        const finalFotos = [...kept, ...newFotos].slice(0, 5);
        const foto_bukti = finalFotos.length ? JSON.stringify(finalFotos) : null;

        const query = `
            UPDATE pengaduan 
            SET id_kategori = ?, judul_pengaduan = ?, lokasi = ?, deskripsi = ?, is_anonim = ?, foto_bukti = ?
            WHERE id_pengaduan = ?
        `;
        db.query(query, [id_kategori, judul_pengaduan, lokasi, deskripsi, anonimVal, foto_bukti, req.params.id], (err2) => {
            if (err2) return res.status(500).json({ error: err2.message });
            res.json({ message: 'Laporan berhasil diperbarui!' });
        });
    });
});

// 14. API Ambil Semua Akun Pengguna (Khusus Admin)
app.get('/api/users', (req, res) => {
    const query = 'SELECT id_user, nama, email, role, nim FROM users ORDER BY FIELD(role, "admin", "dosen", "mahasiswa"), nama ASC';
    db.query(query, (err, results) => {
        if (err) return res.status(500).json({ error: err.message });
        res.json(results);
    });
});

// 15. API Reset Password Pengguna oleh Admin (Enkripsi bcrypt)
app.put('/api/users/:id/reset-password', async (req, res) => {
    const { password_baru } = req.body;
    if (!password_baru || password_baru.length < 3) {
        return res.status(400).json({ message: 'Password baru minimal 3 karakter!' });
    }
    try {
        const hashedBaru = await bcrypt.hash(password_baru, 10);
        db.query('UPDATE users SET password = ? WHERE id_user = ?', [hashedBaru, req.params.id], (err) => {
            if (err) return res.status(500).json({ error: err.message });
            res.json({ message: 'Password pengguna berhasil direset!' });
        });
    } catch (err) {
        res.status(500).json({ error: err.message });
    }
});

// 16. API Hapus Akun Pengguna (Khusus Admin)
app.delete('/api/users/:id', (req, res) => {
    db.query('DELETE FROM users WHERE id_user = ?', [req.params.id], (err) => {
        if (err) return res.status(500).json({ error: err.message });
        res.json({ message: 'Akun pengguna berhasil dihapus!' });
    });
});

if (require.main === module) {
    app.listen(PORT, () => {
        console.log(`Server berjalan di http://localhost:${PORT}`);
    });
}

module.exports = app;
