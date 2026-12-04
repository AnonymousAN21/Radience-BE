import 'dotenv/config';
import crypto from 'node:crypto';
import express from 'express';
import cors from 'cors';
import bcrypt from 'bcryptjs';
import { db } from './prisma/db.js';

// Berhenti kalau konfigurasi penting belum diisi (mencegah login lolos karena undefined === undefined)
const REQUIRED_ENV = [
    'ADMIN_USERNAME',
    'ADMIN_PASSWORD',
    'SHARED_USERNAME',
    'SHARED_PASSWORD',
    'DATABASE_URL',
];
const missingEnv = REQUIRED_ENV.filter((key) => !process.env[key]);
if (missingEnv.length > 0) {
    console.error(`Environment variable belum diisi: ${missingEnv.join(', ')}`);
    process.exit(1);
}

const app = express();
app.use(cors({
    origin: ['http://localhost:5173', 'https://radiance26.vercel.app', 'https://radiance-tws26.vercel.app/'],
    methods: ['GET', 'POST', 'PUT', 'PATCH', 'DELETE'], // DELETE sebelumnya hilang
    allowedHeaders: ['Content-Type', 'x-admin-password'],
}));
app.use(express.json());

// Perbandingan string yang aman dari timing attack
const safeEqual = (a, b) => {
    if (typeof a !== 'string' || typeof b !== 'string') return false;
    const ha = crypto.createHash('sha256').update(a).digest();
    const hb = crypto.createHash('sha256').update(b).digest();
    return crypto.timingSafeEqual(ha, hb);
};

// Password pribadi disimpan sebagai hash bcrypt
const isHashed = (value) => typeof value === 'string' && value.startsWith('$2');
const hashPassword = (plain) => bcrypt.hash(plain, 10);
const verifyPassword = async (plain, stored) => {
    if (typeof plain !== 'string' || !stored) return false;
    // Data lama masih plaintext: dibandingkan langsung, lalu di-hash saat login berhasil
    return isHashed(stored) ? bcrypt.compare(plain, stored) : safeEqual(plain, stored);
};

// Buang passwordPribadi dari data yang dikirim ke klien
const publicMember = (m) => {
    const { passwordPribadi, ...rest } = m;
    return { ...rest, punyaPassword: Boolean(passwordPribadi) };
};

const requireAdmin = (req, res, next) => {
    if (!safeEqual(req.headers['x-admin-password'], process.env.ADMIN_PASSWORD)) {
        return res.status(401).json({ message: 'Tidak diizinkan' });
    }
    next();
};

// Login awal (admin dan username/password bersama)
app.post('/api/login', (req, res) => {
    const { username, password } = req.body ?? {};
    if (
        safeEqual(username, process.env.ADMIN_USERNAME) &&
        safeEqual(password, process.env.ADMIN_PASSWORD)
    ) {
        return res.json({ success: true, role: 'admin' });
    }
    if (
        safeEqual(username, process.env.SHARED_USERNAME) &&
        safeEqual(password, process.env.SHARED_PASSWORD)
    ) {
        return res.json({ success: true, role: 'client' });
    }
    return res.status(401).json({ success: false, message: 'Username atau password salah' });
});

// ===== Admin =====
app.get('/api/members', requireAdmin, async (req, res) => {
    try {
        const members = await db.orm.public.Member.all();
        res.json(members.map(publicMember));
    } catch (error) {
        res.status(500).json({ message: error.message });
    }
});

app.post('/api/members', requireAdmin, async (req, res) => {
    const { nama, usernameDefault, isiPesan } = req.body ?? {};
    if (!nama?.trim() || !usernameDefault?.trim()) {
        return res.status(400).json({ message: 'Nama dan username wajib diisi' });
    }
    try {
        const created = await db.orm.public.Member.create({
            nama: nama.trim(),
            usernameDefault: usernameDefault.trim(),
            isiPesan: isiPesan ?? '',
            sudahDibaca: 0,
        });
        res.json(publicMember(created));
    } catch (error) {
        console.error('Gagal menambah member:', error);
        res.status(400).json({ message: 'Gagal: ' + error.message });
    }
});

app.put('/api/members/:id', requireAdmin, async (req, res) => {
    const id = Number(req.params.id);
    if (!Number.isInteger(id)) {
        return res.status(400).json({ message: 'ID tidak valid' });
    }
    const { nama, usernameDefault, isiPesan, resetPassword } = req.body ?? {};
    try {
        const data = {};
        if (nama !== undefined) data.nama = nama;
        if (usernameDefault !== undefined) data.usernameDefault = usernameDefault;
        if (isiPesan !== undefined) data.isiPesan = isiPesan;
        if (resetPassword) {
            data.passwordPribadi = null;
            data.sudahDibaca = 0;
        }
        const updated = await db.orm.public.Member.where({ id }).update(data);
        if (!updated) return res.status(404).json({ message: 'Member tidak ditemukan' });
        res.json(publicMember(updated));
    } catch (error) {
        res.status(400).json({ message: error.message });
    }
});

app.delete('/api/members/:id', requireAdmin, async (req, res) => {
    const id = Number(req.params.id);
    if (!Number.isInteger(id)) {
        return res.status(400).json({ message: 'ID tidak valid' });
    }
    try {
        await db.orm.public.Member.where({ id }).delete();
        res.json({ success: true });
    } catch (error) {
        res.status(400).json({ message: error.message });
    }
});

// ===== Member =====
// Langkah 1: cek username rahasia, apakah sudah punya password
app.post('/api/member/check', async (req, res) => {
    try {
        const member = await db.orm.public.Member.where({ usernameDefault: req.body?.username }).first();
        if (!member) return res.status(404).json({ message: 'Username tidak ditemukan' });
        res.json({ success: true, nama: member.nama, punyaPassword: Boolean(member.passwordPribadi) });
    } catch (error) {
        res.status(500).json({ message: error.message });
    }
});

// Langkah 2a: buat password (hanya kalau belum pernah dibuat)
app.post('/api/member/setup-password', async (req, res) => {
    const { username, newPassword } = req.body ?? {};
    if (typeof newPassword !== 'string' || newPassword.length < 4) {
        return res.status(400).json({ message: 'Password minimal 4 karakter' });
    }
    try {
        const member = await db.orm.public.Member.where({ usernameDefault: username }).first();
        if (!member) return res.status(404).json({ message: 'Username tidak ditemukan' });
        if (member.passwordPribadi) {
            return res.status(409).json({ message: 'Password sudah dibuat. Silakan login.' });
        }
        const updated = await db.orm.public.Member.where({ id: member.id }).update({
            passwordPribadi: await hashPassword(newPassword),
            sudahDibaca: 1,
        });
        res.json({ success: true, member: publicMember(updated) });
    } catch (error) {
        res.status(400).json({ message: error.message });
    }
});

// Langkah 2b: login dengan password pribadi
app.post('/api/member/login', async (req, res) => {
    const { username, password } = req.body ?? {};
    try {
        const member = await db.orm.public.Member.where({ usernameDefault: username }).first();
        if (!member) return res.status(404).json({ message: 'Username tidak ditemukan' });
        if (!member.passwordPribadi) {
            return res.status(409).json({ message: 'Password belum dibuat' });
        }
        if (!(await verifyPassword(password, member.passwordPribadi))) {
            return res.status(401).json({ message: 'Password salah' });
        }
        const update = { sudahDibaca: 1 };
        if (!isHashed(member.passwordPribadi)) {
            update.passwordPribadi = await hashPassword(password); // upgrade password lama ke hash
        }
        await db.orm.public.Member.where({ id: member.id }).update(update);
        res.json({ success: true, member: publicMember({ ...member, sudahDibaca: 1 }) });
    } catch (error) {
        res.status(500).json({ message: error.message });
    }
});

const PORT = process.env.PORT || 5000;
app.listen(PORT, () => {
    console.log(`Server berjalan di http://localhost:${PORT}`);
});