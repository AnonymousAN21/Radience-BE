import 'dotenv/config';
import express from 'express';
import cors from 'cors';
import { db } from './prisma/db.js';

const app = express();
app.use(cors({
    origin: ["http://localhost:5173", "https://radiance26.vercel.app"],
    methods: ["POST", "GET", "PUT", "PATCH"],
}));
app.use(express.json());

// Buang passwordPribadi dari data yang dikirim ke klien
const publicMember = (m) => {
    const { passwordPribadi, ...rest } = m;
    return { ...rest, punyaPassword: Boolean(passwordPribadi) };
};

const requireAdmin = (req, res, next) => {
    if (req.headers['x-admin-password'] !== process.env.ADMIN_PASSWORD) {
        return res.status(401).json({ message: 'Tidak diizinkan' });
    }
    next();
};

// Login awal (admin dan username/password bersama)
app.post('/api/login', (req, res) => {
    const { username, password } = req.body;
    if (username === process.env.ADMIN_USERNAME && password === process.env.ADMIN_PASSWORD) {
        return res.json({ success: true, role: 'admin' });
    }
    if (username === process.env.SHARED_USERNAME && password === process.env.SHARED_PASSWORD) {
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
    const { nama, usernameDefault, isiPesan } = req.body;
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
    const { nama, usernameDefault, isiPesan, resetPassword } = req.body;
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
        res.json(publicMember(updated));
    } catch (error) {
        res.status(400).json({ message: error.message });
    }
});

app.delete('/api/members/:id', requireAdmin, async (req, res) => {
    const id = Number(req.params.id);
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
        const member = await db.orm.public.Member.where({ usernameDefault: req.body.username }).first();
        if (!member) return res.status(404).json({ message: 'Username tidak ditemukan' });
        res.json({ success: true, nama: member.nama, punyaPassword: Boolean(member.passwordPribadi) });
    } catch (error) {
        res.status(500).json({ message: error.message });
    }
});

// Langkah 2a: buat password (hanya kalau belum pernah dibuat)
app.post('/api/member/setup-password', async (req, res) => {
    const { username, newPassword } = req.body;
    if (!newPassword || newPassword.length < 4) {
        return res.status(400).json({ message: 'Password minimal 4 karakter' });
    }
    try {
        const member = await db.orm.public.Member.where({ usernameDefault: username }).first();
        if (!member) return res.status(404).json({ message: 'Username tidak ditemukan' });
        if (member.passwordPribadi) {
            return res.status(409).json({ message: 'Password sudah dibuat. Silakan login.' });
        }
        const updated = await db.orm.public.Member.where({ id: member.id }).update({
            passwordPribadi: newPassword,
            sudahDibaca: 1,
        });
        res.json({ success: true, member: publicMember(updated) });
    } catch (error) {
        res.status(400).json({ message: error.message });
    }
});

// Langkah 2b: login dengan password pribadi
app.post('/api/member/login', async (req, res) => {
    const { username, password } = req.body;
    try {
        const member = await db.orm.public.Member.where({ usernameDefault: username }).first();
        if (!member) return res.status(404).json({ message: 'Username tidak ditemukan' });
        if (!member.passwordPribadi) {
            return res.status(409).json({ message: 'Password belum dibuat' });
        }
        if (member.passwordPribadi !== password) {
            return res.status(401).json({ message: 'Password salah' });
        }
        await db.orm.public.Member.where({ id: member.id }).update({ sudahDibaca: 1 });
        res.json({ success: true, member: publicMember({ ...member, sudahDibaca: 1 }) });
    } catch (error) {
        res.status(500).json({ message: error.message });
    }
});

const PORT = 5000;
app.listen(PORT, () => {
    console.log(`Server berjalan di http://localhost:${PORT}`);
});