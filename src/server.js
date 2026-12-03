require('dotenv').config();
const path = require('path');
const { randomBytes } = require('node:crypto');
const express = require('express');
const session = require('express-session');

const pagesRouter = require('./routes/pages');
const adminRouter = require('./routes/admin');

const app = express();
app.set('trust proxy', 1); // Render працює за проксі — потрібно для коректного https у посиланнях

app.disable('x-powered-by');
app.use((req, res, next) => {
  res.set('X-Content-Type-Options', 'nosniff');
  res.set('Referrer-Policy', 'strict-origin-when-cross-origin');
  if (req.secure) res.set('Strict-Transport-Security', 'max-age=31536000');
  next();
});
app.use('/admin', (req, res, next) => {
  res.set('Cache-Control', 'no-store');
  res.set('X-Frame-Options', 'DENY');
  res.set('Content-Security-Policy', "frame-ancestors 'none'; base-uri 'self'; form-action 'self'");
  if (req.method === 'POST' && req.get('Sec-Fetch-Site') === 'cross-site') {
    return res.sendStatus(403);
  }
  next();
});

app.set('view engine', 'ejs');
app.set('views', path.join(__dirname, 'views'));

app.use(express.urlencoded({ extended: true }));
app.use(express.json());
app.use(express.static(path.join(__dirname, '..', 'public')));

app.use(session({
  secret: process.env.SESSION_SECRET || randomBytes(32).toString('hex'),
  resave: false,
  saveUninitialized: false,
  cookie: { maxAge: 1000 * 60 * 60 * 8, httpOnly: true, sameSite: 'lax', secure: 'auto' }, // 8 годин
}));

app.use('/admin', adminRouter);
app.use('/', pagesRouter);

app.use((req, res) => {
  res.status(404).send('Сторінку не знайдено — <a href="/">на головну</a>');
});

const PORT = process.env.PORT || 3000;
app.listen(PORT, () => {
  console.log(`OM DAYA site running: http://localhost:${PORT}`);
  console.log(`Admin panel:          http://localhost:${PORT}/admin`);
});
