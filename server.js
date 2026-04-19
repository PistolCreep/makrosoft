const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { URL } = require('url');
const querystring = require('querystring');
const { DatabaseSync } = require('node:sqlite');

const HOST = process.env.HOST || '127.0.0.1';
const PORT = Number(process.env.PORT || 3000);
const DATA_DIR = path.join(__dirname, 'data');
const DB_PATH = process.env.DB_PATH || path.join(DATA_DIR, 'makro-soft.db');
const PUBLIC_DIR = path.join(__dirname, 'public');

const dataFiles = {
  users: 'users',
  clients: 'clients',
  services: 'services',
  requests: 'requests'
};

const sessions = new Map();
let db;

function ensureData() {
  if (!fs.existsSync(DATA_DIR)) fs.mkdirSync(DATA_DIR, { recursive: true });

  db = new DatabaseSync(DB_PATH);
  db.exec(`
    CREATE TABLE IF NOT EXISTS users (
      id TEXT PRIMARY KEY,
      created_at TEXT NOT NULL,
      payload TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS clients (
      id TEXT PRIMARY KEY,
      created_at TEXT NOT NULL,
      payload TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS services (
      id TEXT PRIMARY KEY,
      created_at TEXT NOT NULL,
      payload TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS requests (
      id TEXT PRIMARY KEY,
      created_at TEXT NOT NULL,
      payload TEXT NOT NULL
    );
  `);

  if (readJson(dataFiles.users).length === 0) {
    const users = [
      createSeedUser('admin', 'admin123', 'Администратор', 'admin'),
      createSeedUser('manager', 'manager123', 'Менеджер', 'manager')
    ];
    writeJson(dataFiles.users, users);
  }

  if (readJson(dataFiles.services).length === 0) {
    writeJson(dataFiles.services, [
      { id: createId(), name: 'Внедрение решений маркировки', description: 'Подбор и внедрение программно-аппаратного решения для цифровой маркировки продукции.', createdAt: nowIso() },
      { id: createId(), name: 'Настройка программного обеспечения', description: 'Настройка прикладного программного обеспечения для работы с кодами маркировки и отчетностью.', createdAt: nowIso() },
      { id: createId(), name: 'Подключение оборудования', description: 'Интеграция принтеров, сканеров и вспомогательного оборудования в контур маркировки предприятия.', createdAt: nowIso() },
      { id: createId(), name: 'Техническая поддержка', description: 'Оперативная помощь по вопросам эксплуатации, сопровождения и устранения возникающих инцидентов.', createdAt: nowIso() },
      { id: createId(), name: 'Консультации по маркировке', description: 'Экспертные консультации по процессам внедрения, учету и контролю маркировки продукции.', createdAt: nowIso() }
    ]);
  }
}

function createSeedUser(login, password, fullname, role) {
  const salt = crypto.randomBytes(16).toString('hex');
  return {
    id: createId(),
    login,
    fullname,
    role,
    passwordHash: hashPassword(password, salt),
    salt,
    createdAt: nowIso()
  };
}

function readJson(tableName) {
  const stmt = db.prepare(`SELECT payload FROM ${tableName} ORDER BY datetime(created_at) ASC, rowid ASC`);
  return stmt.all().map(row => JSON.parse(row.payload));
}

function writeJson(tableName, data) {
  const records = Array.isArray(data) ? data : [];
  const deleteStmt = db.prepare(`DELETE FROM ${tableName}`);
  const insertStmt = db.prepare(`INSERT INTO ${tableName} (id, created_at, payload) VALUES (?, ?, ?)`);

  db.exec('BEGIN');
  try {
    deleteStmt.run();
    for (const record of records) {
      const createdAt = record.createdAt || nowIso();
      insertStmt.run(record.id || createId(), createdAt, JSON.stringify(record));
    }
    db.exec('COMMIT');
  } catch (error) {
    db.exec('ROLLBACK');
    throw error;
  }
}

function createId() {
  return crypto.randomUUID ? crypto.randomUUID() : crypto.randomBytes(16).toString('hex');
}

function hashPassword(password, salt) {
  return crypto.scryptSync(password, salt, 64).toString('hex');
}

function verifyPassword(password, user) {
  return hashPassword(password, user.salt) === user.passwordHash;
}

function nowIso() {
  return new Date().toISOString();
}

function formatDate(iso) {
  if (!iso) return '—';
  const date = new Date(iso);
  if (isNaN(date.getTime())) return '—';
  return new Intl.DateTimeFormat('ru-RU', {
    day: '2-digit',
    month: '2-digit',
    year: 'numeric'
  }).format(date);
}

function formatDateTime(iso) {
  if (!iso) return '—';
  const date = new Date(iso);
  if (isNaN(date.getTime())) return '—';
  return new Intl.DateTimeFormat('ru-RU', {
    day: '2-digit',
    month: '2-digit',
    year: 'numeric',
    hour: '2-digit',
    minute: '2-digit'
  }).format(date);
}

function escapeHtml(value = '') {
  return String(value)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function parseCookies(req) {
  const header = req.headers.cookie || '';
  return header.split(';').reduce((acc, pair) => {
    const idx = pair.indexOf('=');
    if (idx === -1) return acc;
    const key = pair.slice(0, idx).trim();
    const value = pair.slice(idx + 1).trim();
    acc[key] = decodeURIComponent(value);
    return acc;
  }, {});
}

function setCookie(res, name, value, maxAgeSeconds) {
  const cookie = `${name}=${encodeURIComponent(value)}; HttpOnly; Path=/; Max-Age=${maxAgeSeconds}; SameSite=Lax`;
  res.setHeader('Set-Cookie', cookie);
}

function clearCookie(res, name) {
  res.setHeader('Set-Cookie', `${name}=; HttpOnly; Path=/; Max-Age=0; SameSite=Lax`);
}

const INVALID_PHONE_MESSAGE = '\u0412\u0432\u0435\u0434\u0438\u0442\u0435 \u043a\u043e\u0440\u0440\u0435\u043a\u0442\u043d\u044b\u0439 \u043d\u043e\u043c\u0435\u0440 \u0442\u0435\u043b\u0435\u0444\u043e\u043d\u0430';
const INVALID_DATE_MESSAGE = '\u0412\u044b\u0431\u0435\u0440\u0438\u0442\u0435 \u043a\u043e\u0440\u0440\u0435\u043a\u0442\u043d\u0443\u044e \u0434\u0430\u0442\u0443';
const PAST_DATE_MESSAGE = '\u041d\u0435\u043b\u044c\u0437\u044f \u0432\u044b\u0431\u0440\u0430\u0442\u044c \u043f\u0440\u043e\u0448\u0435\u0434\u0448\u0443\u044e \u0434\u0430\u0442\u0443';
const PUBLIC_FORM_REQUIRED_MESSAGE = '\u041f\u0440\u043e\u0432\u0435\u0440\u044c\u0442\u0435 \u0437\u0430\u043f\u043e\u043b\u043d\u0435\u043d\u0438\u0435 \u043f\u043e\u043b\u0435\u0439 \u0444\u043e\u0440\u043c\u044b.';

function todayDateValue() {
  const now = new Date();
  const year = String(now.getFullYear());
  const month = String(now.getMonth() + 1).padStart(2, '0');
  const day = String(now.getDate()).padStart(2, '0');
  return `${year}-${month}-${day}`;
}

function extractPhoneBodyDigits(value) {
  const digits = String(value || '').replace(/\D/g, '');
  if (!digits) return '';
  if (digits.startsWith('7') || digits.startsWith('8')) {
    return digits.slice(1, 11);
  }
  return digits.slice(0, 10);
}

function formatPhoneFromDigits(digits) {
  const cleanDigits = String(digits || '').replace(/\D/g, '').slice(0, 10);
  let formatted = '+7';

  if (cleanDigits.length > 0) {
    formatted += ` (${cleanDigits.slice(0, Math.min(3, cleanDigits.length))}`;
  }
  if (cleanDigits.length >= 3) {
    formatted += ')';
  }
  if (cleanDigits.length > 3) {
    formatted += ` ${cleanDigits.slice(3, Math.min(6, cleanDigits.length))}`;
  }
  if (cleanDigits.length > 6) {
    formatted += `-${cleanDigits.slice(6, Math.min(8, cleanDigits.length))}`;
  }
  if (cleanDigits.length > 8) {
    formatted += `-${cleanDigits.slice(8, 10)}`;
  }

  return formatted;
}

function formatPhoneForInput(value) {
  return formatPhoneFromDigits(extractPhoneBodyDigits(value));
}

function normalizePhoneValue(value) {
  const digits = String(value || '').replace(/\D/g, '');
  if (digits.length !== 11) return '';
  if (!digits.startsWith('7') && !digits.startsWith('8')) return '';
  const normalizedDigits = digits.slice(1);
  return /^\d{10}$/.test(normalizedDigits) ? `+7${normalizedDigits}` : '';
}

function getCurrentUser(req) {
  const cookies = parseCookies(req);
  const sessionId = cookies.makro_sid;
  if (!sessionId) return null;
  const session = sessions.get(sessionId);
  if (!session) return null;
  const users = readJson(dataFiles.users);
  return users.find(u => u.id === session.userId) || null;
}

function createSession(res, userId) {
  const sid = createId();
  sessions.set(sid, { userId, createdAt: nowIso() });
  setCookie(res, 'makro_sid', sid, 60 * 60 * 24 * 7);
}

function destroySession(req, res) {
  const cookies = parseCookies(req);
  if (cookies.makro_sid) sessions.delete(cookies.makro_sid);
  clearCookie(res, 'makro_sid');
}

function sendHtml(res, html, status = 200) {
  res.writeHead(status, { 'Content-Type': 'text/html; charset=utf-8' });
  res.end(html);
}

function sendRedirect(res, location) {
  res.writeHead(302, { Location: location });
  res.end();
}

function serveStatic(req, res, pathname) {
  const filePath = path.join(PUBLIC_DIR, pathname.replace('/public/', ''));
  if (!filePath.startsWith(PUBLIC_DIR)) return false;
  if (!fs.existsSync(filePath) || !fs.statSync(filePath).isFile()) return false;

  const ext = path.extname(filePath).toLowerCase();
  const contentType = {
    '.css': 'text/css; charset=utf-8',
    '.js': 'application/javascript; charset=utf-8',
    '.png': 'image/png',
    '.jpg': 'image/jpeg',
    '.jpeg': 'image/jpeg',
    '.svg': 'image/svg+xml',
    '.ico': 'image/x-icon'
  }[ext] || 'application/octet-stream';

  res.writeHead(200, { 'Content-Type': contentType });
  fs.createReadStream(filePath).pipe(res);
  return true;
}

function readBody(req) {
  return new Promise((resolve, reject) => {
    let body = '';
    req.on('data', chunk => {
      body += chunk.toString('utf8');
      if (body.length > 1e6) {
        req.destroy();
        reject(new Error('Request too large'));
      }
    });
    req.on('end', () => resolve(querystring.parse(body)));
    req.on('error', reject);
  });
}

function statusClass(status) {
  switch ((status || '').toLowerCase()) {
    case 'новая': return 'status-new';
    case 'в обработке': return 'status-progress';
    case 'согласование': return 'status-review';
    case 'в работе': return 'status-work';
    case 'завершена': return 'status-done';
    case 'отклонена': return 'status-rejected';
    default: return '';
  }
}

function pageLayout({ title, content, user = null, active = '', notice = '' }) {
  const nav = user ? `
    <aside class="sidebar">
      <div class="brand">
        <div class="brand-mark">MS</div>
        <div>
          <div class="brand-title">Макро Софт</div>
          <div class="brand-subtitle">Управление клиентами</div>
        </div>
      </div>
      <nav class="nav">
        ${navLink('/dashboard', 'Панель', active)}
        ${navLink('/clients', 'Клиенты', active)}
        ${navLink('/requests', 'Заявки', active)}
        ${navLink('/services', 'Услуги', active)}
        ${user.role === 'admin' ? navLink('/users', 'Пользователи', active) : ''}
      </nav>
      <form method="POST" action="/logout" class="logout-form">
        <button class="button button-outline full-width" type="submit">Выйти</button>
      </form>
    </aside>
  ` : '';

  const topbar = user ? `
    <header class="topbar">
      <div>
        <h1>${escapeHtml(title)}</h1>
        <p class="muted">${escapeHtml(user.fullname)} · ${user.role === 'admin' ? 'Администратор' : 'Менеджер'}</p>
      </div>
      <a class="button button-outline" href="/">Открыть сайт</a>
    </header>
  ` : '';

  return `
  <!DOCTYPE html>
  <html lang="ru">
  <head>
    <meta charset="UTF-8" />
    <meta name="viewport" content="width=device-width, initial-scale=1.0" />
    <title>${escapeHtml(title)} — Макро Софт</title>
    <link rel="stylesheet" href="/public/styles.css" />
  </head>
  <body class="${user ? 'app-shell' : 'public-shell'}">
    ${user ? nav : ''}
    <main class="${user ? 'main-panel' : ''}">
      ${topbar}
      ${notice ? `<div class="alert">${escapeHtml(notice)}</div>` : ''}
      ${content}
    </main>
  </body>
  </html>`;
}

function navLink(href, label, active) {
  return `<a class="nav-link ${active === href ? 'active' : ''}" href="${href}">${label}</a>`;
}

function publicHeader() {
  return `
  <header class="public-header">
    <div class="container header-row">
      <a class="logo" href="/">
  <img
    src="https://static.tildacdn.com/tild6466-6136-4437-b663-616566346561/_.jpg"
    alt="Макро Софт"
    class="logo-image"
  />
</a>
      <nav class="public-nav">
        <a href="#about">О компании</a>
        <a href="#services">Услуги</a>
        <a href="#request">Оставить заявку</a>
        <a href="#contacts">Контакты</a>
        <a class="button button-small" href="/login">Вход</a>
      </nav>
    </div>
  </header>`;
}

function publicHomePage(services, options = {}) {
  const settings = typeof options === 'string' ? { notice: options } : (options || {});
  const notice = settings.notice || '';
  const error = settings.error || '';
  const formData = settings.formData || {};
  const minPlannedDate = todayDateValue();
  const selectedServiceId = String(formData.service_id || '');
  const phoneValue = formatPhoneForInput(formData.phone || '');
  const plannedDateValue = normalizeDateValue(formData.planned_date) || '';
  const content = `
    ${publicHeader()}
    <section
      class="hero section-with-bg"
      style="--section-background-image: url('/public/images/home/marking-solutions.jpg'); --section-overlay: linear-gradient(135deg, rgba(15, 23, 42, 0.78), rgba(15, 23, 42, 0.48));"
    >
      <div class="container hero-grid">
        <div>
          <span class="kicker">Комплексные решения для цифровой маркировки продукции</span>
          <h1>Инструменты для работы с клиентами и заявками на услуги маркировки</h1>
          <p class="lead">
            Компания сопровождает внедрение решений для цифровой маркировки, помогает организовать процессы обращения с заявками,
            подбирает услуги и централизует взаимодействие с клиентами.
          </p>
          <div class="hero-actions">
            <a class="button" href="#request">Оставить заявку</a>
            <a class="button button-outline" href="#services">Посмотреть услуги</a>
          </div>
        </div>
        <div class="hero-card">
          <div class="metric-card">
            <div class="metric-label">Ключевые возможности</div>
            <ul class="feature-list">
              <li>Прием и обработка обращений</li>
              <li>Учет клиентской базы</li>
              <li>Контроль статусов заявок</li>
              <li>Справочник услуг компании</li>
            </ul>
          </div>
        </div>
      </div>
    </section>

    <section
      class="section section-with-bg"
      id="about"
      style="--section-background-image: url('/public/images/home/about-company.jpg'); --section-overlay: linear-gradient(135deg, rgba(15, 23, 42, 0.76), rgba(15, 23, 42, 0.38));"
    >
      <div class="container">
        <div class="section-heading">
          <span class="kicker">О компании</span>
          <h2>Единая точка взаимодействия с заказчиками</h2>
          <p>
            Веб-приложение объединяет публичную часть сайта и внутреннюю рабочую панель, где сотрудники могут вести клиентов,
            регистрировать обращения, отслеживать этапы обработки и работать со справочником услуг.
          </p>
        </div>
      </div>
    </section>

    <section
      class="section alt section-with-bg"
      id="services"
      style="--section-background-image: url('/public/images/home/services.jpg'); --section-overlay: linear-gradient(135deg, rgba(15, 23, 42, 0.8), rgba(15, 23, 42, 0.46));"
    >
      <div class="container">
        <div class="section-heading">
          <span class="kicker">Услуги</span>
          <h2>Направления работы</h2>
        </div>
        <div class="cards-grid">
          ${services.map(service => `
            <article class="service-card">
              <h3>${escapeHtml(service.name)}</h3>
              <p>${escapeHtml(service.description)}</p>
            </article>
          `).join('')}
        </div>
      </div>
    </section>

    <section
      class="section section-with-bg"
      id="request"
      style="--section-background-image: url('/public/images/home/contact-request.jpg'); --section-overlay: linear-gradient(135deg, rgba(15, 23, 42, 0.88), rgba(15, 23, 42, 0.62));"
    >
      <div class="container">
        <div class="section-heading">
          <span class="kicker">Обращение</span>
          <h2>Оставить заявку</h2>
          <p>Заполните форму, и заявка будет зарегистрирована в системе для дальнейшей обработки менеджером.</p>
        </div>
        ${notice ? `<div class="alert success">${escapeHtml(notice)}</div>` : ''}
        ${error ? `<div class="alert danger">${escapeHtml(error)}</div>` : ''}
        <form class="panel form-grid public-request-form request-form-panel" method="POST" action="/public-request" data-public-request-form>
          <div>
            <label>Наименование организации</label>
            <input required name="company_name" placeholder="Например, ООО «Альфа»" value="${escapeHtml(formData.company_name || '')}" />
          </div>
          <div>
            <label>Контактное лицо</label>
            <input required name="contact_person" placeholder="ФИО" value="${escapeHtml(formData.contact_person || '')}" />
          </div>
          <div>
            <label>Телефон</label>
            <input required type="tel" name="phone" value="${escapeHtml(phoneValue)}" autocomplete="tel" inputmode="numeric" maxlength="18" placeholder="+7 (___) ___-__-__" data-phone-input aria-describedby="public-phone-error" />
            <div class="field-error" id="public-phone-error" data-phone-error aria-live="polite"></div>
          </div>
          <div>
            <label>Email</label>
            <input required type="email" name="email" placeholder="example@company.ru" value="${escapeHtml(formData.email || '')}" />
          </div>
          <div>
            <label>Услуга</label>
            <select required name="service_id">
              <option value="">Выберите услугу</option>
              ${services.map(service => `<option value="${service.id}" ${selectedServiceId === service.id ? 'selected' : ''}>${escapeHtml(service.name)}</option>`).join('')}
            </select>
          </div>
          <div>
            <label>Планируемая дата завершения</label>
            <input required type="date" name="planned_date" value="${escapeHtml(plannedDateValue)}" min="${minPlannedDate}" autocomplete="off" inputmode="none" data-date-input aria-describedby="public-date-error" />
            <div class="field-error" id="public-date-error" data-date-error aria-live="polite"></div>
          </div>
          <div class="full-span">
            <label>Описание обращения</label>
            <textarea required name="description" placeholder="Кратко опишите задачу и ожидания">${escapeHtml(formData.description || '')}</textarea>
          </div>
          <div class="full-span actions-row">
            <button class="button" type="submit">Отправить заявку</button>
          </div>
        </form>
      </div>
    </section>

    <section class="section alt" id="contacts">
      <div class="container">
        <div class="section-heading">
          <span class="kicker">Контакты</span>
          <h2>Связаться с компанией</h2>
        </div>
        <div class="cards-grid contacts-grid">
          <article class="service-card">
            <h3>Телефон</h3>
            <p>+7 (495) 642-68-46</p>
          </article>
          <article class="service-card">
            <h3>Email</h3>
            <p>office@makro-technology.ru</p>
          </article>
          <article class="service-card">
            <h3>Адрес</h3>
            <p>107497, г. Москва, ул. Иркутская, д. 11, корп. 1</p>
          </article>
        </div>
      </div>
    </section>
    <script src="/public/request-form.js" defer></script>
  `;
  return pageLayout({ title: 'Главная', content });
}

function loginPage(error = '') {
  const content = `
    <div class="login-wrap">
      <div class="login-card panel">
        <div class="login-brand">
          <div class="brand-mark">MS</div>
          <div>
            <h1>Вход в систему</h1>
            <p class="muted">Панель управления клиентами и заявками</p>
          </div>
        </div>
        ${error ? `<div class="alert danger">${escapeHtml(error)}</div>` : ''}
        <form method="POST" action="/login" class="form-grid">
          <div class="full-span">
            <label>Логин</label>
            <input name="login" required autocomplete="username" />
          </div>
          <div class="full-span">
            <label>Пароль</label>
            <input name="password" type="password" required autocomplete="current-password" />
          </div>
          <div class="full-span actions-row">
            <button class="button" type="submit">Войти</button>
            <a class="button button-outline" href="/">На главную</a>
          </div>
        </form>
      </div>
    </div>
  `;
  return pageLayout({ title: 'Вход', content });
}

function dashboardPage(user) {
  const clients = readJson(dataFiles.clients);
  const requests = readJson(dataFiles.requests);
  const services = readJson(dataFiles.services);

  const totalClients = clients.length;
  const totalRequests = requests.length;
  const activeRequests = requests.filter(r => !['завершена', 'отклонена'].includes((r.status || '').toLowerCase())).length;
  const completedRequests = requests.filter(r => (r.status || '').toLowerCase() === 'завершена').length;

  const recentRequests = [...requests]
    .sort((a, b) => new Date(b.createdAt) - new Date(a.createdAt))
    .slice(0, 6)
    .map(request => {
      const client = clients.find(c => c.id === request.clientId);
      const service = services.find(s => s.id === request.serviceId);
      return `
        <tr>
          <td><a href="/requests/${request.id}">${escapeHtml(request.number)}</a></td>
          <td>${escapeHtml(client ? client.companyName : '—')}</td>
          <td>${escapeHtml(service ? service.name : '—')}</td>
          <td><span class="status-badge ${statusClass(request.status)}">${escapeHtml(request.status)}</span></td>
          <td>${formatDate(request.createdAt)}</td>
        </tr>
      `;
    }).join('') || `<tr><td colspan="5" class="muted">Заявок пока нет</td></tr>`;

  const content = `
    <section class="stats-grid">
      <article class="stat-card">
        <span class="stat-label">Клиенты</span>
        <strong>${totalClients}</strong>
      </article>
      <article class="stat-card">
        <span class="stat-label">Все заявки</span>
        <strong>${totalRequests}</strong>
      </article>
      <article class="stat-card">
        <span class="stat-label">Активные</span>
        <strong>${activeRequests}</strong>
      </article>
      <article class="stat-card">
        <span class="stat-label">Завершенные</span>
        <strong>${completedRequests}</strong>
      </article>
    </section>

    <section class="content-grid">
      <div class="panel">
        <div class="panel-head">
          <h2>Последние заявки</h2>
          <a class="button button-small" href="/requests">Все заявки</a>
        </div>
        <div class="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Номер</th>
                <th>Клиент</th>
                <th>Услуга</th>
                <th>Статус</th>
                <th>Дата</th>
              </tr>
            </thead>
            <tbody>${recentRequests}</tbody>
          </table>
        </div>
      </div>

      <div class="panel">
        <div class="panel-head">
          <h2>Справочник услуг</h2>
          <a class="button button-small button-outline" href="/services">Открыть</a>
        </div>
        <div class="stack-list">
          ${services.slice(0, 5).map(service => `
            <article class="stack-item">
              <strong>${escapeHtml(service.name)}</strong>
              <p>${escapeHtml(service.description)}</p>
            </article>
          `).join('')}
        </div>
      </div>
    </section>
  `;
  return pageLayout({ title: 'Панель управления', content, user, active: '/dashboard' });
}

function listPageWrapper({ title, user, active, toolbar = '', table = '', footer = '' }) {
  const content = `
    <section class="panel">
      <div class="panel-head panel-head-wrap">
        <div>
          <h2>${escapeHtml(title)}</h2>
        </div>
        ${toolbar}
      </div>
      ${table}
      ${footer}
    </section>
  `;
  return pageLayout({ title, content, user, active });
}

function renderClientsPage(user, query) {
  const clients = readJson(dataFiles.clients);
  const search = (query.search || '').trim().toLowerCase();
  const filtered = clients.filter(client => {
    if (!search) return true;
    return [client.companyName, client.contactPerson, client.phone, client.email]
      .filter(Boolean)
      .some(value => value.toLowerCase().includes(search));
  });

  const rows = filtered.map(client => `
    <tr>
      <td><a href="/clients/${client.id}">${escapeHtml(client.companyName)}</a></td>
      <td>${escapeHtml(client.contactPerson)}</td>
      <td>${escapeHtml(client.phone)}</td>
      <td>${escapeHtml(client.email)}</td>
      <td>${formatDate(client.createdAt)}</td>
      <td class="actions-cell">
        <a class="text-link" href="/clients/${client.id}/edit">Изменить</a>
        <form method="POST" action="/clients/${client.id}/delete" onsubmit="return confirm('Удалить клиента?')">
          <button class="text-link danger-link" type="submit">Удалить</button>
        </form>
      </td>
    </tr>
  `).join('') || `<tr><td colspan="6" class="muted">Клиенты не найдены</td></tr>`;

  return listPageWrapper({
    title: 'Клиенты',
    user,
    active: '/clients',
    toolbar: `
      <div class="toolbar">
        <form class="inline-form" method="GET" action="/clients">
          <input name="search" placeholder="Поиск по клиентам" value="${escapeHtml(query.search || '')}" />
          <button class="button button-small button-outline" type="submit">Найти</button>
        </form>
        <a class="button button-small" href="/clients/new">Добавить клиента</a>
      </div>
    `,
    table: `
      <div class="table-wrap">
        <table>
          <thead>
            <tr>
              <th>Организация</th>
              <th>Контактное лицо</th>
              <th>Телефон</th>
              <th>Email</th>
              <th>Дата</th>
              <th></th>
            </tr>
          </thead>
          <tbody>${rows}</tbody>
        </table>
      </div>
    `
  });
}

function clientFormPage(user, client = null, error = '') {
  const isEdit = !!client;
  const content = `
    <section class="panel panel-narrow">
      <div class="panel-head">
        <h2>${isEdit ? 'Изменение клиента' : 'Новый клиент'}</h2>
      </div>
      ${error ? `<div class="alert danger">${escapeHtml(error)}</div>` : ''}
      <form class="form-grid" method="POST" action="${isEdit ? `/clients/${client.id}/edit` : '/clients/new'}">
        <div>
          <label>Наименование организации</label>
          <input name="company_name" required value="${escapeHtml(client?.companyName || '')}" />
        </div>
        <div>
          <label>Контактное лицо</label>
          <input name="contact_person" required value="${escapeHtml(client?.contactPerson || '')}" />
        </div>
        <div>
          <label>Телефон</label>
          <input name="phone" required value="${escapeHtml(client?.phone || '')}" />
        </div>
        <div>
          <label>Email</label>
          <input type="email" name="email" required value="${escapeHtml(client?.email || '')}" />
        </div>
        <div class="full-span">
          <label>Адрес</label>
          <input name="address" value="${escapeHtml(client?.address || '')}" />
        </div>
        <div class="full-span">
          <label>Комментарий</label>
          <textarea name="comment">${escapeHtml(client?.comment || '')}</textarea>
        </div>
        <div class="full-span actions-row">
          <button class="button" type="submit">${isEdit ? 'Сохранить изменения' : 'Создать клиента'}</button>
          <a class="button button-outline" href="/clients">Назад</a>
        </div>
      </form>
    </section>
  `;
  return pageLayout({
    title: isEdit ? 'Изменение клиента' : 'Новый клиент',
    content,
    user,
    active: '/clients'
  });
}

function clientDetailsPage(user, client) {
  const requests = readJson(dataFiles.requests).filter(r => r.clientId === client.id);
  const services = readJson(dataFiles.services);

  const content = `
    <section class="panel">
      <div class="panel-head panel-head-wrap">
        <div>
          <h2>${escapeHtml(client.companyName)}</h2>
          <p class="muted">Карточка клиента</p>
        </div>
        <div class="toolbar">
          <a class="button button-small" href="/clients/${client.id}/edit">Изменить</a>
          <a class="button button-small button-outline" href="/requests/new?client_id=${client.id}">Новая заявка</a>
        </div>
      </div>

      <div class="details-grid">
        <article class="detail-card">
          <span class="detail-label">Контактное лицо</span>
          <strong>${escapeHtml(client.contactPerson)}</strong>
        </article>
        <article class="detail-card">
          <span class="detail-label">Телефон</span>
          <strong>${escapeHtml(client.phone)}</strong>
        </article>
        <article class="detail-card">
          <span class="detail-label">Email</span>
          <strong>${escapeHtml(client.email)}</strong>
        </article>
        <article class="detail-card">
          <span class="detail-label">Адрес</span>
          <strong>${escapeHtml(client.address || '—')}</strong>
        </article>
      </div>

      <div class="panel inset-panel">
        <h3>Комментарий</h3>
        <p>${escapeHtml(client.comment || 'Комментарий отсутствует')}</p>
      </div>

      <div class="panel inset-panel">
        <div class="panel-head">
          <h3>Заявки клиента</h3>
        </div>
        <div class="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Номер</th>
                <th>Услуга</th>
                <th>Статус</th>
                <th>Дата</th>
              </tr>
            </thead>
            <tbody>
              ${requests.map(request => {
                const service = services.find(s => s.id === request.serviceId);
                return `
                  <tr>
                    <td><a href="/requests/${request.id}">${escapeHtml(request.number)}</a></td>
                    <td>${escapeHtml(service ? service.name : '—')}</td>
                    <td><span class="status-badge ${statusClass(request.status)}">${escapeHtml(request.status)}</span></td>
                    <td>${formatDate(request.createdAt)}</td>
                  </tr>
                `;
              }).join('') || '<tr><td colspan="4" class="muted">У клиента пока нет заявок</td></tr>'}
            </tbody>
          </table>
        </div>
      </div>
    </section>
  `;
  return pageLayout({ title: client.companyName, content, user, active: '/clients' });
}

function renderRequestsPage(user, query) {
  const clients = readJson(dataFiles.clients);
  const services = readJson(dataFiles.services);
  const users = readJson(dataFiles.users);

  const statusFilter = (query.status || '').trim().toLowerCase();
  const search = (query.search || '').trim().toLowerCase();
  const serviceFilter = query.service_id || '';

  let requests = readJson(dataFiles.requests);

  requests = requests.filter(request => {
    const client = clients.find(c => c.id === request.clientId);
    const service = services.find(s => s.id === request.serviceId);
    const matchesStatus = !statusFilter || (request.status || '').toLowerCase() === statusFilter;
    const matchesService = !serviceFilter || request.serviceId === serviceFilter;
    const matchesSearch = !search || [
      request.number,
      request.description,
      client?.companyName,
      client?.contactPerson,
      service?.name
    ].filter(Boolean).some(value => value.toLowerCase().includes(search));
    return matchesStatus && matchesService && matchesSearch;
  });

  requests.sort((a, b) => new Date(b.createdAt) - new Date(a.createdAt));

  const rows = requests.map(request => {
    const client = clients.find(c => c.id === request.clientId);
    const service = services.find(s => s.id === request.serviceId);
    const manager = users.find(u => u.id === request.managerId);
    return `
      <tr>
        <td><a href="/requests/${request.id}">${escapeHtml(request.number)}</a></td>
        <td>${escapeHtml(client ? client.companyName : '—')}</td>
        <td>${escapeHtml(service ? service.name : '—')}</td>
        <td>${escapeHtml(manager ? manager.fullname : '—')}</td>
        <td><span class="status-badge ${statusClass(request.status)}">${escapeHtml(request.status)}</span></td>
        <td>${formatDate(request.createdAt)}</td>
        <td class="actions-cell">
          <a class="text-link" href="/requests/${request.id}/edit">Изменить</a>
          <form method="POST" action="/requests/${request.id}/delete" onsubmit="return confirm('Удалить заявку?')">
            <button class="text-link danger-link" type="submit">Удалить</button>
          </form>
        </td>
      </tr>
    `;
  }).join('') || `<tr><td colspan="7" class="muted">Заявки не найдены</td></tr>`;

  const statusOptions = ['', 'Новая', 'В обработке', 'Согласование', 'В работе', 'Завершена', 'Отклонена'];

  return listPageWrapper({
    title: 'Заявки',
    user,
    active: '/requests',
    toolbar: `
      <div class="toolbar toolbar-wrap">
        <form class="inline-form filters-form" method="GET" action="/requests">
          <input name="search" placeholder="Поиск по заявкам" value="${escapeHtml(query.search || '')}" />
          <select name="status">
            ${statusOptions.map(status => `<option value="${escapeHtml(status)}" ${String(query.status || '') === status ? 'selected' : ''}>${status || 'Все статусы'}</option>`).join('')}
          </select>
          <select name="service_id">
            <option value="">Все услуги</option>
            ${services.map(service => `<option value="${service.id}" ${serviceFilter === service.id ? 'selected' : ''}>${escapeHtml(service.name)}</option>`).join('')}
          </select>
          <button class="button button-small button-outline" type="submit">Применить</button>
        </form>
        <a class="button button-small" href="/requests/new">Создать заявку</a>
      </div>
    `,
    table: `
      <div class="table-wrap">
        <table>
          <thead>
            <tr>
              <th>Номер</th>
              <th>Клиент</th>
              <th>Услуга</th>
              <th>Ответственный</th>
              <th>Статус</th>
              <th>Дата</th>
              <th></th>
            </tr>
          </thead>
          <tbody>${rows}</tbody>
        </table>
      </div>
    `
  });
}

function requestFormPage(user, request = null, error = '', defaultClientId = '') {
  const isEdit = !!request;
  const clients = readJson(dataFiles.clients);
  const services = readJson(dataFiles.services);
  const users = readJson(dataFiles.users);
  const managers = users.filter(u => ['admin', 'manager'].includes(u.role));
  const statuses = ['Новая', 'В обработке', 'Согласование', 'В работе', 'Завершена', 'Отклонена'];

  const selectedClientId = request?.clientId || defaultClientId || '';
  const selectedServiceId = request?.serviceId || '';
  const selectedManagerId = request?.managerId || user.id;

  const content = `
    <section class="panel panel-narrow">
      <div class="panel-head">
        <h2>${isEdit ? 'Изменение заявки' : 'Новая заявка'}</h2>
      </div>
      ${error ? `<div class="alert danger">${escapeHtml(error)}</div>` : ''}
      <form class="form-grid" method="POST" action="${isEdit ? `/requests/${request.id}/edit` : '/requests/new'}">
        <div>
          <label>Клиент</label>
          <select name="client_id" required>
            <option value="">Выберите клиента</option>
            ${clients.map(client => `<option value="${client.id}" ${selectedClientId === client.id ? 'selected' : ''}>${escapeHtml(client.companyName)}</option>`).join('')}
          </select>
        </div>
        <div>
          <label>Услуга</label>
          <select name="service_id" required>
            <option value="">Выберите услугу</option>
            ${services.map(service => `<option value="${service.id}" ${selectedServiceId === service.id ? 'selected' : ''}>${escapeHtml(service.name)}</option>`).join('')}
          </select>
        </div>
        <div>
          <label>Ответственный</label>
          <select name="manager_id" required>
            ${managers.map(manager => `<option value="${manager.id}" ${selectedManagerId === manager.id ? 'selected' : ''}>${escapeHtml(manager.fullname)}</option>`).join('')}
          </select>
        </div>
        <div>
          <label>Статус</label>
          <select name="status" required>
            ${statuses.map(status => `<option value="${status}" ${String(request?.status || 'Новая') === status ? 'selected' : ''}>${status}</option>`).join('')}
          </select>
        </div>
        <div>
          <label>Планируемая дата завершения</label>
          <input type="date" name="planned_date" value="${escapeHtml(request?.plannedDate || '')}" />
        </div>
        <div class="full-span">
          <label>Описание обращения</label>
          <textarea name="description" required>${escapeHtml(request?.description || '')}</textarea>
        </div>
        <div class="full-span">
          <label>Комментарий</label>
          <textarea name="comment">${escapeHtml(request?.comment || '')}</textarea>
        </div>
        <div class="full-span actions-row">
          <button class="button" type="submit">${isEdit ? 'Сохранить изменения' : 'Создать заявку'}</button>
          <a class="button button-outline" href="/requests">Назад</a>
        </div>
      </form>
    </section>
  `;
  return pageLayout({
    title: isEdit ? 'Изменение заявки' : 'Новая заявка',
    content,
    user,
    active: '/requests'
  });
}

function requestDetailsPage(user, request) {
  const clients = readJson(dataFiles.clients);
  const services = readJson(dataFiles.services);
  const users = readJson(dataFiles.users);

  const client = clients.find(c => c.id === request.clientId);
  const service = services.find(s => s.id === request.serviceId);
  const manager = users.find(u => u.id === request.managerId);

  const historyItems = (request.statusHistory || []).map(item => `
    <li class="timeline-item">
      <div class="timeline-marker"></div>
      <div class="timeline-content">
        <strong>${escapeHtml(item.newStatus)}</strong>
        <p>${escapeHtml(item.note || 'Статус обновлен')}</p>
        <span class="muted">${formatDateTime(item.changedAt)} · ${escapeHtml(item.changedByName || 'Система')}</span>
      </div>
    </li>
  `).join('') || '<li class="muted">История изменений пока отсутствует</li>';

  const content = `
    <section class="panel">
      <div class="panel-head panel-head-wrap">
        <div>
          <h2>${escapeHtml(request.number)}</h2>
          <p class="muted">Карточка заявки</p>
        </div>
        <div class="toolbar">
          <a class="button button-small" href="/requests/${request.id}/edit">Изменить</a>
          <a class="button button-small button-outline" href="/requests">К списку</a>
        </div>
      </div>

      <div class="details-grid">
        <article class="detail-card">
          <span class="detail-label">Клиент</span>
          <strong>${escapeHtml(client ? client.companyName : '—')}</strong>
        </article>
        <article class="detail-card">
          <span class="detail-label">Услуга</span>
          <strong>${escapeHtml(service ? service.name : '—')}</strong>
        </article>
        <article class="detail-card">
          <span class="detail-label">Ответственный</span>
          <strong>${escapeHtml(manager ? manager.fullname : '—')}</strong>
        </article>
        <article class="detail-card">
          <span class="detail-label">Статус</span>
          <strong><span class="status-badge ${statusClass(request.status)}">${escapeHtml(request.status)}</span></strong>
        </article>
      </div>

      <div class="panel inset-panel">
        <h3>Описание</h3>
        <p>${escapeHtml(request.description)}</p>
      </div>

      <div class="panel inset-panel">
        <div class="details-grid">
          <article class="detail-card">
            <span class="detail-label">Дата создания</span>
            <strong>${formatDate(request.createdAt)}</strong>
          </article>
          <article class="detail-card">
            <span class="detail-label">Планируемая дата завершения</span>
            <strong>${request.plannedDate ? formatDate(request.plannedDate) : '—'}</strong>
          </article>
        </div>
        <h3>Комментарий</h3>
        <p>${escapeHtml(request.comment || 'Комментарий отсутствует')}</p>
      </div>

      <div class="panel inset-panel">
        <h3>История статусов</h3>
        <ul class="timeline">${historyItems}</ul>
      </div>
    </section>
  `;
  return pageLayout({ title: request.number, content, user, active: '/requests' });
}

function renderServicesPage(user) {
  const services = readJson(dataFiles.services);
  const rows = services.map(service => `
    <tr>
      <td>${escapeHtml(service.name)}</td>
      <td>${escapeHtml(service.description)}</td>
      <td>${formatDate(service.createdAt)}</td>
      <td class="actions-cell">
        ${user.role === 'admin' ? `
          <a class="text-link" href="/services/${service.id}/edit">Изменить</a>
          <form method="POST" action="/services/${service.id}/delete" onsubmit="return confirm('Удалить услугу?')">
            <button class="text-link danger-link" type="submit">Удалить</button>
          </form>
        ` : '<span class="muted">Только просмотр</span>'}
      </td>
    </tr>
  `).join('') || `<tr><td colspan="4" class="muted">Услуги не найдены</td></tr>`;

  return listPageWrapper({
    title: 'Услуги',
    user,
    active: '/services',
    toolbar: user.role === 'admin'
      ? `<div class="toolbar"><a class="button button-small" href="/services/new">Добавить услугу</a></div>`
      : '',
    table: `
      <div class="table-wrap">
        <table>
          <thead>
            <tr>
              <th>Наименование</th>
              <th>Описание</th>
              <th>Дата</th>
              <th></th>
            </tr>
          </thead>
          <tbody>${rows}</tbody>
        </table>
      </div>
    `
  });
}

function serviceFormPage(user, service = null, error = '') {
  const isEdit = !!service;
  const content = `
    <section class="panel panel-narrow">
      <div class="panel-head">
        <h2>${isEdit ? 'Изменение услуги' : 'Новая услуга'}</h2>
      </div>
      ${error ? `<div class="alert danger">${escapeHtml(error)}</div>` : ''}
      <form class="form-grid" method="POST" action="${isEdit ? `/services/${service.id}/edit` : '/services/new'}">
        <div class="full-span">
          <label>Наименование услуги</label>
          <input name="name" required value="${escapeHtml(service?.name || '')}" />
        </div>
        <div class="full-span">
          <label>Описание</label>
          <textarea name="description" required>${escapeHtml(service?.description || '')}</textarea>
        </div>
        <div class="full-span actions-row">
          <button class="button" type="submit">${isEdit ? 'Сохранить изменения' : 'Добавить услугу'}</button>
          <a class="button button-outline" href="/services">Назад</a>
        </div>
      </form>
    </section>
  `;
  return pageLayout({ title: isEdit ? 'Изменение услуги' : 'Новая услуга', content, user, active: '/services' });
}

function renderUsersPage(user) {
  const users = readJson(dataFiles.users);
  const rows = users.map(item => `
    <tr>
      <td>${escapeHtml(item.fullname)}</td>
      <td>${escapeHtml(item.login)}</td>
      <td>${item.role === 'admin' ? 'Администратор' : 'Менеджер'}</td>
      <td>${formatDate(item.createdAt)}</td>
      <td class="actions-cell">
        <a class="text-link" href="/users/${item.id}/edit">Изменить</a>
        ${item.id !== user.id ? `
          <form method="POST" action="/users/${item.id}/delete" onsubmit="return confirm('Удалить пользователя?')">
            <button class="text-link danger-link" type="submit">Удалить</button>
          </form>
        ` : ''}
      </td>
    </tr>
  `).join('');

  return listPageWrapper({
    title: 'Пользователи',
    user,
    active: '/users',
    toolbar: `<div class="toolbar"><a class="button button-small" href="/users/new">Добавить пользователя</a></div>`,
    table: `
      <div class="table-wrap">
        <table>
          <thead>
            <tr>
              <th>ФИО</th>
              <th>Логин</th>
              <th>Роль</th>
              <th>Дата</th>
              <th></th>
            </tr>
          </thead>
          <tbody>${rows}</tbody>
        </table>
      </div>
    `
  });
}

function userFormPage(user, edited = null, error = '') {
  const isEdit = !!edited;
  const content = `
    <section class="panel panel-narrow">
      <div class="panel-head">
        <h2>${isEdit ? 'Изменение пользователя' : 'Новый пользователь'}</h2>
      </div>
      ${error ? `<div class="alert danger">${escapeHtml(error)}</div>` : ''}
      <form class="form-grid" method="POST" action="${isEdit ? `/users/${edited.id}/edit` : '/users/new'}">
        <div>
          <label>ФИО</label>
          <input name="fullname" required value="${escapeHtml(edited?.fullname || '')}" />
        </div>
        <div>
          <label>Логин</label>
          <input name="login" required value="${escapeHtml(edited?.login || '')}" />
        </div>
        <div>
          <label>Роль</label>
          <select name="role" required>
            <option value="admin" ${edited?.role === 'admin' ? 'selected' : ''}>Администратор</option>
            <option value="manager" ${edited?.role === 'manager' || !edited ? 'selected' : ''}>Менеджер</option>
          </select>
        </div>
        <div>
          <label>${isEdit ? 'Новый пароль' : 'Пароль'}</label>
          <input type="password" name="password" ${isEdit ? '' : 'required'} />
        </div>
        <div class="full-span actions-row">
          <button class="button" type="submit">${isEdit ? 'Сохранить изменения' : 'Создать пользователя'}</button>
          <a class="button button-outline" href="/users">Назад</a>
        </div>
      </form>
    </section>
  `;
  return pageLayout({ title: isEdit ? 'Изменение пользователя' : 'Новый пользователь', content, user, active: '/users' });
}

function notFoundPage() {
  const content = `
    <div class="login-wrap">
      <div class="login-card panel">
        <h1>Страница не найдена</h1>
        <p class="muted">Запрошенный раздел отсутствует или был перемещен.</p>
        <a class="button" href="/">На главную</a>
      </div>
    </div>
  `;
  return pageLayout({ title: '404', content });
}

function unauthorizedPage() {
  const content = `
    <div class="login-wrap">
      <div class="login-card panel">
        <h1>Доступ ограничен</h1>
        <p class="muted">Для просмотра этой страницы необходима авторизация.</p>
        <a class="button" href="/login">Войти</a>
      </div>
    </div>
  `;
  return pageLayout({ title: 'Авторизация', content });
}

function normalizeDateValue(value) {
  if (!value) return '';
  const match = String(value).trim().match(/^(\d{4})-(\d{2})-(\d{2})$/);
  if (!match) return '';

  const year = Number(match[1]);
  const month = Number(match[2]);
  const day = Number(match[3]);
  const date = new Date(Date.UTC(year, month - 1, day));

  if (
    date.getUTCFullYear() !== year ||
    date.getUTCMonth() !== month - 1 ||
    date.getUTCDate() !== day
  ) {
    return '';
  }

  return `${match[1]}-${match[2]}-${match[3]}`;
}

function buildRequestNumber() {
  const stamp = Date.now().toString().slice(-6);
  const rnd = Math.floor(Math.random() * 900 + 100);
  return `REQ-${stamp}${rnd}`;
}

function ensureAuth(req, res) {
  const user = getCurrentUser(req);
  if (!user) {
    sendHtml(res, unauthorizedPage(), 401);
    return null;
  }
  return user;
}

function ensureAdmin(user, res) {
  if (!user || user.role !== 'admin') {
    sendHtml(res, pageLayout({
      title: 'Недостаточно прав',
      content: `<div class="login-wrap"><div class="login-card panel"><h1>Недостаточно прав</h1><p class="muted">Этот раздел доступен только администратору.</p><a class="button" href="/dashboard">Вернуться</a></div></div>`,
      user
    }), 403);
    return false;
  }
  return true;
}

async function handleRequest(req, res) {
  try {
    const urlObj = new URL(req.url, `http://${req.headers.host}`);
    const pathname = urlObj.pathname;

    if (pathname.startsWith('/public/')) {
      if (serveStatic(req, res, pathname)) return;
      sendHtml(res, notFoundPage(), 404);
      return;
    }

    if (req.method === 'GET' && pathname === '/') {
      const services = readJson(dataFiles.services);
      const message = urlObj.searchParams.get('notice') || '';
      sendHtml(res, publicHomePage(services, { notice: message }));
      return;
    }

    if (req.method === 'POST' && pathname === '/public-request') {
      const body = await readBody(req);
      const services = readJson(dataFiles.services);
      const service = services.find(item => item.id === body.service_id);
      const normalizedPhone = normalizePhoneValue(body.phone);
      const plannedDate = normalizeDateValue(body.planned_date);
      if (!body.company_name || !body.contact_person || !body.phone || !body.email || !body.description || !body.planned_date || !service) {
        sendHtml(res, publicHomePage(services, {
          error: PUBLIC_FORM_REQUIRED_MESSAGE,
          formData: body
        }), 400);
        return;
      }

      if (!normalizedPhone) {
        sendHtml(res, publicHomePage(services, {
          error: INVALID_PHONE_MESSAGE,
          formData: body
        }), 400);
        return;
      }

      if (!plannedDate) {
        sendHtml(res, publicHomePage(services, {
          error: INVALID_DATE_MESSAGE,
          formData: body
        }), 400);
        return;
      }

      if (plannedDate < todayDateValue()) {
        sendHtml(res, publicHomePage(services, {
          error: PAST_DATE_MESSAGE,
          formData: body
        }), 400);
        return;
      }

      const clients = readJson(dataFiles.clients);
      const requests = readJson(dataFiles.requests);
      let client = clients.find(item => item.email.toLowerCase() === String(body.email).toLowerCase() && item.companyName.toLowerCase() === String(body.company_name).toLowerCase());

      if (!client) {
        client = {
          id: createId(),
          companyName: String(body.company_name).trim(),
          contactPerson: String(body.contact_person).trim(),
          phone: normalizedPhone,
          email: String(body.email).trim(),
          address: '',
          comment: '',
          createdAt: nowIso()
        };
        clients.push(client);
        writeJson(dataFiles.clients, clients);
      }

      const request = {
        id: createId(),
        number: buildRequestNumber(),
        clientId: client.id,
        serviceId: service.id,
        managerId: readJson(dataFiles.users)[0]?.id || '',
        description: String(body.description).trim(),
        status: 'Новая',
        comment: '',
        plannedDate,
        createdAt: nowIso(),
        statusHistory: [{
          changedAt: nowIso(),
          oldStatus: '',
          newStatus: 'Новая',
          note: 'Заявка зарегистрирована через публичную форму',
          changedByName: 'Система'
        }]
      };

      requests.push(request);
      writeJson(dataFiles.requests, requests);
      sendRedirect(res, '/?notice=' + encodeURIComponent('Заявка успешно отправлена и зарегистрирована в системе.'));
      return;
    }

    if (req.method === 'GET' && pathname === '/login') {
      if (getCurrentUser(req)) {
        sendRedirect(res, '/dashboard');
        return;
      }
      sendHtml(res, loginPage());
      return;
    }

    if (req.method === 'POST' && pathname === '/login') {
      const body = await readBody(req);
      const users = readJson(dataFiles.users);
      const user = users.find(item => item.login === String(body.login || '').trim());
      if (!user || !verifyPassword(String(body.password || ''), user)) {
        sendHtml(res, loginPage('Неверный логин или пароль.'), 401);
        return;
      }
      createSession(res, user.id);
      sendRedirect(res, '/dashboard');
      return;
    }

    if (req.method === 'POST' && pathname === '/logout') {
      destroySession(req, res);
      sendRedirect(res, '/login');
      return;
    }

    const user = ensureAuth(req, res);
    if (!user) return;

    if (req.method === 'GET' && pathname === '/dashboard') {
      sendHtml(res, dashboardPage(user));
      return;
    }

    if (req.method === 'GET' && pathname === '/clients') {
      const query = Object.fromEntries(urlObj.searchParams.entries());
      sendHtml(res, renderClientsPage(user, query));
      return;
    }

    if (req.method === 'GET' && pathname === '/clients/new') {
      sendHtml(res, clientFormPage(user));
      return;
    }

    if (req.method === 'POST' && pathname === '/clients/new') {
      const body = await readBody(req);
      const clients = readJson(dataFiles.clients);
      const exists = clients.some(client => client.email.toLowerCase() === String(body.email).trim().toLowerCase());
      if (exists) {
        sendHtml(res, clientFormPage(user, null, 'Клиент с таким email уже существует.'), 400);
        return;
      }
      clients.push({
        id: createId(),
        companyName: String(body.company_name || '').trim(),
        contactPerson: String(body.contact_person || '').trim(),
        phone: String(body.phone || '').trim(),
        email: String(body.email || '').trim(),
        address: String(body.address || '').trim(),
        comment: String(body.comment || '').trim(),
        createdAt: nowIso()
      });
      writeJson(dataFiles.clients, clients);
      sendRedirect(res, '/clients');
      return;
    }

    const clientEditMatch = pathname.match(/^\/clients\/([^/]+)\/edit$/);
    if (clientEditMatch && req.method === 'GET') {
      const clients = readJson(dataFiles.clients);
      const client = clients.find(item => item.id === clientEditMatch[1]);
      if (!client) {
        sendHtml(res, notFoundPage(), 404);
        return;
      }
      sendHtml(res, clientFormPage(user, client));
      return;
    }

    if (clientEditMatch && req.method === 'POST') {
      const body = await readBody(req);
      const clients = readJson(dataFiles.clients);
      const client = clients.find(item => item.id === clientEditMatch[1]);
      if (!client) {
        sendHtml(res, notFoundPage(), 404);
        return;
      }
      client.companyName = String(body.company_name || '').trim();
      client.contactPerson = String(body.contact_person || '').trim();
      client.phone = String(body.phone || '').trim();
      client.email = String(body.email || '').trim();
      client.address = String(body.address || '').trim();
      client.comment = String(body.comment || '').trim();
      writeJson(dataFiles.clients, clients);
      sendRedirect(res, `/clients/${client.id}`);
      return;
    }

    const clientDeleteMatch = pathname.match(/^\/clients\/([^/]+)\/delete$/);
    if (clientDeleteMatch && req.method === 'POST') {
      let clients = readJson(dataFiles.clients);
      let requests = readJson(dataFiles.requests);
      clients = clients.filter(item => item.id !== clientDeleteMatch[1]);
      requests = requests.filter(item => item.clientId !== clientDeleteMatch[1]);
      writeJson(dataFiles.clients, clients);
      writeJson(dataFiles.requests, requests);
      sendRedirect(res, '/clients');
      return;
    }

    const clientDetailsMatch = pathname.match(/^\/clients\/([^/]+)$/);
    if (clientDetailsMatch && req.method === 'GET') {
      const clients = readJson(dataFiles.clients);
      const client = clients.find(item => item.id === clientDetailsMatch[1]);
      if (!client) {
        sendHtml(res, notFoundPage(), 404);
        return;
      }
      sendHtml(res, clientDetailsPage(user, client));
      return;
    }

    if (req.method === 'GET' && pathname === '/requests') {
      const query = Object.fromEntries(urlObj.searchParams.entries());
      sendHtml(res, renderRequestsPage(user, query));
      return;
    }

    if (req.method === 'GET' && pathname === '/requests/new') {
      sendHtml(res, requestFormPage(user, null, '', urlObj.searchParams.get('client_id') || ''));
      return;
    }

    if (req.method === 'POST' && pathname === '/requests/new') {
      const body = await readBody(req);
      const requests = readJson(dataFiles.requests);
      requests.push({
        id: createId(),
        number: buildRequestNumber(),
        clientId: String(body.client_id || ''),
        serviceId: String(body.service_id || ''),
        managerId: String(body.manager_id || user.id),
        description: String(body.description || '').trim(),
        status: String(body.status || 'Новая').trim(),
        comment: String(body.comment || '').trim(),
        plannedDate: normalizeDateValue(body.planned_date),
        createdAt: nowIso(),
        statusHistory: [{
          changedAt: nowIso(),
          oldStatus: '',
          newStatus: String(body.status || 'Новая').trim(),
          note: 'Заявка создана в административной панели',
          changedByName: user.fullname
        }]
      });
      writeJson(dataFiles.requests, requests);
      sendRedirect(res, '/requests');
      return;
    }

    const requestEditMatch = pathname.match(/^\/requests\/([^/]+)\/edit$/);
    if (requestEditMatch && req.method === 'GET') {
      const requests = readJson(dataFiles.requests);
      const request = requests.find(item => item.id === requestEditMatch[1]);
      if (!request) {
        sendHtml(res, notFoundPage(), 404);
        return;
      }
      sendHtml(res, requestFormPage(user, request));
      return;
    }

    if (requestEditMatch && req.method === 'POST') {
      const body = await readBody(req);
      const requests = readJson(dataFiles.requests);
      const request = requests.find(item => item.id === requestEditMatch[1]);
      if (!request) {
        sendHtml(res, notFoundPage(), 404);
        return;
      }
      const newStatus = String(body.status || 'Новая').trim();
      if (request.status !== newStatus) {
        request.statusHistory = request.statusHistory || [];
        request.statusHistory.push({
          changedAt: nowIso(),
          oldStatus: request.status,
          newStatus,
          note: 'Статус заявки обновлен пользователем',
          changedByName: user.fullname
        });
      }
      request.clientId = String(body.client_id || '');
      request.serviceId = String(body.service_id || '');
      request.managerId = String(body.manager_id || user.id);
      request.description = String(body.description || '').trim();
      request.status = newStatus;
      request.comment = String(body.comment || '').trim();
      request.plannedDate = normalizeDateValue(body.planned_date);
      writeJson(dataFiles.requests, requests);
      sendRedirect(res, `/requests/${request.id}`);
      return;
    }

    const requestDeleteMatch = pathname.match(/^\/requests\/([^/]+)\/delete$/);
    if (requestDeleteMatch && req.method === 'POST') {
      let requests = readJson(dataFiles.requests);
      requests = requests.filter(item => item.id !== requestDeleteMatch[1]);
      writeJson(dataFiles.requests, requests);
      sendRedirect(res, '/requests');
      return;
    }

    const requestDetailsMatch = pathname.match(/^\/requests\/([^/]+)$/);
    if (requestDetailsMatch && req.method === 'GET') {
      const requests = readJson(dataFiles.requests);
      const request = requests.find(item => item.id === requestDetailsMatch[1]);
      if (!request) {
        sendHtml(res, notFoundPage(), 404);
        return;
      }
      sendHtml(res, requestDetailsPage(user, request));
      return;
    }

    if (req.method === 'GET' && pathname === '/services') {
      sendHtml(res, renderServicesPage(user));
      return;
    }

    if (req.method === 'GET' && pathname === '/services/new') {
      if (!ensureAdmin(user, res)) return;
      sendHtml(res, serviceFormPage(user));
      return;
    }

    if (req.method === 'POST' && pathname === '/services/new') {
      if (!ensureAdmin(user, res)) return;
      const body = await readBody(req);
      const services = readJson(dataFiles.services);
      services.push({
        id: createId(),
        name: String(body.name || '').trim(),
        description: String(body.description || '').trim(),
        createdAt: nowIso()
      });
      writeJson(dataFiles.services, services);
      sendRedirect(res, '/services');
      return;
    }

    const serviceEditMatch = pathname.match(/^\/services\/([^/]+)\/edit$/);
    if (serviceEditMatch && req.method === 'GET') {
      if (!ensureAdmin(user, res)) return;
      const services = readJson(dataFiles.services);
      const service = services.find(item => item.id === serviceEditMatch[1]);
      if (!service) {
        sendHtml(res, notFoundPage(), 404);
        return;
      }
      sendHtml(res, serviceFormPage(user, service));
      return;
    }

    if (serviceEditMatch && req.method === 'POST') {
      if (!ensureAdmin(user, res)) return;
      const body = await readBody(req);
      const services = readJson(dataFiles.services);
      const service = services.find(item => item.id === serviceEditMatch[1]);
      if (!service) {
        sendHtml(res, notFoundPage(), 404);
        return;
      }
      service.name = String(body.name || '').trim();
      service.description = String(body.description || '').trim();
      writeJson(dataFiles.services, services);
      sendRedirect(res, '/services');
      return;
    }

    const serviceDeleteMatch = pathname.match(/^\/services\/([^/]+)\/delete$/);
    if (serviceDeleteMatch && req.method === 'POST') {
      if (!ensureAdmin(user, res)) return;
      let services = readJson(dataFiles.services);
      services = services.filter(item => item.id !== serviceDeleteMatch[1]);
      writeJson(dataFiles.services, services);
      sendRedirect(res, '/services');
      return;
    }

    if (pathname === '/users') {
      if (!ensureAdmin(user, res)) return;
      if (req.method === 'GET') {
        sendHtml(res, renderUsersPage(user));
        return;
      }
    }

    if (pathname === '/users/new') {
      if (!ensureAdmin(user, res)) return;
      if (req.method === 'GET') {
        sendHtml(res, userFormPage(user));
        return;
      }
      if (req.method === 'POST') {
        const body = await readBody(req);
        const users = readJson(dataFiles.users);
        if (users.some(item => item.login === String(body.login || '').trim())) {
          sendHtml(res, userFormPage(user, null, 'Пользователь с таким логином уже существует.'), 400);
          return;
        }
        const salt = crypto.randomBytes(16).toString('hex');
        users.push({
          id: createId(),
          fullname: String(body.fullname || '').trim(),
          login: String(body.login || '').trim(),
          role: String(body.role || 'manager').trim(),
          salt,
          passwordHash: hashPassword(String(body.password || '').trim(), salt),
          createdAt: nowIso()
        });
        writeJson(dataFiles.users, users);
        sendRedirect(res, '/users');
        return;
      }
    }

    const userEditMatch = pathname.match(/^\/users\/([^/]+)\/edit$/);
    if (userEditMatch) {
      if (!ensureAdmin(user, res)) return;
      const users = readJson(dataFiles.users);
      const edited = users.find(item => item.id === userEditMatch[1]);
      if (!edited) {
        sendHtml(res, notFoundPage(), 404);
        return;
      }
      if (req.method === 'GET') {
        sendHtml(res, userFormPage(user, edited));
        return;
      }
      if (req.method === 'POST') {
        const body = await readBody(req);
        edited.fullname = String(body.fullname || '').trim();
        edited.login = String(body.login || '').trim();
        edited.role = String(body.role || 'manager').trim();
        if (String(body.password || '').trim()) {
          const salt = crypto.randomBytes(16).toString('hex');
          edited.salt = salt;
          edited.passwordHash = hashPassword(String(body.password || '').trim(), salt);
        }
        writeJson(dataFiles.users, users);
        sendRedirect(res, '/users');
        return;
      }
    }

    const userDeleteMatch = pathname.match(/^\/users\/([^/]+)\/delete$/);
    if (userDeleteMatch && req.method === 'POST') {
      if (!ensureAdmin(user, res)) return;
      if (userDeleteMatch[1] === user.id) {
        sendRedirect(res, '/users');
        return;
      }
      let users = readJson(dataFiles.users);
      users = users.filter(item => item.id !== userDeleteMatch[1]);
      writeJson(dataFiles.users, users);
      sendRedirect(res, '/users');
      return;
    }

    sendHtml(res, notFoundPage(), 404);
  } catch (error) {
    console.error(error);
    sendHtml(res, pageLayout({
      title: 'Ошибка',
      content: `<div class="login-wrap"><div class="login-card panel"><h1>Произошла ошибка</h1><p class="muted">${escapeHtml(error.message)}</p><a class="button" href="/">На главную</a></div></div>`
    }), 500);
  }
}

ensureData();

const server = http.createServer(handleRequest);

server.listen(PORT, HOST, () => {
  console.log(`Server started on http://${HOST}:${PORT}`);
});
