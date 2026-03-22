const express = require('express');
const cors = require('cors');
const rateLimit = require('express-rate-limit');
const basicAuth = require('express-basic-auth');
const cookieParser = require('cookie-parser');
const { randomUUID } = require('node:crypto');

const app = express();
app.use(cookieParser());

// 1. IP Filtering Middleware (Custom)
const ipFilter = (req, res, next) => {
    // Get client IP address
    const clientIp = req.ip || req.connection.remoteAddress;
    
    if (clientIp === '127.0.0.1' || clientIp === '::1' || clientIp === '::ffff:127.0.0.1') {
        next();
    } else {
        res.status(403).send('403 Forbidden: Access denied from this IP address.');
    }
};
app.use(ipFilter);

// 2. CORS Middleware
// Restrict access only to current local development
const corsOptions = {
    origin: 'http://localhost:3000',
    optionsSuccessStatus: 200
};
app.use(cors(corsOptions));

// 3. Rate Limiting Middleware
// Limit to 10 requests per minute
const apiLimiter = rateLimit({
    windowMs: 1 * 60 * 1000,
    max: 10,
    standardHeaders: true,
    legacyHeaders: false,
    message: 'Too many requests from this IP, please try again after 1 minute.'
});
app.use(apiLimiter);

// 4. Bearer Token Authentication
const BEARER_TOKEN = 'secret_key_access';

const requireBearerToken = (req, res, next) => {
    const authHeader = req.headers['authorization'];
    if (authHeader && authHeader === `Bearer ${BEARER_TOKEN}`) {
        next();
    } else {
        res.status(401).json({ error: 'Unauthorized: Invalid or missing Bearer token' });
    }
};

// Data Payload
const oilPricesData = {
    "market": "Global Energy Exchange",
    "last_updated": "2026-03-15T12:55:00Z",
    "currency": "USD",
    "data": [
      { "symbol": "WTI", "name": "West Texas Intermediate", "price": 78.45, "change": 0.12 },
      { "symbol": "BRENT", "name": "Brent Crude", "price": 82.30, "change": -0.05 },
      { "symbol": "NAT_GAS", "name": "Natural Gas", "price": 2.15, "change": 0.02 }
    ]
};

// 5. Basic Auth Configuration
const seed = randomUUID();

const basicAuthMiddleware = basicAuth({
    users: { 'admin': 'password321' },
    challenge: true,
    realm: seed.toString()
});

// Logout for Basic Auth
const checkServerInstance = (req, res, next) => {
    const clientInstance = req.cookies['server-instance'];
    if (clientInstance && clientInstance !== seed.toString()) {
        res.set('WWW-Authenticate', `Basic realm="${seed.toString()}"`);
        res.clearCookie('server-instance');
        return res.status(401).send('Invalid server instance. Please log in again.');
    }
    next();
};

const setServerInstance = (req, res, next) => {
    res.cookie('server-instance', seed.toString());
    next();
};

// Routes
app.get('/api/oil-prices', requireBearerToken, (req, res) => {
    res.json(oilPricesData);
});

app.use('/dashboard', checkServerInstance, basicAuthMiddleware, setServerInstance);
app.get('/dashboard', (req, res) => {
    const pricesHtml = oilPricesData.data.map(item => `
        <li><strong>${item.name} (${item.symbol})</strong>: $${item.price} (Change: ${item.change > 0 ? '+' : ''}${item.change})</li>
    `).join('');

    res.send(`
        <h1>Energy Dashboard</h1>
        <p>Welcome to the secure dashboard. Authentication successful!</p>
        <h2>Oil Prices - ${oilPricesData.market}</h2>
        <ul>
            ${pricesHtml}
        </ul>
        <p><a href="/logout">Logout</a></p>
    `); 
});

app.get('/logout', (req, res) => {
    res.clearCookie('server-instance');
    res.status(401).send(`
        <h2>Logged Out</h2>
        <p>Your session has been cleared.</p>
        <p><a href="/dashboard">Return to Dashboard</a></p>
    `);
});

const PORT = 3000;
app.listen(PORT, () => {
    console.log(`Server is running on http://localhost:${PORT}/dashboard`);
});