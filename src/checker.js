// Website Security Checker - passive checks only.
// Reads public response headers and the TLS certificate. No exploitation,
// no brute force, no port scanning.
import http from 'node:http';
import https from 'node:https';
import net from 'node:net';
import dns from 'node:dns/promises';

const SECURITY_HEADERS = [
    'strict-transport-security',
    'content-security-policy',
    'x-frame-options',
    'x-content-type-options',
    'referrer-policy',
    'permissions-policy',
];

function isPrivateIp(rawHost) {
    const host = String(rawHost).replace(/^\[|\]$/g, '').toLowerCase();
    if (!net.isIP(host)) return false;
    if (net.isIPv4(host)) {
        const [a, b] = host.split('.').map(Number);
        return a === 10 || a === 127 || a === 0
            || (a === 172 && b >= 16 && b <= 31)
            || (a === 192 && b === 168)
            || (a === 169 && b === 254)
            || (a === 100 && b >= 64 && b <= 127);
    }
    const h = host;
    if (h === '::1' || h === '::') return true;
    if (/^fe[89ab]/.test(h) || /^f[cd]/.test(h)) return true; // link-local fe80::/10, ULA fc00::/7
    const mapped = h.match(/^::ffff:(\d+\.\d+\.\d+\.\d+)$/) || h.match(/^::ffff:([0-9a-f]{1,4}):([0-9a-f]{1,4})$/);
    if (mapped) {
        if (mapped[2] === undefined) return isPrivateIp(mapped[1]);
        const hi = parseInt(mapped[1], 16); const lo = parseInt(mapped[2], 16);
        return isPrivateIp(`${hi >> 8}.${hi & 255}.${lo >> 8}.${lo & 255}`);
    }
    return false;
}

export function validateUrl(raw) {
    if (typeof raw !== 'string' || !raw.trim()) return { error: 'Empty URL' };
    let url;
    try {
        url = new URL(raw.trim());
    } catch {
        return { error: `Invalid URL: ${raw}` };
    }
    if (url.protocol !== 'http:' && url.protocol !== 'https:') {
        return { error: `Unsupported protocol "${url.protocol}" - only http and https are checked` };
    }
    if (url.username || url.password) {
        return { error: 'URLs with embedded credentials are not checked - remove the user:password@ part' };
    }
    const host = url.hostname.toLowerCase().replace(/^\[|\]$/g, '');
    if (host === 'localhost' || host.endsWith('.local') || isPrivateIp(host)) {
        return { error: 'Private, loopback and link-local addresses are not checked' };
    }
    return { url };
}

async function assertPublicHost(hostname) {
    const host = String(hostname).replace(/^\[|\]$/g, '');
    if (net.isIP(host)) return; // literal IPs already screened in validateUrl
    let records;
    try {
        records = await dns.lookup(host, { all: true });
    } catch {
        return; // let the request itself surface DNS errors
    }
    if (records.some((r) => isPrivateIp(r.address))) {
        throw Object.assign(new Error('Hostname resolves to a private, loopback or link-local address - not checked'), { code: 'PRIVATE_ADDRESS' });
    }
}

function requestOnce(url, timeoutMs) {
    return new Promise((resolve, reject) => {
        const lib = url.protocol === 'https:' ? https : http;
        const req = lib.request(url, {
            method: 'GET',
            headers: {
                'User-Agent': 'WebsiteSecurityChecker/1.0 (+https://apify.com/store)',
                Accept: 'text/html,*/*;q=0.8',
            },
            timeout: timeoutMs,
        }, (res) => {
            const socket = res.socket;
            let tls = null;
            if (url.protocol === 'https:' && socket && typeof socket.getPeerCertificate === 'function') {
                const cert = socket.getPeerCertificate();
                if (cert && cert.valid_to) {
                    const validTo = new Date(cert.valid_to);
                    tls = {
                        protocol: typeof socket.getProtocol === 'function' ? socket.getProtocol() : null,
                        cipher: typeof socket.getCipher === 'function' ? socket.getCipher()?.name ?? null : null,
                        issuer: cert.issuer?.O || cert.issuer?.CN || null,
                        subject: cert.subject?.CN || null,
                        validFrom: new Date(cert.valid_from).toISOString(),
                        validTo: validTo.toISOString(),
                        daysRemaining: Math.floor((validTo - Date.now()) / 86400000),
                    };
                }
            }
            const out = { statusCode: res.statusCode, headers: res.headers, tls };
            res.destroy();
            resolve(out);
        });
        req.on('timeout', () => {
            req.destroy(Object.assign(new Error(`Request timed out after ${timeoutMs} ms`), { code: 'TIMEOUT' }));
        });
        req.on('error', reject);
        req.end();
    });
}

function assessHeader(name, value, isHttps) {
    if (!value) {
        return { present: false, value: null, status: 'missing', points: 0 };
    }
    const v = String(value);
    const lower = v.toLowerCase();
    let status = 'ok';
    let points = 10;
    if (name === 'strict-transport-security') {
        const m = lower.match(/max-age=(\d+)/);
        const maxAge = m ? Number(m[1]) : 0;
        if (!isHttps) { status = 'warning'; points = 3; }
        else if (maxAge < 31536000) { status = 'warning'; points = 6; }
        else if (!lower.includes('includesubdomains')) { status = 'warning'; points = 8; }
    } else if (name === 'content-security-policy') {
        if (lower.includes("'unsafe-inline'") || lower.includes("'unsafe-eval'")) { status = 'warning'; points = 6; }
        if (!lower.includes('default-src') && !lower.includes('script-src')) { status = 'warning'; points = Math.min(points, 7); }
    } else if (name === 'x-frame-options') {
        if (!/^(deny|sameorigin)$/.test(lower.trim())) { status = 'warning'; points = 5; }
    } else if (name === 'x-content-type-options') {
        if (lower.trim() !== 'nosniff') { status = 'warning'; points = 5; }
    } else if (name === 'referrer-policy') {
        if (lower.includes('unsafe-url')) { status = 'warning'; points = 3; }
        else if (!/(strict-origin|same-origin|no-referrer)/.test(lower)) { status = 'warning'; points = 7; }
    }
    return { present: true, value: v, status, points };
}

const HEADER_LABELS = {
    'strict-transport-security': 'Strict-Transport-Security',
    'content-security-policy': 'Content-Security-Policy',
    'x-frame-options': 'X-Frame-Options',
    'x-content-type-options': 'X-Content-Type-Options',
    'referrer-policy': 'Referrer-Policy',
    'permissions-policy': 'Permissions-Policy',
};

const HEADER_FIXES = {
    'strict-transport-security': 'Add Strict-Transport-Security: max-age=31536000; includeSubDomains (HTTPS only).',
    'content-security-policy': "Add a Content-Security-Policy starting with default-src 'self'; avoid 'unsafe-inline' and 'unsafe-eval'.",
    'x-frame-options': 'Add X-Frame-Options: SAMEORIGIN (or frame-ancestors in CSP) to prevent clickjacking.',
    'x-content-type-options': 'Add X-Content-Type-Options: nosniff.',
    'referrer-policy': 'Add Referrer-Policy: strict-origin-when-cross-origin.',
    'permissions-policy': 'Add a Permissions-Policy that disables browser features the site does not use.',
};

function parseCookies(setCookie) {
    const list = Array.isArray(setCookie) ? setCookie : (setCookie ? [setCookie] : []);
    return list.map((raw) => {
        const parts = String(raw).split(';').map((s) => s.trim());
        const name = (parts[0] || '').split('=')[0];
        const attrs = parts.slice(1).map((s) => s.toLowerCase());
        const sameSite = attrs.find((a) => a.startsWith('samesite='));
        return {
            name,
            secure: attrs.includes('secure'),
            httpOnly: attrs.includes('httponly'),
            sameSite: sameSite ? sameSite.split('=')[1] : null,
        };
    });
}

function sanitizeUrl(raw) {
    try {
        const u = new URL(String(raw ?? ''));
        u.username = ''; u.password = '';
        return u.href;
    } catch { return String(raw ?? ''); }
}

export async function checkUrl(raw, { timeoutMs = 10000, maxRedirects = 5 } = {}) {
    const started = Date.now();
    const { url, error } = validateUrl(raw);
    if (error) {
        return { url: sanitizeUrl(raw), ok: false, error, errorCode: 'INVALID_INPUT', checkedAt: new Date().toISOString() };
    }
    const redirectChain = [];
    let current = url;
    try {
        let response;
        for (let hop = 0; hop <= maxRedirects; hop++) {
            await assertPublicHost(current.hostname);
            response = await requestOnce(current, timeoutMs);
            const location = response.headers.location;
            if ([301, 302, 303, 307, 308].includes(response.statusCode) && location) {
                const next = new URL(location, current);
                redirectChain.push({ from: sanitizeUrl(current.href), statusCode: response.statusCode, to: sanitizeUrl(next.href) });
                const check = validateUrl(next.href);
                if (check.error) throw Object.assign(new Error(`Redirect blocked: ${check.error}`), { code: 'REDIRECT_BLOCKED' });
                current = next;
                continue;
            }
            break;
        }
        if ([301, 302, 303, 307, 308].includes(response.statusCode) && response.headers.location) {
            throw Object.assign(new Error(`Too many redirects (>${maxRedirects})`), { code: 'TOO_MANY_REDIRECTS' });
        }
        const isHttps = current.protocol === 'https:';
        const headers = {};
        let headerPoints = 0;
        const recommendations = [];
        for (const name of SECURITY_HEADERS) {
            const a = assessHeader(name, response.headers[name], isHttps);
            headers[HEADER_LABELS[name]] = { present: a.present, value: a.value, status: a.status };
            headerPoints += a.points;
            if (a.status !== 'ok') recommendations.push(HEADER_FIXES[name]);
        }
        // TLS: 20 points
        let tlsPoints = 0;
        if (isHttps && response.tls) {
            tlsPoints = 10;
            if (response.tls.daysRemaining > 30) tlsPoints += 10;
            else if (response.tls.daysRemaining > 7) { tlsPoints += 5; recommendations.push(`TLS certificate expires in ${response.tls.daysRemaining} days - renew soon.`); }
            else if (response.tls.daysRemaining >= 0) recommendations.push(`TLS certificate expires in ${response.tls.daysRemaining} days - renew now.`);
            else recommendations.push('TLS certificate has expired - renew immediately.');
        } else if (!isHttps) {
            recommendations.push('Site is served over plain HTTP - move to HTTPS and redirect HTTP to HTTPS.');
        }
        // Cookies: 10 points
        const cookies = parseCookies(response.headers['set-cookie']);
        let cookiePoints = 10;
        if (cookies.length) {
            const per = cookies.map((c) => ((c.secure ? 1 : 0) + (c.httpOnly ? 1 : 0) + (c.sameSite ? 1 : 0)) / 3);
            cookiePoints = Math.round(10 * (per.reduce((a, b) => a + b, 0) / per.length));
            for (const c of cookies) {
                const missing = [!c.secure && 'Secure', !c.httpOnly && 'HttpOnly', !c.sameSite && 'SameSite'].filter(Boolean);
                if (missing.length) recommendations.push(`Cookie "${c.name}" is missing: ${missing.join(', ')}.`);
            }
        }
        // Server exposure: 10 points
        const server = response.headers.server || null;
        const poweredBy = response.headers['x-powered-by'] || null;
        let exposurePoints = 10;
        if (poweredBy) { exposurePoints = 0; recommendations.push(`Remove the X-Powered-By header (${poweredBy}) - it reveals the tech stack.`); }
        else if (server && /\d/.test(server)) { exposurePoints = 3; recommendations.push(`Server header reveals a version (${server}) - hide or generalize it.`); }
        else if (server) exposurePoints = 6;

        const score = Math.max(0, Math.min(100, headerPoints + tlsPoints + cookiePoints + exposurePoints));
        const grade = score >= 90 ? 'A' : score >= 75 ? 'B' : score >= 60 ? 'C' : score >= 40 ? 'D' : 'F';
        return {
            url: url.href,
            finalUrl: current.href,
            ok: true,
            statusCode: response.statusCode,
            https: isHttps,
            score,
            grade,
            securityHeaders: headers,
            tls: response.tls,
            redirectChain,
            serverHeader: server,
            poweredByHeader: poweredBy,
            cookies,
            recommendations,
            responseTimeMs: Date.now() - started,
            checkedAt: new Date().toISOString(),
        };
    } catch (err) {
        return {
            url: url.href,
            ok: false,
            error: err.message,
            errorCode: err.code || 'REQUEST_FAILED',
            redirectChain,
            responseTimeMs: Date.now() - started,
            checkedAt: new Date().toISOString(),
        };
    }
}

export async function checkUrls(urls, { timeoutMs = 10000, maxConcurrency = 5 } = {}) {
    const results = new Array(urls.length);
    let index = 0;
    async function worker() {
        while (index < urls.length) {
            const i = index++;
            results[i] = await checkUrl(urls[i], { timeoutMs });
        }
    }
    await Promise.all(Array.from({ length: Math.min(maxConcurrency, urls.length || 1) }, worker));
    return results;
}
