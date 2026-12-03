// Synthetic Node sample with intentionally outdated cryptography (demo fixture).
const crypto = require('crypto');
const https = require('https');

// planted: MD5 and SHA-1 (LW-JS-003, LW-JS-004)
const weak = crypto.createHash('md5').update('x').digest('hex');
const alsoWeak = crypto.createHash('sha1').update('x').digest('hex');

// planted: legacy TLS floor (LW-JS-005)
https.createServer({ minVersion: 'TLSv1' }, (req, res) => res.end('ok'));

// planted: JWT pinned to RS256 (LW-JS-006)
const opts = { algorithm: 'RS256' };
