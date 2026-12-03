// Invented example for tests.
const crypto = require('crypto');
const tls = require('tls');
const jwt = require('jsonwebtoken');

const server = tls.createServer({ ecdhCurve: 'X25519:P-256' });
const ecdh = crypto.createECDH('prime256v1');
const token = jwt.sign({ sub: 'user' }, process.env.KEY, { algorithm: 'RS256' });

module.exports = { server, ecdh, token };
