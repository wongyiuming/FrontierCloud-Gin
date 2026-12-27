// Loopback-only Master and owner for observing the compiled worker and real MSE.
import {createHash, randomBytes, webcrypto, X509Certificate} from 'node:crypto';
import {execFileSync} from 'node:child_process';
import https from 'node:https';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import '../static/js/media-crypto-common.js';

const common = globalThis.FrontierCryptoCommon;
const {subtle} = webcrypto;
const id = size => randomBytes(size).toString('hex');

export async function sealedFixture(tracks, silence, openssl, {recover, corrupt, slowOwner, idleOwner, transport = 'Direct'}) {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'fc-loopback-'));
    let tls;
    try {
        execFileSync(openssl, ['req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '1',
            '-subj', '/CN=localhost', '-addext', 'subjectAltName=IP:127.0.0.1',
            '-keyout', 'key.pem', '-out', 'cert.pem'], {cwd: tmp, stdio: 'pipe'});
        tls = {cert: fs.readFileSync(path.join(tmp, 'cert.pem')), key: fs.readFileSync(path.join(tmp, 'key.pem'))};
    } finally {
        fs.rmSync(tmp, {recursive: true, force: true});
    }
    const pin = createHash('sha256').update(new X509Certificate(tls.cert).publicKey.export({type:'spki', format:'der'})).digest('base64');
    const sessions = new Map(), files = new Map(), chunks = new Set(), reads = new Set();
    const ownerID = id(16);
    for (const track of tracks) {
        const bytes = silence[track.media_id], raw = randomBytes(32);
        const key = await subtle.importKey('raw', raw, 'AES-GCM', false, ['encrypt']);
        const metadata = {version: 1, algorithm: 'AES-256-GCM', file_id: id(16), nonce_prefix: common.encode(randomBytes(8)),
            plaintext_size: bytes.length, chunk_size: common.CHUNK_SIZE,
            ciphertext_size: bytes.length + 16 * Math.ceil(bytes.length / common.CHUNK_SIZE)};
        const alias = id(32), parts = [];
        for (let start = 0; start < bytes.length; start += common.CHUNK_SIZE) {
            const range = common.cipherRange(metadata, parts.length);
            chunks.add(alias + '/' + range.start);
            parts.push(Buffer.from(await subtle.encrypt(common.parameters(metadata, parts.length), key,
                bytes.subarray(start, start + common.CHUNK_SIZE))));
        }
        Object.assign(track, {native_source: true, source_identity_version: 1, resource_id: id(32),
            object_id: id(32), size_bytes: metadata.ciphertext_size, encryption: metadata, url: ''});
        files.set(track.media_path, {track, alias, raw, data: Buffer.concat(parts), revision: id(32)});
    }
    const stats = {chunks: chunks.size, reads: 0, grants: 0, offline: false, misses: 0,
        damaged: 0, interruptions: 0, temporaryDenials: 0, firstReads: 0, prefetchHints: 0};
    const prefix = {Direct:'/internal/v1/opaque-media/', Relay:'/api/v1/media/opaque-local-follower-relay/',
        Local:'/api/v1/media/master-local/'}[transport];
    const header = transport === 'Relay' ? 'X-Media-Relay' : 'X-Media-Capability';
    function serveBytes(req, res) {
        res.setHeader('Access-Control-Allow-Origin', site);
        res.setHeader('Access-Control-Allow-Headers', 'Range, X-Media-Capability');
        res.setHeader('Access-Control-Expose-Headers', 'Content-Range');
        if (req.method === 'OPTIONS') { res.writeHead(204).end(); return; }
        if (stats.offline) { stats.misses++; res.destroy(); return; }
        const file = [...files.values()].find(f => req.url === prefix + f.alias);
        const range = /^bytes=(\d+)-(\d+)$/.exec(req.headers.range || '');
        if (!file || !range || req.headers[header.toLowerCase()] !== 'fixture.capability'
            || req.headers.cookie || req.headers['x-fc-audio-playback']) {
            res.writeHead(403).end(); return;
        }
        const [, start, end] = range.map(Number);
        if (req.headers['x-fc-audio-prefetch']) stats.prefetchHints++;
        stats.reads++;
        res.writeHead(206, {'Content-Range': 'bytes ' + start + '-' + end + '/' + file.data.length,
            'Content-Length': end - start + 1, 'Cache-Control': 'no-store'});
        const ciphertext = file.data.subarray(start, end + 1);
        if (file.track === tracks[0] && start === 0 && ++stats.firstReads === 1 && (slowOwner || idleOwner)) {
            // Both cases withhold the first tag past the old page timeout.
            // Only an actual gap in ciphertext delivery should force a resume.
            let offset = 32768;
            res.write(ciphertext.subarray(0, offset));
            if (idleOwner) return;
            const timer = setInterval(() => {
                const next = offset + 32768;
                if (next < ciphertext.length) res.write(ciphertext.subarray(offset, next));
                else {
                    clearInterval(timer);
                    res.end(ciphertext.subarray(offset));
                }
                offset = next;
            }, 1000);
            res.once('close', () => clearInterval(timer));
            return;
        }
        if (recover && !stats.interruptions) {
            stats.interruptions++;
            res.write(ciphertext.subarray(0, 65536));
            setTimeout(() => res.destroy(), 120);
            return;
        }
        if (corrupt && !stats.damaged) {
            const invalid = Buffer.from(ciphertext);
            invalid[invalid.length - 1] ^= 1;
            stats.damaged++;
            res.end(invalid);
            return;
        }
        reads.add(file.alias + '/' + start);
        res.end(ciphertext);
    }
    const owner = https.createServer(tls, serveBytes);
    let site;
    await new Promise(resolve => owner.listen(0, '127.0.0.1', resolve));
    const origin = 'https://127.0.0.1:' + owner.address().port;
    async function api(req, res) {
        site = 'https://' + req.headers.host;
        let raw = '';
        for await (const chunk of req) raw += chunk;
        const body = JSON.parse(raw || '{}');
        res.setHeader('Content-Type', 'application/json');
        if (req.url.endsWith('/session')) {
            const params = {name:'ECDH', namedCurve:'P-256'};
            const pair = await subtle.generateKey(params, false, ['deriveBits']);
            const peer = await subtle.importKey('raw', common.decode(body.public_key), params, false, []);
            const bits = await subtle.deriveBits({name:'ECDH', public:peer}, pair.privateKey, 256);
            const base = await subtle.importKey('raw', bits, 'HKDF', false, ['deriveKey']);
            const salt = randomBytes(32), session_id = id(16), expires_at = Math.floor(Date.now()/1000) + 900;
            const key = await subtle.deriveKey({name:'HKDF', hash:'SHA-256', salt,
                info:Buffer.from('frontiercloud:browser-wrap:v1:' + session_id)}, base, {name:'AES-GCM', length:256}, false, ['encrypt']);
            sessions.set(session_id, {key, expires_at});
            res.end(JSON.stringify({session_id, expires_at, expires_in:900, salt:common.encode(salt),
                public_key:common.encode(await subtle.exportKey('raw', pair.publicKey))}));
            return;
        }
        const session = sessions.get(body.session_id), file = files.get(body.file_path);
        if (!session || !file || !req.url.endsWith('/key')) { res.writeHead(403).end('{}'); return; }
        if (recover && file.track === tracks[1] && stats.offline && !stats.temporaryDenials) {
            stats.temporaryDenials++;
            res.writeHead(503).end('{}');
            return;
        }
        const {track, alias, revision} = file;
        const iv = randomBytes(12);
        const wrapped = await subtle.encrypt({name:'AES-GCM', iv, additionalData:Buffer.from(
            'frontiercloud:key-envelope:v1:' + body.session_id + ':' + track.encryption.file_id)}, session.key, file.raw);
        const ttl = recover && !stats.offline ? 13 : 120;
        stats.grants++;
        res.end(JSON.stringify({transport:'Native', source_identity_version:1, source_transport:transport,
            encryption:track.encryption, key_envelope:{iv:common.encode(iv), wrapped_key:common.encode(wrapped), expires_at:session.expires_at},
            ...(transport === 'Direct' ? {source_origin:origin} : {}),
            source_url:(transport === 'Direct' ? origin : site) + prefix + alias,
            source_headers:{[header]:'fixture.capability'}, source_expires_in:ttl,
            source_expires_at:Math.floor(Date.now()/1000)+ttl, resource_id:track.resource_id, object_id:track.object_id,
            source_object_id:alias, source_owner_id:ownerID, source_revision:revision, content_type:'audio/mpeg', filename:'test.mp3'}));
    }
    return {tls, pin, api, stats, prefix, serveBytes, ready:() => [...chunks].every(key => reads.has(key)),
        close() { owner.closeAllConnections(); owner.close(); }};
}
