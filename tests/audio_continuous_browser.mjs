import fs from 'node:fs';
import assert from 'node:assert/strict';
import {fileURLToPath} from 'node:url';
import http from 'node:http';
import https from 'node:https';
import path from 'node:path';
import {createRequire} from 'node:module';
import {execFileSync} from 'node:child_process';
const require = createRequire(import.meta.url);
const option = name => { const i = process.argv.indexOf(name); return i >= 0 ? process.argv[i+1] : null; };
const {chromium} = require(option('--playwright') || 'playwright');
const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const fixtures = path.resolve(option('--fixtures') || '.cache/audio');
const silent = process.argv.includes('--silent');
if (silent) fs.mkdirSync(fixtures, {recursive: true});
else for (const id of ['07','08']) assert(fs.existsSync(path.join(fixtures,id+'.mp3')), 'Supply private fixtures or use --silent');
// MPEG-1 Layer III at 48 kHz, 128 kb/s. Empty side information and zero
// spectral data yield silent 24 ms frames, without private media or codecs.
function silentFrames(count) {
    const result = Buffer.alloc(count * 384);
    for (let i = 0; i < count; i++) result.writeUInt32BE(0xfffb9400, i * 384);
    return result;
}
const silence = silent ? {'07': silentFrames(1600), '08': silentFrames(10089)} : {};
const stall = process.argv.includes('--stall');
const rapid = process.argv.includes('--rapid');
const noPrune = process.argv.includes('--no-prune');
const manual = process.argv.includes('--manual');
const disconnect = process.argv.includes('--disconnect');
let interrupted = false;
let outageUntil = 0;
const baseline = process.argv.includes('--baseline');
const tracks = (manual ? ['08','07'] : ['07','08']).map(id => ({type:'audio',title:id,media_id:id,resource_id:id,media_path:`music/test/${id}.mp3`,url:`/api/v1/media/stream?id=${id}`,cover:'',has_lyrics:false}));
const sealed = process.argv.includes('--sealed');
const warmSwitch = process.argv.includes('--warm-switch');
const seekEnd = process.argv.includes('--seek-end');
if (seekEnd) {
    assert(silent && !manual && !warmSwitch && !rapid && !disconnect && !stall, 'Use --silent --seek-end');
    silence['07'] = silentFrames(7000);
}
const catalogRefresh = process.argv.includes('--catalog-refresh');
if (catalogRefresh && !warmSwitch) {
    assert(silent && !manual && !rapid && !disconnect && !stall, 'Use --silent --catalog-refresh');
    silence['07'] = silentFrames(250);
    silence['08'] = silentFrames(625);
}
const transport = option('--transport') || 'Direct';
assert(['Direct', 'Relay', 'Local'].includes(transport));
if (warmSwitch) {
    assert(sealed && !rapid, 'Use --silent --sealed --warm-switch');
    silence['07'] = silentFrames(7000);
}
const soak = process.argv.includes('--soak');
const recover = process.argv.includes('--recover');
const corrupt = process.argv.includes('--corrupt');
const slowOwner = process.argv.includes('--slow-owner');
const idleOwner = process.argv.includes('--idle-owner');
const timedOwner = slowOwner || idleOwner;
if (timedOwner) {
    assert(sealed && slowOwner !== idleOwner && !(rapid || soak || corrupt || recover || warmSwitch || catalogRefresh),
        'Use --silent --sealed with one owner timing scenario');
    silence['07'] = silentFrames(7000);
}
const nativeFailure = process.argv.includes('--native-failure');
const nativeReconnect = process.argv.includes('--native-reconnect');
const native = nativeReconnect || nativeFailure;
const lookaheadFailure = process.argv.includes('--lookahead-failure');
let denyLookahead = lookaheadFailure;
if (lookaheadFailure) {
    assert(silent && !(native || sealed || rapid || manual || disconnect || stall || baseline || noPrune),
        'Use --silent --lookahead-failure alone');
}
let keepOffline = nativeFailure;
let rejectedRanges = 0;
if (native) {
    assert(silent && !(sealed || warmSwitch || recover || corrupt || soak || rapid || manual || disconnect ||
        stall || baseline || noPrune || nativeFailure && nativeReconnect),
        'Use --silent and one native playback scenario');
    silence['07'] = silentFrames(10089);
}
if (recover || corrupt) assert(sealed && !soak && !rapid && recover !== corrupt, 'Use one sealed fault scenario at a time');
if (warmSwitch) assert(!recover && !corrupt && !soak, 'Run warm switching separately from endurance and fault tests');
if (soak) assert(sealed && !rapid, 'The endurance run requires --silent --sealed');
if (sealed) assert(silent && !manual && !stall && !disconnect && !baseline, 'Use --silent --sealed without other fault modes');
const fixture = sealed ? await (await import('./audio_sealed_fixture.mjs')).sealedFixture(tracks, silence,
    option('--openssl') || 'openssl', {recover, corrupt, slowOwner, idleOwner, transport}) : null;
let html = fs.readFileSync(root+'/static/media/audio-player.html','utf8');
if (sealed) html = html.replace('<script src="{{PLAYER_JS_URL}}">',
    '<script src="/static/js/media-crypto-common.js"></script><script src="/static/js/media-crypto.js"></script><script src="{{PLAYER_JS_URL}}">');
const values = {MEDIA_JSON:JSON.stringify(tracks),PLAYBACK_SESSION_ID:'"isolated-audio-probe"',PLAYER_CATALOG_CONFIG_JSON:'null',STUN_URLS_JSON:'[]',WEBRTC_INTERVAL_MS:'60000',PAGE_TITLE:'Isolated audio probe',PLAYER_JS_URL:'/static/js/player.js',PLAYER_CSS_URL:'/static/css/player.css',MEDIA_BROWSER_JS_URL:'/static/js/media-browser.js',NETWORK_OBSERVATION_JS_URL:'/static/js/network-observation.js'};
for (const [key,value] of Object.entries(values)) html = html.replaceAll('{{'+key+'}}',value);
html = html.replace('</body>','<script src="/static/js/player-directory-label.js"></script></body>');
const requests = [];
const server = sealed ? https.createServer(fixture.tls) : http.createServer();
server.on('request', (req,res) => {
    const url = new URL(req.url,'http://localhost');
    if (sealed && transport !== 'Direct' && url.pathname.startsWith(fixture.prefix)) {
        fixture.serveBytes(req, res);
        return;
    }
    if (sealed && url.pathname.startsWith('/api/v1/media/crypto/')) {
        if (warmSwitch && fixture.stats.offline) {
            fixture.stats.blockedAuth++;
            res.writeHead(503).end('{}');
            return;
        }
        const reply = () => fixture.api(req, res).catch(error => {
            if (!req.aborted) console.error(error.message);
            res.destroy();
        });
        if (warmSwitch && url.pathname.endsWith('/key')) setTimeout(reply, 300);
        else reply();
        return;
    }
    if (sealed && ['/media-crypto-sw.js', '/static/js/media-crypto.js', '/static/js/media-crypto-common.js'].includes(url.pathname)) {
        res.setHeader('Content-Type','application/javascript');
        res.end(fs.readFileSync(path.join(root, 'static/js/compiled', path.basename(url.pathname))));
        return;
    }
    if (url.pathname === '/api/v1/media/stream') {
        const id = url.searchParams.get('id');
        if (!['07','08'].includes(id)) {res.writeHead(404);res.end();return;}
        const file = fixtures+'/'+id+'.mp3';
        const size = silent ? silence[id].length : fs.statSync(file).size;
        const start = Number(/^bytes=(\d+)-$/.exec(req.headers.range || '')?.[1] || 0);
        requests.push({id,start});
        if (denyLookahead && id === '08') {
            res.writeHead(403).end();
            return;
        }
        // Keep the initial request open with enough real MP3 frames to start
        // playing. Seeking outside this prefix forces a native range request.
        if (native && id === '07' && requests.length === 1) {
            res.writeHead(206, {'Content-Type':'audio/mpeg','Content-Length':size,'Cache-Control':'no-store',
                'Accept-Ranges':'bytes','Content-Range':`bytes 0-${size-1}/${size}`});
            res.write(silence[id].subarray(0, 1048576));
            return;
        }
        if (native && id === '07' && start && (!rejectedRanges || keepOffline)) {
            rejectedRanges++;
            // Count any unexpected third attempt without feeding a retry loop.
            if (rejectedRanges > 2) return;
            res.writeHead(503).end('temporary outage');
            return;
        }
        if (disconnect && id === '08' && interrupted && Date.now() < outageUntil) {
            res.writeHead(503); res.end('temporary outage'); return;
        }
        res.writeHead(start ? 206 : 200,{'Content-Type':'audio/mpeg','ETag':`"fixture-${id}"`,'Content-Length':size-start,...(start ? {'Content-Range':`bytes ${start}-${size-1}/${size}`} : {})});
        if ((disconnect || stall) && id === '08' && !interrupted) {
            interrupted = true;
            outageUntil = Date.now() + (stall ? 30000 : 8000);
            if (silent) {
                res.write(silence[id].subarray(start, 131072));
                if (!stall) setTimeout(() => res.destroy(), 50);
                return;
            }
            const broken = fs.createReadStream(file,{start,end:131071,highWaterMark:32768});
            broken.pipe(res,{end:false});
            if (!stall) broken.on('end',()=>setTimeout(()=>res.destroy(),50));
            return;
        }
        if (silent) {res.end(silence[id].subarray(start));return;}
        fs.createReadStream(file,{start,highWaterMark:32768}).pipe(res);return;
    }
    if (url.pathname.startsWith('/static/')) {
        const file = path.resolve(root,'.'+url.pathname);
        if (!file.startsWith(path.resolve(root)+path.sep) || !fs.existsSync(file)) {res.writeHead(404);res.end();return;}
        res.setHeader('Content-Type',file.endsWith('.js') ? 'application/javascript' : file.endsWith('.css') ? 'text/css' : 'application/octet-stream');
        let content = baseline && /(?:audio-continuous-stream|player-directory-label)\.js$/.test(file)
            ? execFileSync('git', ['show', (option('--baseline-ref') || 'HEAD')+':static/js/'+path.basename(file)], {cwd:root})
            : fs.readFileSync(file);
        if (url.pathname.endsWith('audio-continuous-stream.js')) {
            if (noPrune) content = Buffer.from(content.toString().replace('async pruneBeforeActive() {', 'async pruneBeforeActive() { return;'));
            content = Buffer.from(content.toString().replace('if (this.closed || session !== this) throw error;',"console.error('APPEND_FAILURE', error.name, error.message, art.video.error?.code, art.video.error?.message); if (this.closed || session !== this) throw error;"));
        }
        res.end(content);return;
    }
    if (url.pathname.startsWith('/api/')) {res.writeHead(200,{'Content-Type':'application/json'});res.end('{"entries":[]}');return;}
    res.setHeader('Content-Type','text/html');res.end(html);
});
await new Promise(resolve => server.listen(0,'127.0.0.1',resolve));
const browser = await chromium.launch({executablePath:option('--browser') || undefined,headless:true,
    args:['--autoplay-policy=no-user-gesture-required', ...(sealed ? ['--ignore-certificate-errors-spki-list=' + fixture.pin] : [])]});
try {
    const page = await browser.newPage();
    const errors = [];
    page.on('crash', () => errors.push('renderer crashed'));
    page.on('console',message => {if (message.type() === 'error' || message.type() === 'warning') errors.push(message.text());});
    page.on('pageerror',error => errors.push(error.message));
    // Capture text writes before startup. A later 'playing' event can clear a
    // notice in the same turn, before polling the visible DOM would see it.
    await page.addInitScript(() => {
        window.playbackNotices = [];
        new MutationObserver(records => {
            for (const record of records) {
                if (!record.target.matches?.('.art-notice')) continue;
                for (const node of record.addedNodes) {
                    if (node.textContent) window.playbackNotices.push(node.textContent);
                }
            }
        }).observe(document, {childList: true, subtree: true});
    });
    const retryNotice = 'Playback stopped. Select the track to retry.';
    async function checkNotices() {
        const notices = await page.evaluate(() => window.playbackNotices);
        if (!baseline) {
            assert.deepEqual(notices, corrupt || nativeFailure || lookaheadFailure ? [retryNotice] : [],
                'playback must recover without transient notices');
            assert(await page.locator('.art-notice').evaluate(node => node.hidden && !node.textContent),
                'successful playback must clear any previous notice');
        }
        return notices;
    }
    // Keep the object binding on embedded browsers without URLSearchParams.size.
    if (warmSwitch) await page.addInitScript(() => { delete URLSearchParams.prototype.size; });
    if (native) await page.addInitScript(() => { delete window.MediaSource; });
    await page.goto(`${sealed ? 'https' : 'http'}://127.0.0.1:${server.address().port}/`,{waitUntil:'domcontentloaded'});
    if (corrupt) {
        await page.waitForFunction(() => window.frontierCloudContinuousAudio?.status().pipeline_error);
        assert.equal(fixture.stats.damaged, 1);
        assert.equal(fixture.stats.reads, 1);
        assert(await page.evaluate(() => currentIndex === 0 && !art.video.buffered.length &&
            !!window.FrontierMediaCrypto.failureFor(currentMediaList[0].url)), 'bad tag must stop before any bytes are exposed');
        assert(errors.some(value => value.includes('audio pipeline held')));
        const notice = page.locator('.art-notice');
        assert(await notice.isVisible(), 'a terminal fault requires an actionable notice');
        assert.equal(await notice.textContent(), retryNotice, 'do not expose raw errors to the listener');
        await page.evaluate(() => selectMedia(0));
    }
    try {
        await page.waitForFunction(() => typeof art !== 'undefined' && art?.video?.currentTime > 0.05, null,
            {timeout:timedOwner ? 60000 : 30000});
    } catch (error) {
        console.error(errors, fixture?.stats, await page.locator('#mediaList').innerText());
        throw error;
    }
    if (rapid) {
        await page.evaluate(() => {
            for (let i = 1; i <= 30; i++) selectMedia(i % 2);
        });
        await page.waitForFunction(() => currentIndex === 0 && art.video.currentTime > 0.05 && !art.video.paused);
    }
    await page.evaluate(() => { window.initialVideo = art.video; window.initialSource = art.video.currentSrc; });
    async function refresh(entries) {
        await page.evaluate(list => {
            window.previousList = currentMediaList;
            applyMediaCatalog(list);
        }, entries);
        await page.waitForFunction(() => previousList !== currentMediaList);
    }
    if (timedOwner) {
        const stats = await page.evaluate(() => frontierCloudContinuousFetchRetry.status());
        assert.equal(stats.page_timeout_count, 0);
        assert.equal(stats.owner_idle_count, Number(idleOwner));
        assert.equal(stats.resume_count, Number(idleOwner));
        assert.equal(fixture.stats.firstReads, idleOwner ? 2 : 1);
        assert.equal(requests.length, 0);
        assert(await page.evaluate(() => currentIndex === 0 && !art.video.paused && !art.video.error));
        console.log(JSON.stringify({slowOwner, idleOwner, stats, owner:fixture.stats, notices:await checkNotices()}));
    } else if (seekEnd) {
        await page.evaluate(() => {
            art.pause();
            art.currentTime = 130;
            art.currentTime = 2;
        });
        await page.waitForTimeout(350);
        assert(await page.evaluate(() => art.video.paused && art.video.currentSrc === initialSource
            && Math.abs(art.currentTime - 2) < 0.05), 'the last pointer position must win');
        await page.evaluate(() => { art.currentTime = 97; });
        await page.waitForFunction(() => art.video.currentSrc !== initialSource && !art.video.seeking
            && frontierCloudContinuousAudio.status().active_segment?.pendingSeekGlobal === null
            && Math.abs(art.currentTime - 97) < 0.05, null, {timeout: 5000});
        assert(await page.evaluate(() => art.video.paused), 'a paused seek must stay paused');
        await page.evaluate(async () => { await art.play(); art.currentTime = art.duration; });
        await page.waitForFunction(() => currentIndex === 1 && art.currentTime > 0.1
            && !art.video.paused && !art.video.error, null, {timeout: 5000});
        assert.deepEqual(errors, []);
        console.log(JSON.stringify({seekEnd, requests, notices: await checkNotices()}));
    } else if (catalogRefresh && !warmSwitch) {
        const waitEnd = end => page.waitForFunction(expected => {
            const state = frontierCloudContinuousAudio.status();
            return state.buffered_tracks === 2 && Math.abs(art.video.buffered.end(0) - expected) < 0.01;
        }, end, {timeout:5000});
        await page.evaluate(() => art.pause());
        await waitEnd(21);
        const [a, b] = tracks;
        await refresh([b, a]);
        assert.equal(await page.evaluate(() => currentIndex), 1);
        // Remove the future segment, then insert it again ahead of the loop.
        // A correct sequence-mode trim preserves the current track and clock.
        await refresh([a]);
        await waitEnd(12);
        await refresh([b, a]);
        await waitEnd(21);
        await page.evaluate(() => { art.video.currentTime = 5.85; return art.play(); });
        await page.waitForFunction(() => art.video.currentTime > 6.2
            && frontierCloudContinuousAudio.status().active_segment.start > 5.8);
        const result = await page.evaluate(() => ({
            bytes:frontierCloudContinuousAudio.status().active_segment.totalBytes,
            selected:currentMediaList[currentIndex].media_id, displayed:art.title,
            counted:playbackState.mediaId, sameSource:art.video === initialVideo && art.video.currentSrc === initialSource,
        }));
        assert.deepEqual(result, {bytes:silence['08'].length, selected:'08', displayed:'08', counted:'08', sameSource:true});
        await refresh([]);
        assert(await page.evaluate(() => art.video.paused && !art.video.hasAttribute('src')
            && !frontierCloudContinuousAudio.status().active && !playbackState));
        assert.deepEqual(errors, []);
        console.log(JSON.stringify({catalogRefresh, result, notices:await checkNotices()}));
    } else if (lookaheadFailure) {
        await page.waitForFunction(() => art.video.buffered.length && art.video.buffered.end(0) > 20);
        await page.evaluate(() => { art.currentTime = 18; });
        await page.waitForFunction(() => window.frontierCloudContinuousAudio.status().pipeline_error);
        for (const target of [5, 30, 2, 34, 37.5]) {
            await page.evaluate(time => { art.currentTime = time; }, target);
            await page.waitForFunction(time => !art.video.seeking && art.video.readyState >= 3 &&
                art.video.currentTime >= time && art.video.currentTime < time + 1, target);
        }
        assert.deepEqual(await page.evaluate(() => window.playbackNotices), [], 'buffered seeks must stay silent');
        await page.waitForFunction(() => window.playbackNotices.length > 0);
        const stopped = await page.evaluate(() => ({time: art.video.currentTime, ready: art.video.readyState,
            index: currentIndex, notice: art.notice.show}));
        assert(stopped.time > 38 && stopped.ready < 3 && stopped.index === 0);
        assert.equal(stopped.notice, retryNotice);
        denyLookahead = false;
        await page.evaluate(() => selectMedia(1));
        await page.waitForFunction(() => currentIndex === 1 && art.video.currentTime > 0.05 && !art.video.paused);
        assert.deepEqual(errors.filter(value => !value.includes('audio pipeline held') &&
            !/^Failed to load resource:.*403/.test(value)), []);
        console.log(JSON.stringify({lookaheadFailure, stopped, notices:await checkNotices()}));
    } else if (native) {
        await page.waitForFunction(() => art.video.currentTime > 1 && !art.video.paused);
        await page.evaluate(() => {
            window.nativeEvents = [];
            for (const name of ['error', 'loadedmetadata', 'playing']) {
                art.video.addEventListener(name, () => {
                    nativeEvents.push({name, time:art.video.currentTime, code:art.video.error?.code});
                }, true);
            }
        });
        await page.evaluate(() => { art.video.currentTime = 120; });
        if (nativeFailure) {
            await page.waitForFunction(() => nativeEvents.filter(event => event.name === 'error').length >= 2);
            // Give an unintended retry a chance to reach the endpoint.
            await page.waitForTimeout(300);
            const notice = page.locator('.art-notice');
            assert(await notice.isVisible());
            assert.equal(await notice.textContent(), retryNotice);
            assert.equal(rejectedRanges, 2, 'stop after one unsuccessful reconnect');
            keepOffline = false;
            await page.evaluate(() => selectMedia(0));
            await page.waitForFunction(() => nativeEvents.some(event => event.name === 'playing')
                && art.video.currentTime > 0.1 && !art.video.paused && !art.video.error);
        } else {
            await page.waitForFunction(() => nativeEvents.some(event => event.name === 'playing')
                && art.video.currentTime > nativeEvents[0].time + 0.1 && !art.video.paused, null, {timeout:15000});
        }
        const events = await page.evaluate(() => nativeEvents);
        assert.equal(events[0].name, 'error');
        assert.deepEqual(events.filter(event => event.name === 'error').map(event => event.code),
            nativeFailure ? [2, 2] : [2], 'expect native network errors only');
        assert(Math.abs(events[0].time - 120) < 0.1);
        assert(events.some(event => event.name === 'loadedmetadata'));
        if (!nativeFailure) assert(events.find(event => event.name === 'playing').time >= events[0].time - 0.05,
            'resume at the saved position');
        assert(await page.evaluate(() => art.video === initialVideo && currentIndex === 0 && !art.video.error
            && !frontierCloudContinuousAudio.status().active));
        assert.equal(rejectedRanges, nativeFailure ? 2 : 1);
        assert(requests.filter(request => request.id === '07').length >= 3);
        assert.deepEqual(errors.filter(message => !/^Failed to load resource:.*(?:503|net::ERR_)/.test(message)), []);
        console.log(JSON.stringify({nativeReconnect, nativeFailure, events, requests, notices:await checkNotices()}));
    } else if (warmSwitch) {
        for (let i = 0; i < 120 && !fixture.ready(); i++) await page.waitForTimeout(100);
        assert(fixture.ready(), 'current and next ciphertext must be acquired before switching');
        assert.equal(fixture.stats.prefetchHints > 0, transport === 'Relay', 'only Relay prefetch carries a scheduling hint');
        await page.waitForTimeout(300);
        fixture.stats.offline = true;
        fixture.stats.blockedAuth = 0;
        const before = {...fixture.stats};
        if (catalogRefresh) await refresh(tracks);
        const switchTrack = action => page.evaluate(async action => {
            const audio = art.video;
            const original = SourceBuffer.prototype.appendBuffer;
            const get = window.fetch;
            let completed = 0, firstAppend, keysAtAppend;
            window.fetch = async function (input, init) {
                const result = await get.call(this, input, init);
                if (String(input).endsWith('/crypto/key')) ++completed;
                return result;
            };
            const start = performance.now();
            SourceBuffer.prototype.appendBuffer = function (data) {
                if (firstAppend === undefined) {
                    firstAppend = performance.now() - start;
                    keysAtAppend = completed;
                }
                return original.call(this, data);
            };
            try {
                const playing = new Promise((resolve, reject) => {
                    const timer = setTimeout(() => reject(new Error('warm switch stalled')), 5000);
                    audio.addEventListener('playing', () => {
                        clearTimeout(timer);
                        resolve(performance.now() - start);
                    }, {once:true});
                });
                if (action === 'next') playNext();
                else if (action === 'previous') playPrev();
                else document.querySelector('#mediaList .media-item[data-index="1"]').click();
                const playingMs = await playing;
                return {firstAppend, playingMs, keysAtAppend, index:currentIndex};
            } finally {
                window.fetch = get;
                SourceBuffer.prototype.appendBuffer = original;
            }
        }, action);
        const switches = [];
        for (const [action, expected] of [['next', 1], ['previous', 0], ['playlist', 1]]) {
            const timing = await switchTrack(action);
            assert.equal(timing.index, expected);
            assert(timing.firstAppend >= 0 && timing.firstAppend <= timing.playingMs);
            assert.equal(timing.keysAtAppend, 0);
            await page.waitForFunction(index => currentIndex === index && art.video.currentTime > 0.1
                && !art.video.paused && !art.video.error, expected);
            switches.push({action, ...timing});
        }
        console.log(JSON.stringify({transport, switches, before, after:fixture.stats, notices:await checkNotices()}));
        assert.equal(requests.length, 0, 'sealed audio cannot fall back to legacy reads');
        assert.equal(before.reads, before.chunks, 'each cold owner range must be read just once');
        assert.equal(fixture.stats.misses, 0, 'a warm switch must not read the offline owner');
        assert.equal(fixture.stats.blockedAuth, 0, 'a hot switch must not contact the Master for credentials');
        assert.deepEqual(errors, []);
    } else if (soak) {
        // Let the decoder drive real track transitions across the cache TTL.
        await page.evaluate(() => { art.video.playbackRate = 4; });
        const started = Date.now();
        let previous = 0, transitions = 0, last = 0, progress = started;
        while (Date.now() - started < 315000) {
            await page.waitForTimeout(1000);
            const sample = await page.evaluate(() => ({
                time: art.video.currentTime, index: currentIndex, stable: art.video === window.initialVideo
                    && art.video.currentSrc === window.initialSource && !art.video.error
                    && !window.frontierCloudContinuousAudio.status().pipeline_error,
            }));
            assert(sample.stable);
            if (sample.index !== previous) transitions++;
            if (sample.time > last) progress = Date.now();
            assert(Date.now() - progress < 10000, 'decoder stopped advancing');
            previous = sample.index;
            last = sample.time;
        }
        assert(transitions >= 6 && last > 950 && fixture.stats.reads > fixture.stats.chunks);
        assert.deepEqual(errors, []);
        console.log(JSON.stringify({elapsed:Date.now()-started, transitions, last, owner:fixture.stats, notices:await checkNotices()}));
    } else await verifyPlayback();

    async function verifyPlayback() {
        if (sealed) {
            for (let i=0; i<120 && !fixture.ready(); i++) await page.waitForTimeout(100);
            assert(fixture.ready(), 'both songs must be prefetched before advancing the playback clock');
            assert(await page.evaluate(() => currentIndex === 0 && currentMediaList.every(track =>
                decodeURIComponent(track.url).includes('/@sealed/') && !decodeURIComponent(track.url).includes(track.media_path))));
            fixture.stats.offline = true;
            fixture.stats.grantsBeforeOffline = fixture.stats.grants;
            // Keep track two outside the MSE lookahead until the grant
            // expires. Its first foreground renewal must recover from a 503.
            if (recover) {
                await page.evaluate(() => art.video.pause());
                await page.waitForTimeout(13200);
                await page.evaluate(() => art.video.play());
            }
        }
        let state;
        const hold = [];
        for (let i=0;i<(stall ? 220 : 100);i++) {
            await page.waitForTimeout(250);
            state = await page.evaluate(() => {
                const video = art.video;
                const status = window.frontierCloudContinuousAudio.status();
                if (video.buffered.length && video.buffered.end(video.buffered.length-1) > video.currentTime+4) video.currentTime = video.buffered.end(video.buffered.length-1)-2;
                return {index:currentIndex,time:video.currentTime,state:status,ready:video.readyState,played:playbackState.accumulated,
                    sameSource: video === window.initialVideo && video.currentSrc === window.initialSource,
                    error:video.error?.message,warnings:currentMediaList.map(v=>v.continuous_stream_skip_reason),retry:window.frontierCloudContinuousFetchRetry?.status()};
            });
            if ((disconnect || stall) && interrupted && Date.now() < outageUntil && state.index === 1) {
                hold.push({index:state.index,end:state.state.active_segment?.end,warnings:state.warnings,ready:state.ready,played:state.played,time:state.time});
            }
            if (state.index === (manual ? 0 : 1) && (state.warnings.some(Boolean) || state.state.active_segment?.end !== null)) break;
        }
        const result = {mode:{baseline,noPrune,manual,disconnect,stall,rapid,silent,sealed,recover,corrupt},
            state,hold,errors,requests,owner:fixture?.stats,notices:await checkNotices()};
        if (sealed) {
            assert.equal(requests.length, 0, 'sealed audio cannot fall back to legacy reads');
            assert.equal(fixture.stats.misses, 0, 'no owner reads during warm playback');
            if (recover) {
                assert(fixture.stats.grants > fixture.stats.grantsBeforeOffline, 'renew an expiring grant before using cached chunks');
                assert.equal(fixture.stats.interruptions, 1);
                assert.equal(fixture.stats.temporaryDenials, 1);
                assert(state.retry.resume_count >= 1, 'the interrupted body must resume in the same session');
                // A grant renewal can fail before the worker sends response
                // headers (request retry) or while streaming a later chunk.
                assert(state.retry.retry_count + state.retry.resume_count >= 2, 'both failures must be recovered');
            } else {
                assert.equal(fixture.stats.grants, fixture.stats.grantsBeforeOffline, 'valid cached playback needs no new grant');
            }
        }
        if (baseline && !noPrune && !manual) {
            assert(state.warnings.some(Boolean), 'Baseline must reproduce the truncated-track warning');
            assert(errors.some(v => v.includes('InvalidStateError')), 'Baseline must expose the append/remove conflict');
        } else {
            assert.equal(state.state.active_segment.partial,false);
            assert.equal(state.sameSource, true, 'automatic continuation must retain the same MSE session');
            assert.equal(state.index, manual ? 0 : 1);
            assert(!state.state.pipeline_error && !state.error);
            assert(Math.abs(state.state.active_segment.duration-242.136)<1, 'Second fixture must contain the complete track');
            assert(state.warnings.every(v=>!v), 'No runtime warning or skip is allowed');
            const unexpected = errors.filter(v =>
                !(corrupt && v.includes('audio pipeline held')) &&
                !((disconnect || stall || recover || corrupt) && /^Failed to load resource:.*(?:503|net::ERR_)/.test(v)));
            assert.deepEqual(unexpected,[], 'No unexpected browser/pipeline errors allowed');
            if (disconnect || stall) {
                assert(hold.length>0, 'Observe the active track during the outage');
                if (stall) {
                    const stopped = hold.filter(v => v.ready <= 2);
                    assert(stopped.length > 0, 'the browser must run out of buffered audio');
                    const frozen = stopped.filter(v => v.time === stopped.at(-1).time);
                    assert(frozen.length > 4, 'observe the same stalled position for more than one reporting interval');
                    assert.equal(frozen[0].played, frozen.at(-1).played, 'stalling cannot earn playback credit');
                }
                assert(hold.every(v=>v.index===1 && v.end===null && v.warnings.every(x=>!x)), 'Outage must hold the unfinished track');
                assert(requests.some(v=>v.id==='08' && v.start===131072), 'Resume at the exact delivered offset');
                assert(state.retry.resume_count>0, 'The network failure must actually be recovered');
            }
        }
        const suffix = Object.keys(result.mode).filter(k => result.mode[k] && !['silent','baseline'].includes(k))
            .map(k => '-' + (k === 'noPrune' ? 'no-prune' : k)).join('');
        fs.writeFileSync(path.join(fixtures, `browser-${baseline ? 'baseline' : 'fixed'}${suffix}.json`),JSON.stringify(result,null,2));
        console.log(JSON.stringify(result));
    }
} finally {
    fixture?.close();
    await browser.close();
    server.closeAllConnections();
    server.close();
}
