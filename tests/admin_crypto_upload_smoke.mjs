import assert from 'node:assert/strict';
import {createHash, randomUUID, webcrypto} from 'node:crypto';
import fs from 'node:fs';
import vm from 'node:vm';

class Element {
    constructor() {
        this.children = []; this.dataset = {}; this.value = ''; this.listeners = new Map();
        this.classList = {add() {}, remove() {}, toggle() {}};
    }
    get options() { return this.children; }
    append(...items) { this.children.push(...items); }
    appendChild(item) { this.append(item); }
    replaceChildren(...items) { this.children = items; }
    setAttribute() {}
    addEventListener(type, listener) { this.listeners.set(type, listener); }
    showModal() { this.open = true; }
    close() { this.open = false; }
    remove() { this.removed = true; }
    click() { this.clicks = (this.clicks || 0) + 1; }
    querySelector() { return null; }
}
const nodes = new Map();
const node = id => {
    if (!nodes.has(id)) nodes.set(id, new Element());
    return nodes.get(id);
};
const memberID = 'a'.repeat(32);
let destinations = [{member_id: memberID, site_type: 'direct', address:'https://direct.test', writable:true}];
const body = new Element();
const alerts = [];
const requests = [];
const transfers = [];
const results = [];
let encryptedCalls = 0;
let cleanupCalls = 0;
let encryptionFails = false;
let serverFails = false;
let ticketMemberID = memberID;
let interrupted = false;
let selectedProtocol = false;
let selectedTransport = 'Direct';
let loseOwnerResponse = false;
let disconnectAfterPut = false;
let recoveryFailure = 409, failedWrites = 0, writeStatus = 503, cancellationConfirmed = true;
let loseCompleteResponse = false;
let savedOwnerReceipt;
let unexpectedTicket = false;
let existingNames = [];
let heartbeatFailures = 0, lostPrepare = false, disconnected = false;
let occupiedDuringPrepare = false;
let reservedDuringPrepare = false;
let savedCleanup = false;
let capacityUnavailable = false;
const priorID = 'e'.repeat(32);
const selectedTransfers = [];
const downloadPlans = [];
let releaseInitialPool;
let initialPool = new Promise(resolve => { releaseInitialPool = resolve; });
class TestFormData {
    constructor() { this.fields = new Map(); }
    append(name, value) { this.fields.set(name, value); }
}
const context = {
    document: {getElementById: node, createElement: () => new Element(), body, querySelectorAll: () => []},
    $: node, alert: message => alerts.push(message), FormData: TestFormData, URL, AbortController, setTimeout,
    crypto: {randomUUID, subtle: webcrypto.subtle}, Uint8Array,
    btoa: value => Buffer.from(value, 'binary').toString('base64'),
    activeUploadRequests: new Set(), location: {origin: 'https://master.test'},
    navigator: {locks: {request: async (_name, callback) => callback()}},
    currentPath: 'music/category', clusterUpload: false, uploadRunning: false, uploadInterrupted: false,
    uploadLimits: {max_upload_task_files: 5000, max_upload_file_size: 1000000, max_lyric_file_size: 100000},
    selected: new Set(), selectionKind: 'file', visibleMediaItems: [], console,
    sealedMediaDownload: null, selectedItemResourceIDs: new Map(), selectedItemKinds: new Map(),
    requestHeaders: () => ({'X-CSRF-Token': 'fixture-csrf'}), formatSize: String,
    setProgress() {}, setUploadControlsDisabled(value) { context.uploadRunning = value; },
    renderTree: async () => {}, refreshStoragePool: async () => {}, loadLyricCatalog: async () => {},
    addUploadResult(...result) { results.push(result); },
    showModal() {}, clearMediaSelection() {},
    async api(url, options = {}) {
        requests.push({url, body: options.body ? JSON.parse(options.body) : undefined});
        if (url.includes('/media/admin/tree?')) return {items: existingNames.map(name => ({name}))};
        if (url.endsWith('/storage-pool')) {
            if (initialPool) await initialPool;
            return {standalone: !context.clusterUpload, upload_destinations: destinations, selected_upload: selectedProtocol};
        }
        if (url.endsWith('/download/plan')) {
            assert.equal(options.method, 'POST');
            return {items: [{path: 'music/category/a.mp3'}], force_zip: true};
        }
        if (url.includes('/upload/selected/')) {
            const last = requests.findLast(request => request.url.endsWith('/selected/prepare'));
            if (url.endsWith('/prepare') && reservedDuringPrepare) {
                reservedDuringPrepare = false;
                throw Object.assign(new Error('reserved'), {status:409, responseData:{code:'upload_name_pending', upload_id:priorID}});
            }
            const id = url.includes('/'+priorID+'/') ? priorID : last.body.upload_id;
            if (url.endsWith('/'+priorID+'/status')) return {state:savedCleanup ? 'cancelling' : 'pending', ...savedOwnerReceipt};
            if (disconnected) {
                context.uploadInterrupted = true;
                throw new TypeError('offline');
            }
            if (url.endsWith('/prepare') && lostPrepare) {
                lostPrepare = false;
                throw new TypeError('lost preparation response');
            }
            if (url.endsWith('/prepare') && heartbeatFailures > 0) {
                heartbeatFailures--;
                throw Object.assign(new Error('offline'), {status: 503, responseData: {code: 'upload_heartbeat_unavailable'}});
            }
            if (url.endsWith('/prepare') && capacityUnavailable) {
                throw Object.assign(new Error('目标存储空间不可用'), {status: 507, responseData: {code: 'upload_capacity_unavailable'}});
            }
            if (url.endsWith('/prepare') && occupiedDuringPrepare) {
                throw Object.assign(new Error('同名资源已存在'), {status: 409, responseData: {code: 'upload_name_occupied'}});
            }
            const prefix = selectedTransport === 'Direct' ? 'https://direct.example/api/v1/node/selected-upload'
                : `/api/v1/media/admin/upload/selected/${id}`;
            if (url.endsWith('/cancel/finish')) return {state: cancellationConfirmed ? 'cancelled' : 'pending'};
            if (url.endsWith('/cancel') && savedCleanup) return {upload_id:id, member_id:memberID, state:'cancelled'};
            if (url.endsWith('/cancel')) return {upload_id:id, member_id:memberID, transport:'Direct',
                upload_url:prefix+'/cleanup', capability:'fixture-owner-capability'};
            if (url.endsWith('/complete')) {
                if (savedOwnerReceipt && options.body === JSON.stringify(savedOwnerReceipt)) return {state: 'completed'};
                if (loseCompleteResponse) throw new Error('completion response lost');
                return {state: 'completed'};
            }
            if (url.endsWith('/status')) return savedOwnerReceipt ? {state: 'pending', ...savedOwnerReceipt} : {state: 'completed'};
            return {
                upload_id: id, member_id: unexpectedTicket ? 'd'.repeat(32) : last.body.storage_member_id,
                transport: selectedTransport,
                upload_url: selectedTransport === 'Direct' ? prefix : prefix + '/bytes',
                recovery_url: prefix + '/recover',
                ...(selectedTransport === 'Direct' ? {capability: 'fixture-owner-capability'} : {}),
            };
        }
        return {};
    },
    async uploadOne(form, progress, endpoint) {
        transfers.push({form, endpoint}); progress(1);
        if (interrupted) { context.uploadInterrupted = true; throw new Error('上传已取消'); }
        if (serverFails) throw new Error('storage rejected ciphertext');
        return {path: 'music/category/a.mp3'};
    },
    async uploadRaw(url, file, progress) { transfers.push({url, file}); progress(1); },
    async fetch(url, options) {
        selectedTransfers.push({url: url.href, options});
        if (disconnectAfterPut && options.method === 'PUT') {
            disconnected = true;
            throw new TypeError('offline after PUT');
        }
        if (failedWrites && options.method === 'PUT') {
            failedWrites--;
            if (!writeStatus) throw new TypeError("preflight failed");
            return {ok:false,status:writeStatus};
        }
        if (url.pathname.endsWith('/recover') && !loseOwnerResponse) {
            if (!recoveryFailure) throw new TypeError('CORS response unavailable');
            return {ok:false,status:recoveryFailure};
        }
        if (loseOwnerResponse && options.method === 'PUT') throw new Error('Owner response lost');
        return {ok: true, async json() { return {receipt: {blob_id: 'opaque'}, signature: 'fixture-signature'}; }};
    },
};
context.window = context;
context.FrontierMediaCrypto = {
    async encryptUploadFile(file) {
        encryptedCalls += 1;
        if (encryptionFails) throw new Error('browser encryption failed');
        return {file: Object.assign(new Blob([new Uint8Array(file.size + 16).fill(23)]), {name: 'temporary-ciphertext'}),
            encryption: {file_id: 'f'.repeat(32)}, preparation_token: 'signed-preparation',
            async cleanup() { cleanupCalls += 1; }};
    },
    async downloadPlan(items, zip) { downloadPlans.push({items, zip}); },
};
vm.createContext(context);
vm.runInContext(fs.readFileSync('static/js/upload-sha256.js', 'utf8'), context);
vm.runInContext(fs.readFileSync('static/js/admin-upload-integrity.js', 'utf8'), context);
const lyricFile = {name: 'early.lrc', size: 20};
assert.equal(node('uploadLyrics').disabled, true, 'lyric upload waits for protocol discovery');
await context.runUploadTask([lyricFile], null, true);
assert.equal(encryptedCalls, 0, 'an unknown upload protocol never sends lyrics to a legacy route');
assert.equal(transfers.length, 0);
alerts.length = 0;

const folder = 'music/category';
const resourceID = 'b'.repeat(64);
context.selected.add(folder);
context.selectedItemResourceIDs.set(folder, resourceID);
context.selectedItemKinds.set(folder, 'directory');
await node('download').onclick();
assert.equal(requests.some(request => request.url.includes('/download')), false, 'download waits for protocol discovery');
assert.equal(downloadPlans.length, 0);
alerts.length = 0;

releaseInitialPool();
initialPool = null;
selectedProtocol = true;
await context.refreshStoragePool();
context.sealedMediaDownload = false;
await node('download').onclick();
assert.equal(requests.some(request => request.url.includes('/download')), false, 'a sealed upload pool forbids legacy download fallback');
assert.equal(downloadPlans.length, 0);
alerts.length = 0;

context.sealedMediaDownload = true;
await node('download').onclick();
assert.deepEqual(requests.find(request => request.url.endsWith('/download/plan')).body,
    {targets: [{path: folder, resource_id: resourceID, kind: 'directory'}]});
assert.deepEqual(downloadPlans, [{items: [{path: 'music/category/a.mp3'}], zip: true}]);
context.selected.clear();
await context.refreshStoragePool();
assert.equal(node('uploadSiteType').value, '', 'target selection starts empty');

const file = {name: 'a.mp3', size: 500};
await context.runUploadTask([file]);
assert.equal(alerts.length, 1, 'an upload without a destination is refused');
assert.equal(transfers.length, 0);
node('uploadSiteType').value = memberID;
node('uploadFiles').onclick();
assert.equal(node('fileInput').clicks, 1);
assert.equal(body.children.length, 0, 'file picker opens without a mode dialog');
encryptionFails = true;
await node('fileInput').onchange({target: Object.assign(node('fileInput'), {files: [file]})});
assert.equal(transfers.length, 0, 'encryption failure never submits plaintext');
assert.match(results.at(-1)[2], /browser encryption failed/);

encryptionFails = false;
const otherID = 'b'.repeat(32);
const noFallbackTransfers = transfers.length;
const checksum = vm.runInContext('uploadSHA256', context);
for (const size of [0, 1, 55, 56, 63, 64, 65, 1024 * 1024 + 121]) {
    const input = Uint8Array.from({length: size}, (_, index) => index % 237);
    assert.equal(await checksum(new Blob([input])), createHash('sha256').update(input).digest('hex'));
}
const largeInput = new Uint8Array(5 * 1024 * 1024).fill(42);
const hashProgress = [];
let timerRan = false;
setTimeout(() => { timerRan = true; }, 0);
assert.equal(await checksum(new Blob([largeInput]), () => {}, value => hashProgress.push(value)),
    createHash('sha256').update(largeInput).digest('hex'));
assert.equal(timerRan, true, 'large checksum must yield to the browser event loop');
assert.equal(hashProgress.at(-1), 1);
assert(hashProgress.length > 1, 'large checksum must report intermediate progress');
selectedProtocol = true;
await context.refreshStoragePool();
node('uploadSiteType').value = memberID;
loseOwnerResponse = true;
loseCompleteResponse = true;
const selectedStart = requests.length;
await context.runUploadTask([file], ['album/a.mp3']);
const selectedRequests = requests.slice(selectedStart);
const prepare = selectedRequests.find(request => request.url.endsWith('/selected/prepare')).body;
assert.equal(prepare.parent_path, 'music/category/album');
assert.equal(prepare.storage_member_id, memberID);
assert.equal(prepare.cipher_sha256, createHash('sha256').update(new Uint8Array(516).fill(23)).digest('hex'));
assert(selectedRequests.some(request => request.url.endsWith('/resume')));
assert(selectedRequests.some(request => request.url.endsWith('/status')));
assert.equal(results.at(-1)[1], 'ok');
assert.equal(transfers.length, noFallbackTransfers, 'selected upload never uses the old upload interface');
assert.deepEqual(selectedTransfers.map(({options}) => options.method), ['PUT', 'POST']);
for (const {options} of selectedTransfers) {
    assert.equal(options.credentials, 'omit');
    assert.equal(options.redirect, 'error');
    assert.equal(options.headers['X-CSRF-Token'], undefined);
    assert.equal(options.headers['X-Fc-Selected-Upload'], 'fixture-owner-capability');
}
assert.equal(context.activeUploadRequests.size, 0);

loseOwnerResponse = false;
loseCompleteResponse = false;
for (const [failures, status, confirmed, puts, expected, recovery = 409] of [
    [1, 0, true, 2, 'ok', 0], [1, 0, true, 2, 'ok', 503], [1, 0, false, 1, 'error', 0],
    [1, 503, true, 2, 'ok'], [2, 502, true, 2, 'error'],
    [1, 503, false, 1, 'error'], [1, 403, true, 1, 'error'],
]) {
    recoveryFailure = recovery;
    failedWrites = failures;
    writeStatus = status;
    cancellationConfirmed = confirmed;
    const first = requests.length, sent = selectedTransfers.length, cleanup = cleanupCalls;
    await context.runUploadTask([file]);
    const batch = requests.slice(first);
    const tickets = batch.filter(r => r.url.endsWith('/prepare') && r.body.upload_id);
    assert.equal(results.at(-1)[1], expected);
    assert.equal(selectedTransfers.slice(sent).filter(r => r.options.method === 'PUT').length, puts);
    assert.equal(new Set(tickets.map(r => r.body.upload_id)).size, puts);
    assert(tickets.every(r => r.body.storage_member_id === memberID));
    if (puts === 2) assert(batch.findIndex(r => r.url.endsWith('/cancel/finish')) < batch.indexOf(tickets[1]));
    assert.equal(cleanupCalls-cleanup, puts);
}
cancellationConfirmed = true;
existingNames = ['a.mp3', 'b.mp3'];
const beforeDuplicateBatch = {requests: requests.length, encryption: encryptedCalls, transfers: selectedTransfers.length};
await context.runUploadTask([file, {...file, name: 'b.mp3'}, {...file, name: 'new.mp3'}]);
assert.deepEqual(results.slice(-3).map(result => result[1]), ['skip', 'skip', 'ok']);
assert.equal(encryptedCalls, beforeDuplicateBatch.encryption + 1, 'known duplicate files are never encrypted');
assert.equal(selectedTransfers.length, beforeDuplicateBatch.transfers + 1, 'only the new file reaches storage');
assert.equal(requests.slice(beforeDuplicateBatch.requests).filter(request => request.url.includes('/media/admin/tree?')).length, 1);
assert.equal(node('uploadSummary').textContent, '完成：成功 1，失败 0，跳过 2');
existingNames = [];
occupiedDuringPrepare = true;
const transferBeforeRace = selectedTransfers.length;
await context.runUploadTask([file]);
assert.equal(results.at(-1)[1], 'skip');
assert.equal(selectedTransfers.length, transferBeforeRace, 'a new conflicting name never receives bytes');
occupiedDuringPrepare = false;
capacityUnavailable = true;
const beforeCapacity = requests.length;
await context.runUploadTask([file]);
assert.equal(results.at(-1)[1], 'error');
assert.match(results.at(-1)[2], /目标存储空间不可用/);
assert.equal(requests.slice(beforeCapacity).filter(r => r.url.includes('/selected/')).length, 1);
assert.equal(selectedTransfers.length, transferBeforeRace);
capacityUnavailable = false;
heartbeatFailures = 1;
const beforeHeartbeat = requests.length;
await context.runUploadTask([file]);
const admission = requests.slice(beforeHeartbeat).filter(r => r.url.endsWith('/selected/prepare'));
assert.equal(admission.length, 2);
assert.deepEqual(admission[0].body, admission[1].body);
assert.equal(selectedTransfers.length, transferBeforeRace + 1);
assert.equal(results.at(-1)[1], 'ok');

lostPrepare = true;
const beforeLostPrepare = requests.length, previousEncryptionCount = encryptedCalls;
await context.runUploadTask([file]);
const recoveredRequests = requests.slice(beforeLostPrepare);
const lostID = recoveredRequests.find(r => r.url.endsWith('/selected/prepare')).body.upload_id;
assert(recoveredRequests.some(r => r.url.endsWith('/' + lostID + '/resume')));
assert.equal(encryptedCalls, previousEncryptionCount + 1);
assert.equal(results.at(-1)[1], 'ok');

disconnected = true;
const beforeDisconnect = requests.length, beforeCleanup = cleanupCalls;
const pendingUpload = context.runUploadTask([file]);
for (let i = 0; i < 100 && !node('uploadProgress').children.some(button => !button.removed); i++)
    await new Promise(resolve => setTimeout(resolve, 10));
const resumeButton = node('uploadProgress').children.at(-1);
assert.equal(resumeButton?.textContent, '继续核对原任务');
assert.equal(cleanupCalls, beforeCleanup);
assert.equal(context.uploadRunning, true);
disconnected = false;
resumeButton.onclick();
await pendingUpload;
const replayed = requests.slice(beforeDisconnect).filter(r => r.url.endsWith('/selected/prepare'));
assert.equal(replayed.length, 2);
assert.deepEqual(replayed[0].body, replayed[1].body);
assert.equal(cleanupCalls, beforeCleanup + 1);
assert.equal(results.at(-1)[1], 'ok');

disconnectAfterPut = loseOwnerResponse = true;
const admittedStart = requests.length, cleanupStart = cleanupCalls;
const admitted = context.runUploadTask([file]);
for (let i = 0; i < 100 && !node('uploadProgress').children.some(button => !button.removed); i++)
    await new Promise(resolve => setTimeout(resolve, 10));
assert.equal(cleanupCalls, cleanupStart);
assert.equal(disconnected, true);
disconnected = disconnectAfterPut = false;
node('uploadProgress').children.at(-1).onclick();
await admitted;
loseOwnerResponse = false;
const admittedRequests = requests.slice(admittedStart);
const reservations = admittedRequests.filter(r => r.url.endsWith('/selected/prepare'));
assert.equal(reservations.length, 1);
assert(admittedRequests.some(r => r.url.endsWith('/' + reservations[0].body.upload_id + '/complete')));
assert.equal(cleanupCalls, cleanupStart + 1);
assert.equal(results.at(-1)[1], 'ok');

selectedTransport = 'Relay';
loseCompleteResponse = true;
loseOwnerResponse = false;
savedOwnerReceipt = {receipt: {blob_id: 'saved-owner-blob'}, signature: 'saved-owner-signature'};
const replayStart = requests.length;
const relayTransferStart = selectedTransfers.length;
await context.runUploadTask([file]);
assert.deepEqual(requests.slice(replayStart).filter(request => request.url.endsWith('/complete')).map(request => request.body), [
    {receipt: {blob_id: 'opaque'}, signature: 'fixture-signature'}, savedOwnerReceipt,
]);
assert.equal(selectedTransfers.length, relayTransferStart + 1, 'completion recovery does not resend the file');
savedOwnerReceipt = undefined;
loseCompleteResponse = false;
const relay = selectedTransfers.at(-1);
assert.match(relay.url, /^https:\/\/master\.test\/api\/v1\/media\/admin\/upload\/selected\/[a-f0-9]{32}\/bytes$/);
assert.equal(relay.options.credentials, 'same-origin');
assert.equal(relay.options.headers['X-CSRF-Token'], 'fixture-csrf');
assert.equal(relay.options.headers['X-Fc-Selected-Upload'], undefined);
assert.equal(results.at(-1)[1], 'ok');

unexpectedTicket = true;
const selectedTransferCount = selectedTransfers.length;
await context.runUploadTask([file]);
assert.equal(selectedTransfers.length, selectedTransferCount, 'mismatched ticket receives no request');
assert.equal(transfers.length, noFallbackTransfers, 'mismatched ticket cannot select the legacy route');
assert.match(results.at(-1)[2], /所选节点不一致/);

unexpectedTicket = false;
selectedTransport = 'Local';
const lyric = Object.assign(new Blob(['[00:01.00]test']), {name: 'test.lrc'});
const masterMemberID = 'c'.repeat(32);
destinations.push({member_id: masterMemberID, site_type: 'primary', address: 'https://master.test', writable: true});
await context.refreshStoragePool();
node('uploadSiteType').value = '';
const beforeLyric = requests.length;
await context.runUploadTask([lyric], ['album/test.lrc'], true);
assert.equal(requests.length, beforeLyric, 'lyrics require an explicitly selected Master destination');
assert.match(alerts.at(-1), /请选择主站/);
node('uploadSiteType').value = memberID;
await context.runUploadTask([lyric], ['album/test.lrc'], true);
assert.equal(requests.length, beforeLyric, 'a Direct destination cannot receive lyrics');
node('uploadSiteType').value = masterMemberID;
await context.runUploadTask([lyric], ['album/test.lrc'], true);
const lyricPrepare = requests.slice(beforeLyric).find(request => request.url.endsWith('/selected/prepare')).body;
assert.equal(lyricPrepare.parent_path, 'lyrics/album');
assert.equal(lyricPrepare.storage_member_id, masterMemberID);
assert.equal(lyricPrepare.filename, 'test.lrc');
assert.equal(results.at(-1)[1], 'ok');
assert.equal(transfers.length, noFallbackTransfers, 'sealed lyrics never use the old lyric upload interface');

selectedTransport = 'Direct';
node('uploadSiteType').value = memberID;
for (const mode of ['keep', 'published', 'unconfirmed', 'retry', 'saved-cleanup']) {
    const start = requests.length;
    context.window.confirm = () => mode !== 'keep';
    reservedDuringPrepare = true;
    cancellationConfirmed = mode !== 'unconfirmed';
    savedCleanup = mode === 'saved-cleanup';
    savedOwnerReceipt = mode === 'published' ? {receipt:{blob_id:'existing'},signature:'signed'} : undefined;
    await context.runUploadTask([file]);
    const actions = requests.slice(start).map(r=>r.url).filter(url=>url.includes('/'+priorID+'/')).map(url=>url.split(priorID)[1]);
    assert.deepEqual(actions, savedCleanup ? ['/status','/cancel'] : mode==='keep' ? ['/status'] : mode==='published' ? ['/status','/complete'] : ['/status','/cancel','/cancel/finish']);
    assert.equal(results.at(-1)[1], mode==='retry' || savedCleanup ? 'ok' : mode==='published' ? 'skip' : 'error');
    assert.equal(requests.slice(start).filter(r=>r.url.endsWith('/selected/prepare')).length, mode==='retry' || savedCleanup ? 2 : 1);
}
console.log('admin-crypto-upload-smoke-ok');
