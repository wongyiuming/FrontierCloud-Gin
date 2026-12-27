'use strict';

const uploadSiteLabels = {
    primary: '主站',
    direct: '直连站点',
    relay: '中继站点',
};

function ensureUploadSiteTypeSelector() {
    let selector = document.getElementById('uploadSiteType');
    if (selector) return selector;
    selector = document.createElement('select');
    selector.id = 'uploadSiteType';
    selector.className = 'upload-site-type';
    selector.setAttribute('aria-label', '上传目标存储节点');
    selector.innerHTML = '<option value="" selected>请选择目标存储节点</option>';
    const legacy = document.getElementById('uploadStorageMember');
    if (legacy?.parentNode) {
        legacy.hidden = true;
        legacy.setAttribute('aria-hidden', 'true');
        legacy.setAttribute('tabindex', '-1');
        legacy.parentNode.insertBefore(selector, legacy);
    }
    return selector;
}

const uploadSiteType = ensureUploadSiteTypeSelector();
const uploadDestinations = new Map();
let uploadPoolReady = false;
let uploadPoolRefresh = null;

for (const [buttonId, inputId, folder, lyric] of [
    ['uploadFiles', 'fileInput', false, false],
    ['uploadFolder', 'folderInput', true, false],
    ['uploadLyrics', 'lyricsInput', false, true],
    ['uploadLyricsFolder', 'lyricsFolderInput', true, true],
]) {
    $(buttonId).onclick = () => $(inputId).click();
    $(inputId).onchange = async event => {
        const files = [...event.target.files].filter(file => !lyric || file.name.toLowerCase().endsWith('.lrc'));
        const paths = folder ? files.map(file => file.webkitRelativePath || file.name) : null;
        try { await runUploadTask(files, paths, lyric); }
        finally { event.target.value = ''; }
    };
}

function siteTypeFromItem(item) {
    const destination = uploadDestinations.get(item?.storage_member_id);
    if (destination) return destination.site_type;
    if (item?.site_type && uploadSiteLabels[item.site_type]) return item.site_type;
    if (item?.transport === 'Direct') return 'direct';
    if (item?.transport === 'Relay') return 'relay';
    if (item?.transport === 'Local' || item?.storage_address_local === true) return 'primary';
    return '';
}

function mediaStorageAddress(item) {
    const destination = uploadDestinations.get(item.storage_member_id);
    const value = item.storage_address || destination?.address
        || (item.storage_address_local === true ? window.location.origin : '');
    if (typeof value !== 'string' || !value) return '';
    try {
        const address = new URL(value);
        if (!['https:', 'http:'].includes(address.protocol) || address.username || address.password
            || address.search || address.hash) return '';
        return address.origin + address.pathname.replace(/\/$/, '');
    } catch (_) { return ''; }
}

function readyMember(member) {
    return Boolean(
        member?.storage_enabled
        && member?.health === 'online'
        && member?.writable
        && Number(member?.available_bytes || 0) > 0
    );
}

function updateMediaUploadGate() {
    const destination = uploadDestinations.get(uploadSiteType?.value);
    const waitingForPool = !uploadPoolReady;
    const blocked = waitingForPool || uploadRunning || !destination?.writable;
    $('uploadFiles').disabled = blocked;
    $('uploadFolder').disabled = blocked;
    const lyricBlocked = blocked || destination.site_type !== 'primary';
    for (const id of ['uploadLyrics', 'uploadLyricsFolder']) {
        $(id).disabled = lyricBlocked;
        $(id).title = uploadPoolReady ? '请选择主站作为歌词的目标存储节点' : '';
    }
    if (uploadSiteType) uploadSiteType.disabled = uploadRunning;
}

function refreshUploadSiteTypes() {
    if (!uploadPoolRefresh) {
        uploadPoolRefresh = loadUploadSiteTypes().catch(error => {
            uploadPoolReady = false;
            updateMediaUploadGate();
            throw error;
        }).finally(() => { uploadPoolRefresh = null; });
    }
    return uploadPoolRefresh;
}

async function loadUploadSiteTypes() {
    const pool = await api('/api/v1/media/admin/storage-pool', {cache: 'no-store'});
    if (pool.selected_upload !== true) throw new Error('无法确认上传方式');
    const previous = uploadSiteType.value;
    const empty = document.createElement('option');
    empty.value = '';
    empty.textContent = '请选择目标存储节点';
    const options = [empty];
    const next = new Map();

    for (const destination of pool.upload_destinations || []) {
        if (!/^[a-f0-9]{32}$/.test(destination.member_id || '') || !uploadSiteLabels[destination.site_type]
            || next.has(destination.member_id)) continue;
        next.set(destination.member_id, destination);
        const option = document.createElement('option');
        option.value = destination.member_id;
        option.disabled = !destination.writable;
        const address = destination.address || (pool.standalone ? window.location.origin : '地址不可用');
        option.textContent = `${address} · ${uploadSiteLabels[destination.site_type]} · ${destination.member_id}${option.disabled ? ' · 不可上传' : ''}`;
        options.push(option);
    }
    uploadDestinations.clear();
    for (const [id, destination] of next) uploadDestinations.set(id, destination);
    uploadSiteType.replaceChildren(...options);
    uploadSiteType.value = next.get(previous)?.writable ? previous : '';
    uploadPoolReady = true;
    updateMediaUploadGate();
    if (visibleMediaItems.length) decorateMediaSiteBadges();
    return pool;
}

const originalSetUploadControlsDisabled = setUploadControlsDisabled;
setUploadControlsDisabled = function setUploadControlsDisabledWithSiteType(disabled) {
    originalSetUploadControlsDisabled(disabled);
    updateMediaUploadGate();
};

uploadSiteType.onchange = updateMediaUploadGate;
refreshStoragePool = refreshUploadSiteTypes;

function decorateMediaSiteBadges() {
    const itemsByPath = new Map(visibleMediaItems.map(item => [item.path, item]));
    for (const row of document.querySelectorAll('.tree-row[data-path]')) {
        row.querySelector('.media-site-badge')?.remove();
        row.querySelector('.media-node-address')?.remove();
        const item = itemsByPath.get(row.dataset.path);
        if (item?.kind !== 'file') continue;
        const address = mediaStorageAddress(item);
        const nodeAddress = document.createElement('small');
        nodeAddress.className = 'media-node-address';
        nodeAddress.textContent = address ? address.slice(address.indexOf('://') + 3) : '地址不可用';
        nodeAddress.title = address || '节点地址不可用';
        nodeAddress.setAttribute('aria-label', `节点地址：${address || '不可用'}`);
        row.append(nodeAddress);
        const root = item.path.split('/', 1)[0];
        if (root !== 'music' && root !== 'vido') continue;
        const siteType = siteTypeFromItem(item);
        if (!siteType) continue;
        const badge = document.createElement('span');
        badge.className = `media-site-badge site-${siteType}`;
        badge.textContent = uploadSiteLabels[siteType];
        badge.title = `实际归属：${uploadSiteLabels[siteType]}`;
        row.append(badge);
    }
}

const originalRenderTree = renderTree;
renderTree = async function renderTreeWithPlacementObservation() {
    await originalRenderTree();
    decorateMediaSiteBadges();
};

const selectedUploadBase = '/api/v1/media/admin/upload/selected';

function selectedUploadPost(route, body) {
    return api(route, {method: 'POST', headers: requestHeaders(), body: JSON.stringify(body || {})});
}

function selectedTicketURL(ticket, id, member, action) {
    if (ticket?.upload_id !== id || ticket.member_id !== member || !['Direct', 'Relay', 'Local'].includes(ticket.transport))
        throw new Error('上传凭证与所选节点不一致');
    const direct = ticket.transport === 'Direct';
    const raw = action === 'recover' ? ticket.recovery_url : ticket.upload_url;
    if (typeof raw !== 'string' || !raw) throw new Error('上传地址不可用');
    const url = new URL(raw, window.location.origin);
    const expected = direct ? '/api/v1/node/selected-upload' + (action === 'bytes' ? '' : '/' + action)
        : `${selectedUploadBase}/${id}/${action}`;
    if (url.username || url.password || url.search || url.hash || url.pathname !== expected
        || (direct ? url.protocol !== 'https:' || typeof ticket.capability !== 'string'
            || !ticket.capability || ticket.capability.length > 4096
            : url.origin !== window.location.origin || ticket.capability))
        throw new Error('上传地址无效');
    return {url, direct};
}

async function sendSelectedBytes(ticket, id, member, action, file) {
    const {url, direct} = selectedTicketURL(ticket, id, member, action);
    const headers = direct ? {'X-Fc-Selected-Upload': ticket.capability} : requestHeaders(false);
    if (file) headers['Content-Type'] = 'application/octet-stream';
    const controller = new AbortController();
    activeUploadRequests.add(controller);
    try {
        const response = await fetch(url, {method: file ? 'PUT' : 'POST', headers, body: file,
            signal: controller.signal, redirect: 'error', credentials: direct ? 'omit' : 'same-origin',
            cache: 'no-store', referrerPolicy: 'no-referrer'});
        if (!response.ok) throw Object.assign(new Error('所选存储节点暂不可用'), {status: response.status});
        const result = await response.json();
        if (!result?.receipt || typeof result.signature !== 'string' || !result.signature)
            throw new Error('无法确认上传状态');
        return result;
    } finally { activeUploadRequests.delete(controller); }
}

async function cancelSelectedUpload(id, member) {
    const route = `${selectedUploadBase}/${id}`;
    const cleanup = await selectedUploadPost(`${route}/cancel`);
    if (cleanup?.state === 'cancelled' && cleanup.upload_id === id && cleanup.member_id === member) return;
    const receipt = await sendSelectedBytes(cleanup, id, member, 'cleanup');
    const finished = await selectedUploadPost(`${route}/cancel/finish`, receipt);
    if (finished?.state !== 'cancelled') throw new Error('取消状态未确认');
}

// Never take over another tab's reservation or count pending bytes as a duplicate.
async function resolveSelectedConflict(id, member, name) {
    if (!/^[0-9a-f]{32}$/.test(id)) throw new Error('原上传任务标识无效');
    const route = `${selectedUploadBase}/${id}`;
    const status = await api(`${route}/status`, {cache: 'no-store'});
    if (status.state === 'completed') return 'occupied';
    if (status.state === 'cancelled') return 'retry';
    if (!['pending', 'cancelling'].includes(status.state)) throw new Error('无法核对原上传任务');
    if (status.receipt && status.signature) {
        if (!window.confirm(`${name} 的原任务已有存储回执。确认完成原任务并跳过本次同名文件？`))
            throw new Error('原上传任务已保留');
        await selectedUploadPost(`${route}/complete`, {receipt: status.receipt, signature: status.signature});
        return 'occupied';
    }
    if (!window.confirm(`${name} 存在未完成的上传。请先确认其他窗口已停止上传。取消原任务、清理未提交的数据，并重新上传此文件？`))
        throw new Error('原上传任务已保留');
    await cancelSelectedUpload(id, member);
    return 'retry';
}

async function publishSelectedUpload(encrypted, file, {folder, destination, id}, onProgress, onStage = () => {}) {
    const check = () => {
        if (uploadInterrupted) throw new Error('上传已中断');
    };
    onStage('正在校验加密文件');
    const digest = await uploadSHA256(encrypted.file, check, fraction => onProgress(0.25 + fraction * 0.15));
    const filename = file.name;
    const member = destination.member_id;
    check();
    const route = `${selectedUploadBase}/${id}`;
    onStage('正在申请上传，等待主站');
    const preparation = {
        upload_id: id, storage_member_id: member, parent_path: folder, filename,
        cipher_sha256: digest, encryption: encrypted.encryption, preparation_token: encrypted.preparation_token,
    };
    async function waitForConnection() {
        onStage('上传状态未确认，请保持页面打开，网络恢复后继续');
        await new Promise(resolve => {
            const button = document.createElement('button');
            button.type = 'button';
            button.textContent = '继续核对原任务';
            button.onclick = () => {
                if (window.navigator?.onLine === false) return;
                button.remove();
                uploadInterrupted = false;
                resolve();
            };
            $('uploadProgress').append(button);
        });
    }
    async function retainOnDisconnect(operation) {
        for (;;) {
            try { return await operation(); }
            catch (error) {
                if (!uploadInterrupted && window.navigator?.onLine !== false &&
                    !['TypeError', 'AbortError', 'TimeoutError'].includes(error.name) &&
                    error.status !== 408 && !(error.status >= 500)) throw error;
                await waitForConnection();
            }
        }
    }
    let ticket, uncertain = false;
    for (let retry = 0; ; retry++) {
        if (!uncertain) check();
        try {
            ticket = await selectedUploadPost(`${selectedUploadBase}/prepare`, preparation);
            if (!ticket?.upload_id) throw new Error('未收到上传凭证');
            break;
        } catch (error) {
            if (error.status === 507 && error.responseData?.code === 'upload_capacity_unavailable') throw error;
            const heartbeat = error.status === 503 && error.responseData?.code === 'upload_heartbeat_unavailable';
            if (!heartbeat && (!error.status || error.status === 408 || error.status >= 500)) uncertain = true;
            if (!uncertain && (!heartbeat || retry >= 3)) throw error;
            if (uncertain) {
                // A lost prepare response may already own the name and capacity.
                // Resume that ID before replaying the identical reservation.
                onStage('正在核对原上传任务');
                try {
                    ticket = await selectedUploadPost(`${route}/resume`);
                    if (ticket?.upload_id) break;
                } catch (_) { /* Absence and temporary failures both allow an identical replay. */ }
                if (retry >= 3 || uploadInterrupted) {
                    await waitForConnection();
                    retry = -1;
                    continue;
                }
            } else {
                onStage('目标节点心跳异常，等待恢复（' + (retry + 1) + '/3）');
            }
            for (let second = 0; second < (2 << retry); second++) {
                if (!uncertain) check();
                await new Promise(resolve => setTimeout(resolve, 1000));
            }
        }
    }
    selectedTicketURL(ticket, id, member, 'bytes');
    if (uncertain && window.navigator?.onLine !== false) uploadInterrupted = false;
    onStage('正在上传，等待存储节点确认');
    let signed;
    try {
        check();
        signed = await sendSelectedBytes(ticket, id, member, 'bytes', encrypted.file);
    } catch (writeError) {
        const transientWrite = writeError.name === 'TypeError' || [408, 502, 503, 504].includes(writeError.status);
        try {
            signed = await retainOnDisconnect(async () => {
                const retry = await selectedUploadPost(`${route}/resume`);
                try {
                    return await sendSelectedBytes(retry, id, member, 'recover');
                } catch (error) {
                    // A rejected preflight leaves no bytes to recover. Direct owner errors
                    // can also surface as a CORS TypeError. Require signed cleanup below.
                    if (retry.transport === 'Direct' && transientWrite && !uploadInterrupted &&
                        window.navigator?.onLine !== false && (error.name === 'TypeError' || error.status === 503))
                        throw new Error('直连上传未确认，正在核对取消结果');
                    throw error;
                }
            });
        } catch (recoveryError) {
            await retainOnDisconnect(async () => {
                await cancelSelectedUpload(id, member);
            });
            if (transientWrite && !uploadInterrupted && window.navigator?.onLine !== false)
                throw Object.assign(new Error(recoveryError.message), {retryCleanUpload: true});
            throw recoveryError;
        }
    }
    await retainOnDisconnect(async () => {
        try {
            onStage('正在确认上传结果');
            await selectedUploadPost(`${route}/complete`, signed);
        } catch (error) {
            const status = await api(`${route}/status`, {cache: 'no-store'});
            if (status.state === 'pending' && status.receipt && status.signature) {
                try {
                    await selectedUploadPost(`${route}/complete`, {receipt: status.receipt, signature: status.signature});
                } catch (retryError) {
                    const latest = await api(`${route}/status`, {cache: 'no-store'});
                    if (latest.state !== 'completed') throw retryError;
                }
            } else if (status.state !== 'completed') {
                throw error;
            }
        }
    });
    onProgress(1);
    return {path: `${folder}/${filename}`};
}

async function runUploadTask(fileList, relativePaths = null, lyricUpload = false) {
    if (uploadRunning) return;
    const files = [...fileList];
    if (!files.length) return;
    if (files.length > uploadLimits.max_upload_task_files) {
        alert(`一次上传任务最多选择 ${uploadLimits.max_upload_task_files} 个文件`);
        return;
    }
    const selectedDestination = uploadDestinations.get(uploadSiteType.value);
    const selectedSiteType = selectedDestination?.site_type;
    if (!uploadPoolReady) {
        alert('上传方式尚未确认，请稍后重试');
        return;
    }
    if (lyricUpload && (!selectedDestination?.writable || selectedSiteType !== 'primary')) {
        alert('请选择主站作为歌词的目标存储节点');
        updateMediaUploadGate();
        return;
    }
    if (!lyricUpload && !selectedDestination?.writable) {
        alert('请先选择具体的目标存储节点');
        updateMediaUploadGate();
        return;
    }
    if (!lyricUpload && !relativePaths && !currentPath) {
        alert('上传文件前请先进入 data/media/music 或 data/media/vido 下的分类目录');
        return;
    }

    if (window.navigator?.onLine === false) {
        alert('当前网络已离线，请连接网络后重新选择文件');
        return;
    }
    uploadInterrupted = false;
    setUploadControlsDisabled(true);
    $('uploadProgress').classList.remove('hidden');
    $('uploadResults').innerHTML = '';
    $('uploadTaskTitle').textContent = lyricUpload ? '歌词上传任务' : (relativePaths ? '文件夹上传任务' : '多文件上传任务');
    setProgress('currentProgress', 'currentPercent', 0);
    setProgress('totalProgress', 'totalPercent', 0);

    const totalUnits = files.reduce((sum, file) => sum + Math.max(file.size, 1), 0);
    let completedUnits = 0;
    let successCount = 0;
    let failedCount = 0;
    let skippedCount = 0;
    const knownNames = new Map();
    const summary = () => `成功 ${successCount}，失败 ${failedCount}${skippedCount ? `，跳过 ${skippedCount}` : ''}`;
    try {
        for (let index = 0; index < files.length; index += 1) {
            if (uploadInterrupted) break;
            const file = files[index];
            const displayName = relativePaths ? relativePaths[index] : file.name;
            const fileUnits = Math.max(file.size, 1);
            $('currentFileLabel').textContent = `当前：${displayName}`;
            $('totalTaskLabel').textContent = `任务总进度 ${index + 1}/${files.length}`;
            $('uploadSummary').textContent = summary();
            setProgress('currentProgress', 'currentPercent', 0);

            const relativeFolder = relativePaths ? relativePaths[index].split('/').slice(0, -1).join('/') : '';
            const folder = [lyricUpload ? 'lyrics' : currentPath, relativeFolder].filter(Boolean).join('/');
            if (!knownNames.has(folder)) {
                const directory = new URL('/api/v1/media/admin/tree', window.location.origin);
                directory.searchParams.set('path', folder);
                // An unavailable listing does not decide whether a name is occupied.
                const view = await api(directory.href, {cache: 'no-store'}).catch(() => null);
                knownNames.set(folder, new Set(Array.isArray(view?.items) ? view.items.map(item => item.name) : []));
            }
            if (uploadInterrupted) break;
            if (knownNames.get(folder).has(file.name)) {
                skippedCount += 1;
                completedUnits += fileUnits;
                addUploadResult(displayName, 'skip', '同名资源已存在，已跳过');
                setProgress('currentProgress', 'currentPercent', 100);
                setProgress('totalProgress', 'totalPercent', completedUnits / totalUnits * 100);
                continue;
            }

            const fileLimit = lyricUpload ? uploadLimits.max_lyric_file_size : uploadLimits.max_upload_file_size;
            if (file.size > fileLimit) {
                failedCount += 1;
                completedUnits += fileUnits;
                addUploadResult(displayName, 'error', `超过 ${formatSize(fileLimit)} 限制`);
                setProgress('totalProgress', 'totalPercent', completedUnits / totalUnits * 100);
                continue;
            }

            let encrypted = null;
            let selectedUploadID = null;
            try {
                const progress = fraction => {
                    setProgress('currentProgress', 'currentPercent', fraction * 100);
                    setProgress(
                        'totalProgress',
                        'totalPercent',
                        (completedUnits + fileUnits * fraction) / totalUnits * 100,
                    );
                };
                if (!window.FrontierMediaCrypto) throw new Error('上传组件未加载，请刷新页面后重试');
                let result;
                // Recover a prior write first. Only a confirmed cancellation frees the name and quota.
                for (let attempt = 0; ; attempt++) {
                    if (uploadInterrupted) throw new Error('上传已中断');
                    try {
                        $('currentFileLabel').textContent = `当前：${displayName} · 正在加密`;
                        encrypted = await window.FrontierMediaCrypto.encryptUploadFile(file, fraction => progress(fraction * 0.25));
                        if (uploadInterrupted) throw new Error('上传已中断，请重新选择文件重试');
                        selectedUploadID = crypto.randomUUID().replaceAll('-', '');
                        result = await publishSelectedUpload(encrypted, file, {
                            folder, destination: selectedDestination, id: selectedUploadID,
                        }, progress, stage => { $('currentFileLabel').textContent = `当前：${displayName} · ${stage}`; });
                        break;
                    } catch (error) {
                        if (!attempt && selectedUploadID && error.status === 409 && error.responseData?.code === 'upload_name_pending') {
                            const outcome = await resolveSelectedConflict(error.responseData.upload_id, selectedDestination.member_id, displayName);
                            if (outcome === 'occupied') throw Object.assign(new Error('同名资源已存在'), {
                                status: 409, responseData: {code: 'upload_name_occupied'},
                            });
                        } else if (attempt || !error.retryCleanUpload) throw error;
                        await encrypted.cleanup();
                        encrypted = null;
                        selectedUploadID = null;
                        $('currentFileLabel').textContent = `当前：${displayName} · 传输中断，正在重试一次`;
                        await new Promise(resolve => setTimeout(resolve, 1000));
                    }
                }
                successCount += 1;
                knownNames.get(folder).add(file.name);
                const siteType = lyricUpload ? null : (result?.site_type || selectedSiteType);
                const placementDetail = siteType ? `${result.path} · ${uploadSiteLabels[siteType]}` : result.path;
                addUploadResult(displayName, 'ok', placementDetail);
            } catch (error) {
                if (selectedUploadID && error.status === 409 && error.responseData?.code === 'upload_name_occupied') {
                    knownNames.get(folder).add(file.name);
                    skippedCount += 1;
                    addUploadResult(displayName, 'skip', '同名资源已存在，已跳过');
                    setProgress('currentProgress', 'currentPercent', 100);
                } else {
                    failedCount += 1;
                    addUploadResult(displayName, 'error', error.message);
                }
            } finally {
                await encrypted?.cleanup();
            }

            completedUnits += fileUnits;
            // A failed object never presents a successful 100% publication.
            if (failedCount === 0)
                setProgress('currentProgress', 'currentPercent', 100);
            setProgress('totalProgress', 'totalPercent', completedUnits / totalUnits * 100);
        }
    } finally {
        setUploadControlsDisabled(false);
        $('uploadSummary').textContent = uploadInterrupted
            ? `已中断：${summary()}，未上传 ${files.length - successCount - failedCount - skippedCount}`
            : `完成：${summary()}`;
        $('currentFileLabel').textContent = '当前文件处理完成';
        await renderTree().catch(() => {});
        if (lyricUpload) await loadLyricCatalog().catch(() => {});
    }
}

$('download').onclick = async () => {
    const paths = [...selected];
    if (!paths.length) return;
    try {
        if (!sealedMediaDownload) {
            throw new Error('下载方式尚未确认，请刷新管理台后重试');
        }
        const targets = paths.map(path => ({path, resource_id: selectedItemResourceIDs.get(path), kind: selectedItemKinds.get(path)}));
        if (targets.some(target => !target.resource_id)) throw new Error('请选择有资源标识的文件或子目录');
        const plan = await api('/api/v1/media/admin/download/plan', {
            method: 'POST', headers: requestHeaders(), body: JSON.stringify({targets}), cache: 'no-store',
        });
        await window.FrontierMediaCrypto.downloadPlan(plan.items, plan.force_zip === true);
    } catch (error) { alert(error.message); }
};

updateMediaUploadGate();
refreshUploadSiteTypes().catch(() => updateMediaUploadGate());
