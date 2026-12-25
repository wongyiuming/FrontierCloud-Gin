"""Real Chromium encryption acceptance against a fresh loopback TLS fixture."""
import argparse
import base64
import hashlib
import json
import os
import pathlib
import re
import urllib.parse
import zipfile

from playwright.sync_api import sync_playwright


def digest(data):
    return hashlib.sha256(data).hexdigest()


def visible_captcha_answer(svg):
    # Read the public bitmap as a human would. Normal CAPTCHA consumption and
    # registration admission remain enabled; no fixture SQL/security bypass.
    font = (pathlib.Path(__file__).resolve().parents[1] / 'internal/karaoke/captcha.go').read_text()
    glyphs = {tuple(re.findall(r'"([01]{5})"', rows)): character
              for character, rows in re.findall(r"'(.)':\s*\{([^}]+)\}", font)}
    cells = [[[0] * 5 for _ in range(7)] for _ in range(5)]
    for x, y in re.findall(r'M(\d+) (\d+)h3v4h-3z', svg):
        x, y = int(x) - 13, int(y) - 12
        index, column, row = x // 28, (x % 28) // 3, y // 4
        assert 0 <= index < 5 and 0 <= column < 5 and 0 <= row < 7
        cells[index][row][column] = 1
    return ''.join(glyphs[tuple(''.join(map(str, row)) for row in glyph)] for glyph in cells)


def recording_footer(data):
    marker = b'FRONTIERCLOUD-KARAOKE-V1'
    assert data.endswith(marker)
    end = len(data) - len(marker) - 8
    size = int.from_bytes(data[end:end + 8], 'big')
    assert 0 < size <= 2 * 1024 * 1024 and size <= end
    return json.loads(data[end - size:end])


def choose_files(page, button, files, expected_success):
    page.locator('#uploadBtn').click()
    with page.expect_file_chooser() as chooser:
        page.locator(button).click()
    chooser.value.set_files(files)
    name = files['name'] if isinstance(files, dict) else pathlib.Path(files).name
    page.wait_for_function(
        "name => !uploadRunning && document.getElementById('uploadResults').textContent.includes(name)",
        arg=name, timeout=90000)
    summary = page.locator('#uploadSummary').text_content()
    assert summary == f'完成：成功 {expected_success}，失败 {int(not expected_success)}', summary


def selected_targets(admin, paths):
    return admin.evaluate("""async paths => Promise.all(paths.map(async path => {
        const parent = path.slice(0,path.lastIndexOf('/'));
        const tree = await api('/api/v1/media/admin/tree?path='+encodeURIComponent(parent));
        const item = tree.items.find(entry => entry.path === path);
        if (!item?.media_id) throw new Error('Missing resource identity for '+path);
        return {path, resource_id:item.media_id, kind:item.kind};
    }))""", paths)


def download_plan(admin, *paths):
    return admin.evaluate("""async targets=>api('/api/v1/media/admin/download/plan', {
        method:'POST', headers:requestHeaders(), body:JSON.stringify({targets})
    })""", selected_targets(admin, paths))


def delete_file(admin, path):
    target, = selected_targets(admin, [path])
    assert target.pop('kind') == 'file'
    result = admin.evaluate("""async target=>api('/api/v1/media/admin/delete', {
        method:'POST', headers:requestHeaders(), body:JSON.stringify({targets:[target]})
    })""", target)
    deleted, = result['items']
    assert deleted['state'] == 'deleted' and deleted['path'] == path
    assert deleted['resource_id'] == target['resource_id']


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--base-url', required=True)
    parser.add_argument('--fixtures', required=True)
    parser.add_argument('--output', required=True)
    parser.add_argument('--require-direct', action='store_true')
    args = parser.parse_args()
    if args.base_url != 'https://business.fixture.test':
        raise SystemExit('Only a fresh loopback HTTPS fixture is allowed')
    base = args.base_url.rstrip('/')
    fixtures = pathlib.Path(args.fixtures).resolve()
    output = pathlib.Path(args.output).resolve()
    output.mkdir(parents=True, exist_ok=True)
    folder = fixtures / 'encrypted-fixture'
    expected = {name: (folder / name).read_bytes() for name in ('01-first.mp3', '02-second.mp3')}
    assert len(expected['01-first.mp3']) > 1048576, 'first MP3 must cross an authenticated chunk boundary'
    lyric = fixtures / 'crypto-lyrics.lrc'
    lyric_text = lyric.read_text(encoding='utf-8')
    admin_key = os.environ.pop('ADMIN_KEY')
    with sync_playwright() as runtime:
        browser = runtime.chromium.launch(
            executable_path=os.environ.get('PLAYWRIGHT_CHROMIUM_EXECUTABLE'), headless=True,
            args=['--no-sandbox', '--no-proxy-server', '--autoplay-policy=no-user-gesture-required',
                  '--use-fake-device-for-media-stream', '--use-fake-ui-for-media-stream',
                  '--use-file-for-fake-audio-capture=' + str(fixtures / 'silence.wav')])
        admin_context = browser.new_context(accept_downloads=True)
        context = browser.new_context(accept_downloads=True)
        admin_context.add_init_script("""(() => {
            const now=Date.now.bind(Date);
            window.cryptoTestClockOffset=7*60*60*1000;
            Date.now=()=>now()+window.cryptoTestClockOffset;
        })();""")
        context.add_init_script("window.cspViolations=[];document.addEventListener('securitypolicyviolation',e=>window.cspViolations.push(e.effectiveDirective));")
        admin_context.add_init_script("window.cspViolations=[];document.addEventListener('securitypolicyviolation',e=>window.cspViolations.push(e.effectiveDirective));")
        admin_context.add_init_script("window.cryptoTestPageHides=0;addEventListener('pagehide',()=>window.cryptoTestPageHides++);")
        requests = []
        grants = []
        key_statuses = []
        recording_tickets = []
        admin_context.on('request', lambda request: requests.append({'url': request.url, 'method': request.method}))
        context.on('request', lambda request: requests.append({'url': request.url, 'method': request.method}))
        context.on('request', lambda request: recording_tickets.append(json.loads(request.post_data))
                   if request.url.endswith('/recordings/ticket') else None)

        def record_grant(response):
            if response.url == base + '/api/v1/media/crypto/key':
                key_statuses.append(response.status)
                if response.status == 200:
                    grants.append(response.json())

        context.on('response', record_grant)
        login = admin_context.request.post(base + '/api/v1/media/admin/elevate', form={'token': admin_key})
        assert login.status == 200
        assert context.request.get(base + '/api/v1/media/admin/storage-pool', max_redirects=0).status in (401, 403)
        admin = admin_context.new_page()
        worker_errors = []
        worker_versions = {}
        inspector = admin_context.new_cdp_session(admin)
        inspector.on('ServiceWorker.workerErrorReported', lambda event: worker_errors.append(event['errorMessage']))
        inspector.on('ServiceWorker.workerVersionUpdated', lambda event: worker_versions.update(
            {value['versionId']: value for value in event['versions']}))
        inspector.send('ServiceWorker.enable')
        admin.goto(base + '/api/v1/media/admin/', wait_until='networkidle')
        worker_asset = context.request.get(base + '/media-crypto-sw.js')
        assert worker_asset.status == 200
        worker_policy = worker_asset.headers['content-security-policy']
        assert "default-src 'none'" in worker_policy and "script-src 'self'" in worker_policy
        assert "connect-src 'self' https:" in worker_policy
        assert 'unsafe-eval' not in worker_policy and 'unsafe-inline' not in worker_policy
        registered_worker = admin.evaluate("""async () => {
            try {
                const registration=await navigator.serviceWorker.register('/media-crypto-sw.js', {scope:'/',updateViaCache:'none'});
                await Promise.race([navigator.serviceWorker.ready, new Promise((resolve,reject) => {
                    setTimeout(() => reject(new Error('Service Worker activation timed out')), 15000);
                })]);
                return {scope:registration.scope};
            } catch(error) {return {error:error.message};}
        }""")
        assert not registered_worker.get('error'), (registered_worker, worker_errors)
        assert registered_worker['scope'] == base + '/' and worker_errors == []
        admin.locator('.admin-module[data-admin-module="media"] .module-heading').click()
        admin.locator('#uploadSiteType').wait_for(state='visible')
        admin.wait_for_function("() => uploadPoolReady")
        pool = admin.evaluate("() => refreshUploadSiteTypes()")
        assert any(d['site_type'] == 'primary' and d['writable'] for d in pool['upload_destinations']), (
            'Missing writable primary', pool['standalone'],
            [(d['site_type'], bool(d['address'])) for d in pool['upload_destinations']],
            [{k: m.get(k) for k in ('member_kind', 'writable', 'health', 'allocated_bytes',
                                    'available_bytes', 'physical_free_bytes')} for m in pool['members']])
        primary = admin.evaluate("() => [...uploadDestinations.values()].find(d => d.site_type === 'primary' && d.writable).member_id")
        assert re.fullmatch('[0-9a-f]{32}', primary)
        assert admin.locator('#uploadSiteType').input_value() == '' and admin.locator('#uploadFolder').is_disabled()
        admin.locator('#uploadSiteType').select_option(primary)
        admin.locator('.tree-row[data-path="music"]').dblclick()
        admin.wait_for_function("() => currentPath === 'music'")
        choose_files(admin, '#uploadFolder', str(folder), 2)
        admin.locator('.tree-row[data-path="music/encrypted-fixture"]').dblclick()
        admin.locator('.tree-row[data-path="music/encrypted-fixture/01-first.mp3"]').wait_for()
        admin.wait_for_function("() => document.querySelectorAll('.media-site-badge.site-primary').length === 2")
        assert admin.locator('.media-site-badge').all_text_contents() == ['主站', '主站']
        assert sum(item['url'].endswith('/admin/crypto/session') for item in requests) == 1
        # Another file must reuse the same deadline even after a wall-clock jump.
        admin.evaluate('window.cryptoTestClockOffset=-7*60*60*1000')
        assert admin.evaluate("""async () => {
            const root=await navigator.storage.getDirectory();
            const directory=await root.getDirectoryHandle('frontiercloud-cipher-upload-v1');
            let count=0;for await(const entry of directory.entries())count++;return count;
        }""") == 0

        choose_files(admin, '#uploadFiles', str(fixtures / 'silence.wav'), 1)
        choose_files(admin, '#uploadLyrics', str(lyric), 1)
        admin.evaluate("async()=>{currentPath='vido';clearMediaSelection();await renderTree()}")
        choose_files(admin, '#uploadFolder', str(fixtures / 'encrypted-video'), 1)
        admin.evaluate("""async () => await api('/api/v1/media/admin/lyrics/relations', {
            method:'POST', headers:requestHeaders(), body:JSON.stringify({origin_kind:'lyric',
            origin_path:'lyrics/crypto-lyrics.lrc',linked_paths:['music/encrypted-fixture/01-first.mp3'],unlinked_paths:[]})
        })""")
        assert sum(item['url'].endswith('/admin/crypto/session') for item in requests) == 1

        # Artificially fail the encryption component; the upload path must stop
        # before preparing a selected upload and must not switch to plaintext.
        before_uploads = len(requests)
        admin.evaluate("() => {window.testOriginalEncrypt=FrontierMediaCrypto.encryptUploadFile;FrontierMediaCrypto.encryptUploadFile=async()=>{throw new Error('acceptance encryption failure')};}")
        choose_files(admin, '#uploadFiles', {'name': 'must-not-publish.mp4', 'mimeType': 'video/mp4',
                                             'buffer': b'must not leave browser as plaintext'}, 0)
        assert 'acceptance encryption failure' in admin.locator('#uploadResults').text_content()
        assert not any('/upload/' in item['url'] for item in requests[before_uploads:])
        admin.evaluate('FrontierMediaCrypto.encryptUploadFile=window.testOriginalEncrypt;delete window.testOriginalEncrypt')

        # Download the actual stored ciphertext via the same authorized source
        # used by playback; compare its size/hash with the uploaded plaintext.
        plan = download_plan(admin, 'music/encrypted-fixture', 'lyrics/crypto-lyrics.lrc', 'vido/encrypted-video')
        encrypted_items = [item for item in plan['items'] if item.get('encryption')]
        assert len(encrypted_items) == len(plan['items']) == 5
        admin_download_url = admin.url
        with admin.expect_download(timeout=90000) as event:
            admin.evaluate('items=>FrontierMediaCrypto.downloadPlan(items)', plan['items'])
        archive_path = output / 'encrypted.zip'
        event.value.save_as(archive_path)
        assert event.value.failure() is None
        assert admin.url == admin_download_url and admin.evaluate('window.cryptoTestPageHides') == 0
        with zipfile.ZipFile(archive_path) as archive:
            assert archive.testzip() is None
            for name, original in expected.items():
                assert digest(archive.read('music/encrypted-fixture/' + name)) == digest(original)
            assert archive.read('lyrics/crypto-lyrics.lrc').decode('utf-8') == lyric_text
            assert digest(archive.read('music/encrypted-fixture/silence.wav')) == digest((fixtures / 'silence.wav').read_bytes())
            assert digest(archive.read('vido/encrypted-video/clip.mp4')) == digest((fixtures / 'encrypted-video/clip.mp4').read_bytes())
        with admin.expect_download(timeout=90000) as event:
            single_item = next(item for item in encrypted_items if item['path'].endswith('.mp3'))
            admin.evaluate('item=>FrontierMediaCrypto.downloadPlan([item])', single_item)
        single_path = output / 'single-download.mp3'
        event.value.save_as(single_path)
        assert event.value.failure() is None
        assert digest(single_path.read_bytes()) == digest(expected[pathlib.PurePosixPath(single_item['path']).name])
        assert admin.url == admin_download_url and admin.evaluate('window.cryptoTestPageHides') == 0
        assert admin.evaluate('window.cspViolations') == []

        # Idle worker termination removes its keys and page capabilities. The
        # same live page must initiate ZIP directly, without a recovery fetch.
        active_version = next(value for value in worker_versions.values()
                              if value.get('status') == 'activated' and value.get('runningStatus') == 'running'
                              and value.get('scriptURL', '').endswith('/media-crypto-sw.js'))
        inspector.send('ServiceWorker.stopWorker', {'versionId': active_version['versionId']})
        for _ in range(50):
            if worker_versions[active_version['versionId']].get('runningStatus') == 'stopped':
                break
            admin.wait_for_timeout(100)
        assert worker_versions[active_version['versionId']].get('runningStatus') == 'stopped'
        restart_sessions = sum(item['url'].endswith('/media/admin/crypto/session') for item in requests)
        restart_plan = download_plan(admin, 'music/encrypted-fixture')
        with admin.expect_download(timeout=90000) as event:
            admin.evaluate('items=>FrontierMediaCrypto.downloadPlan(items)', restart_plan['items'])
        restarted_path = output / 'worker-restarted.zip'
        event.value.save_as(restarted_path)
        assert event.value.failure() is None
        with zipfile.ZipFile(restarted_path) as archive:
            assert archive.testzip() is None
            for name, original in expected.items():
                assert digest(archive.read('music/encrypted-fixture/' + name)) == digest(original)
            assert digest(archive.read('music/encrypted-fixture/silence.wav')) == digest((fixtures / 'silence.wav').read_bytes())
        assert sum(item['url'].endswith('/media/admin/crypto/session') for item in requests) == restart_sessions
        assert admin.url == admin_download_url and admin.evaluate('window.cryptoTestPageHides') == 0

        # Native video retains normal Range/seek behavior through the same
        # browser adapter. Rename/delete use only supported business APIs.
        video = context.new_page()
        video.goto(base + '/api/v1/media/video/category?path=vido%2Fencrypted-video', wait_until='networkidle')
        video.wait_for_function('() => art && art.video.currentTime > 0.05', timeout=30000)
        assert video.evaluate("art.video.src.includes('/__fc_media/') && !art.video.error")
        video.evaluate('art.currentTime=4')
        video.wait_for_function('() => art.currentTime >= 4 && art.currentTime < 6', timeout=15000)
        assert video.evaluate('window.cspViolations') == []
        video_id = video.evaluate('currentMediaList[0].encryption.file_id')
        video.close()
        renamed = admin.evaluate("""async()=>await api('/api/v1/media/admin/directory/rename', {
            method:'POST',headers:requestHeaders(),body:JSON.stringify({path:'vido/encrypted-video',new_name:'renamed-video'})
        })""")
        assert renamed['new_path'] == 'vido/renamed-video'
        renamed_video = context.new_page()
        renamed_video.goto(base + '/api/v1/media/video/category?path=vido%2Frenamed-video', wait_until='networkidle')
        renamed_video.wait_for_function('() => art && art.video.currentTime > 0.05', timeout=30000)
        assert renamed_video.evaluate('currentMediaList[0].encryption.file_id') == video_id
        assert renamed_video.evaluate("currentMediaList[0].media_path === 'vido/renamed-video/clip.mp4'")
        delete_file(admin, 'vido/renamed-video/clip.mp4')
        before_delete_read = len(key_statuses)
        denied = renamed_video.evaluate("""async () => {
            const item = currentMediaList[0];
            try {
                const response=await fetch(item.url, {headers:{Range:'bytes=0-43'}});
                if (response.status === 503) return true;
                if (response.status !== 206) return false;
                // A streaming Range can send headers before the worker asks the
                // Master for permission to decrypt its first cached chunk.
                await response.body.getReader().read();
                return false;
            } catch (error) { return error instanceof TypeError; }
        }""")
        # An absent sealed listing fails closed with the same 503 as an
        # inaccessible one. Verify independently that the Admin tree removed the entry.
        assert denied and 503 in key_statuses[before_delete_read:], (
            'Deleted object returned bytes or no fresh denial', key_statuses[before_delete_read:])
        assert admin.evaluate("""async()=>!(await api('/api/v1/media/admin/tree?path=vido%2Frenamed-video'))
            .items.some(item=>item.path==='vido/renamed-video/clip.mp4')""")
        renamed_video.close()

        audio_url = base + '/api/v1/media/music/category?path=music%2Fencrypted-fixture'
        audio_session_baseline = sum(item['url'].endswith('/media/crypto/session') for item in requests)
        player = context.new_page()
        player.goto(audio_url, wait_until='domcontentloaded')
        player.wait_for_function('() => art && art.currentTime > 0.05 && window.frontierCloudContinuousAudio.status().active_segment', timeout=45000)
        state = player.evaluate("() => ({index:currentIndex,url:currentMediaList[currentIndex].url,entries:currentMediaList})")
        first_entry = next(item for item in state['entries'] if item['media_path'].endswith('01-first.mp3'))
        assert first_entry.get('encryption')
        assert '/__fc_media/' in first_entry['url']
        assert 'encrypted-fixture' not in urllib.parse.unquote(first_entry['url'])
        crossing = player.evaluate("""async url=>{
            const response=await fetch(url,{credentials:'same-origin',headers:{Range:'bytes=1048541-1048619'}});
            const bytes=new Uint8Array(await response.arrayBuffer());
            return {status:response.status,range:response.headers.get('Content-Range'),
                bytes:btoa(String.fromCharCode(...bytes))};
        }""", first_entry['url'])
        assert crossing['status'] == 206
        assert crossing['range'] == f"bytes 1048541-1048619/{len(expected['01-first.mp3'])}"
        assert base64.b64decode(crossing['bytes']) == expected['01-first.mp3'][1048541:1048620]
        suffix = player.evaluate("""async url=>{
            const response=await fetch(url,{headers:{Range:'bytes=-23'}});return btoa(String.fromCharCode(...new Uint8Array(await response.arrayBuffer())));
        }""", first_entry['url'])
        assert base64.b64decode(suffix) == expected['01-first.mp3'][-23:]
        for grant in grants:
            if grant['encryption']['file_id'] != first_entry['encryption']['file_id']:
                continue
            source_url = urllib.parse.urljoin(base, grant['source_url'])
            assert grant['source_transport'] == 'Local' and grant['source_owner_id'] == primary
            assert re.fullmatch(re.escape(base) + '/api/v1/media/master-local/[a-f0-9]{64}', source_url)
            assert set(grant['source_headers']) == {'X-Media-Capability'}
            assert context.request.get(source_url, headers={'Range': 'bytes=0-43'}).status == 401
            size = grant['encryption']['ciphertext_size']
            chunk = grant['encryption']['chunk_size'] + 16

            def read_cipher(start, stop):
                headers = {**grant['source_headers'], 'Range': f'bytes={start}-{stop-1}'}
                raw = context.request.get(source_url, headers=headers)
                assert raw.status == 206 and raw.headers['content-range'] == f'bytes {start}-{stop-1}/{size}'
                assert raw.headers['content-type'].split(';', 1)[0].strip() == 'application/octet-stream'
                assert 'no-store' in raw.headers.get('cache-control', '').lower()
                assert len(raw.body()) == stop - start
                return raw.body()

            prefix = read_cipher(0, 44)
            cipher = b''.join(read_cipher(i, min(i+chunk, size)) for i in range(0, size, chunk))
            assert len(cipher) == size and cipher[:44] == prefix
            assert digest(cipher) != digest(expected['01-first.mp3'])
            break
        else:
            raise AssertionError('actual encrypted source grant not observed')
        player.wait_for_function("() => activeLyricEntries.some(entry=>entry.text === '浏览器解密歌词')", timeout=15000)
        assert sum(item['url'].endswith('/media/crypto/session') for item in requests) == audio_session_baseline + 1
        video_identity = player.evaluate('window.cryptoAcceptanceVideo=art.video;window.cryptoAcceptanceSource=art.url;true')
        assert video_identity
        player.evaluate('art.currentTime=75')
        player.wait_for_function('() => art.currentTime >= 74.5 && art.currentTime < 80', timeout=45000)
        assert player.evaluate('art.video === window.cryptoAcceptanceVideo')
        player.wait_for_function('() => window.frontierCloudContinuousAudio.status().active_segment?.end !== null', timeout=30000)
        player.evaluate('window.cryptoAcceptanceSource=art.url')
        player.evaluate('art.currentTime=art.duration-0.8')
        player.wait_for_function("() => currentMediaList[currentIndex].media_path.endsWith('02-second.mp3') && art.currentTime > 0.05", timeout=45000)
        assert player.evaluate('art.video === window.cryptoAcceptanceVideo && art.url === window.cryptoAcceptanceSource'), 'continuous transition recreated the media session'
        assert sum(item['url'].endswith('/media/crypto/session') for item in requests) == audio_session_baseline + 1, 'multiple playback files must share one crypto session'
        assert player.evaluate('window.frontierCloudContinuousAudio.status().pipeline_error') is None
        assert player.evaluate('window.cspViolations') == []

        # Read the encrypted lyric through both standalone and karaoke paths.
        lyrics_page = context.new_page()
        lyrics_page.goto(base + '/api/v1/media/lyrics?' + urllib.parse.urlencode({
            'track': first_entry['karaoke_id'], 'resource_id': first_entry['resource_id']}), wait_until='networkidle')
        lyric_urls = [item['url'] for item in requests if '/api/v1/media/lyrics' in item['url']]
        assert any('/lyrics/content?' in url for url in lyric_urls)
        assert all('music/' not in urllib.parse.unquote(url) and 'lyrics/' not in urllib.parse.unquote(
            urllib.parse.urlsplit(url).query) for url in lyric_urls)
        lyrics_page.wait_for_function("() => document.getElementById('lyricsBoard').textContent.includes('浏览器解密歌词')", timeout=15000)
        assert lyrics_page.evaluate('window.cspViolations') == []
        karaoke_id = first_entry['karaoke_id']
        karaoke = context.new_page()
        karaoke.goto(base + '/karaoke/?media=' + urllib.parse.quote(karaoke_id), wait_until='networkidle')
        karaoke.wait_for_function("() => state.lyrics.some(entry=>entry.text==='浏览器解密歌词')", timeout=15000)
        assert karaoke.evaluate("state.context.stream_url.includes('/__fc_media/')")
        assert karaoke.evaluate('window.cspViolations') == []

        assert admin.evaluate("async () => (await api('/api/v1/media/admin/nodes')).role") == 'Master'
        context.grant_permissions(['microphone'], origin=base)
        karaoke_session_baseline = sum(item['url'].endswith('/media/crypto/session') for item in requests)
        karaoke.locator('#record').click()
        karaoke.wait_for_function("() => state.phase === 'recording'", timeout=30000)
        karaoke.wait_for_timeout(1300)
        karaoke.locator('#stop').click()
        karaoke.wait_for_function("() => state.phase === 'preview' && state.recordedBlob?.size > 0", timeout=30000)
        assert karaoke.evaluate("() => state.sourceLyricsEncrypted && !state.account")
        assert '登录上传' in karaoke.locator('#previewHint').inner_text()
        guest = karaoke.evaluate("async () => btoa(String.fromCharCode(...new Uint8Array(await state.recordedBlob.arrayBuffer())))")
        assert '浏览器解密歌词'.encode() not in base64.b64decode(guest)
        assert not base64.b64decode(guest).endswith(b'FRONTIERCLOUD-KARAOKE-V1')
        captcha = context.request.get(base + '/api/v1/karaoke/account/captcha')
        assert captcha.status == 200
        challenge = captcha.json()
        image = context.request.get(urllib.parse.urljoin(base, challenge['image_url']))
        assert image.status == 200
        registered = context.request.post(base + '/api/v1/karaoke/account/register', data={
            'username': 'browser_snapshot_owner', 'password': 'BrowserTest@1234',
            'challenge': challenge['challenge'], 'captcha': visible_captcha_answer(image.text()), 'webrtc_addresses': []})
        assert registered.status == 200, (registered.status, registered.json().get('detail'))
        karaoke.evaluate('async()=>await refreshAccount()')
        assert karaoke.evaluate("() => state.account && sealedRecordingUpload()")
        assert context.request.get(base + '/api/v1/media/admin/storage-pool', max_redirects=0).status in (401, 403)
        assert karaoke.locator('#upload').is_disabled()
        destinations = karaoke.evaluate("recordingDestinations()")
        if args.require_direct:
            assert destinations, 'paired Direct recording destination missing'
        if not destinations:
            # Only a paired Direct storage follower can accept sealed recordings.
            # A fresh single-Master fixture must never fall back to local plaintext.
            assert karaoke.evaluate("state.accountStatus.storage_available === false && state.accountStatus.recording_destinations.length === 0")
            assert not recording_tickets
            print('PASS: recording upload disabled without Direct storage. Upload, history and recording download not exercised.')
        else:
            karaoke.locator('#account').click()
            karaoke.locator('#bindStorage').select_option(destinations[0]['member_id'])
            karaoke.locator('#accountClose').click()
            karaoke.evaluate("state.recordingSnapshot.title=' \\u0085 '+state.recordingSnapshot.title+' \\u0085 '")
            karaoke.locator('#upload').click()
            karaoke.wait_for_function("() => document.getElementById('status').textContent === '录音已上传到个人空间。'", timeout=60000)
            assert len(recording_tickets) == 1
            submitted = recording_tickets[0]
            assert submitted['storage_member_id'] == destinations[0]['member_id']
            assert submitted['preparation_token'] and submitted['cipher_sha256'] and submitted['encryption']
            assert submitted['title'] == karaoke.evaluate('recordingTitle(state.recordingSnapshot.title)')
            assert 'lyrics' not in submitted and '浏览器解密歌词' not in json.dumps(submitted, ensure_ascii=False)
            saved = karaoke.evaluate("async()=>await accountApi('/recordings')")['items']
            assert len(saved) == 1 and saved[0]['recording_id'] == submitted['recording_id']
            assert '浏览器解密歌词' not in json.dumps(saved, ensure_ascii=False)
            delete_file(admin, 'lyrics/crypto-lyrics.lrc')
            karaoke.evaluate('state.lyrics=[];state.activeLyric=-2')
            karaoke.locator('#account').click()
            karaoke.locator('.recording-item').get_by_role('button', name='试听', exact=True).click()
            karaoke.wait_for_function("() => state.lyrics.some(entry=>entry.text==='浏览器解密歌词') && document.getElementById('preview').currentTime > 0", timeout=30000)
            assert sum(item['url'].endswith('/media/crypto/session') for item in requests) == karaoke_session_baseline
            assert karaoke.evaluate('window.cspViolations') == []
            karaoke.locator('#account').click()
            with karaoke.expect_download(timeout=30000) as event:
                karaoke.locator('.recording-item').get_by_role('button', name='下载', exact=True).click()
            recording_path = output / 'encrypted-lyric-recording.webm'
            event.value.save_as(recording_path)
            assert event.value.failure() is None
            # The authorized browser decrypts both recording and footer together.
            data = recording_path.read_bytes()
            footer = recording_footer(data)
            assert len(data) == submitted['encryption']['plaintext_size']
            assert footer['title'] == submitted['title'] and 'preparation_token' not in footer
            assert any(entry['text'] == '浏览器解密歌词' for entry in footer['lyrics'])
            print('PASS: sealed recording ticket, history and decrypted download after lyric deletion')
        karaoke.close()
        lyrics_page.close()
        player.close()

        # Tamper a test-only response, never managed disk bytes. Authentication
        # failure must hold the MSE track, with no plaintext fallthrough/retry loop.
        tampered_requests = []

        def tamper(route):
            original = route.fetch()
            payload = bytearray(original.body())
            if payload:
                payload[0] ^= 1
            tampered_requests.append(route.request.url)
            route.fulfill(response=original, body=bytes(payload))

        context.close()
        context = browser.new_context()
        context.add_init_script("window.cspViolations=[];document.addEventListener('securitypolicyviolation',e=>window.cspViolations.push(e.effectiveDirective));")
        context.route(base + '/api/v1/media/master-local/**', tamper)
        broken = context.new_page()
        broken.goto(audio_url, wait_until='networkidle')
        broken.wait_for_function("""() => currentMediaList.length &&
            FrontierMediaCrypto.failureFor(currentMediaList[currentIndex]?.url) &&
            window.frontierCloudContinuousAudio.status().pipeline_error""", timeout=30000)
        count = len(tampered_requests)
        assert count > 0
        broken.wait_for_timeout(1500)
        assert len(tampered_requests) <= count + 1, 'authenticated decryption failure entered a network retry loop'
        assert broken.evaluate('window.cspViolations') == []
        browser.close()
        print('PASS: real Chromium explicit Master storage selection; bounded encrypted upload; OPFS cleanup; plaintext failure refused; authenticated Range/seek/continuous MP3; native MP4 seek; rename/delete authorization; session reuse; encrypted lyric/karaoke; ZIP64/single downloads; tamper held')


if __name__ == '__main__':
    main()
