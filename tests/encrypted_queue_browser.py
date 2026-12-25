"""Real encrypted MP3 queue, original artwork and MSE acceptance on isolated nodes."""
import argparse
import base64
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import struct
import subprocess
import tempfile
import urllib.parse
import uuid
import zlib

from playwright.sync_api import sync_playwright
from media_native_browser import private_json, regular

CIPHER_CACHE_BYTES = 32 * 1024 * 1024


def isolated_origin(value):
    """Accept explicit loopback listeners and the private browser TLS fixture."""
    if value in ('https://business.fixture.test', 'https://business.fixture.test/'):
        return 'https://business.fixture.test'
    match = re.fullmatch(r'https?://127\.0\.0\.1:([1-9][0-9]{0,4})/?', value)
    if not match or int(match[1]) > 65535:
        raise ValueError('use a loopback listener with an explicit port or the private browser TLS fixture')
    # Chromium omits default ports from request URLs and page origins.
    parsed = urllib.parse.urlsplit(value)
    if parsed.port == {'http': 80, 'https': 443}[parsed.scheme]:
        return parsed.scheme + '://127.0.0.1'
    return value.rstrip('/')


def read_queue_fixture(path):
    """Read the exact private handoff written by fleetEncryptedQueueBrowserGate."""
    root = path.parent
    if (not path.is_absolute() or '..' in path.parts or path.name != 'encrypted-queue-fixture.json'
            or root.name != 'go-sqlite' or not re.fullmatch('fc-native-matrix-[A-Za-z0-9]+', root.parent.name)):
        raise ValueError('expected the isolated native queue handoff')
    value = json.loads(regular(path, root.parent, 32768))
    if not isinstance(value, dict) or value.get('origin') != 'https://site0.fleet.invalid':
        raise ValueError('unexpected queue origin')
    hosts = value.get('hosts')
    if not isinstance(hosts, dict) or set(hosts) != {f'site{i}.fleet.invalid' for i in range(5)}:
        raise ValueError('expected the five native fixture hosts')
    networks = [ipaddress.ip_network(prefix) for prefix in ('10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16')]
    for address in hosts.values():
        if not isinstance(address, str) or not any(ipaddress.IPv4Address(address) in net for net in networks):
            raise ValueError('expected private Docker IPv4 addresses')
    credential = root / 'site0/secrets/admin_key'
    if value.get('admin_key_file') != str(credential):
        raise ValueError('unexpected queue credential path')
    key = regular(credential, root.parent, 4096).decode().strip()
    if not 16 <= len(key) <= 512 or credential.stat().st_mode & 0o077:
        raise ValueError('expected a private fixture credential')
    ca = regular(root / 'certs/ca.pem', root.parent, 65536)
    if not ca.startswith(b'-----BEGIN CERTIFICATE-----'):
        raise ValueError('expected a native fixture CA')
    return value, key, ca


def trust_fixture_ca(home, ca):
    # Keep the test root in this Chromium profile only.
    certificate = home / 'ca.pem'
    certificate.write_bytes(ca)
    nss = home / '.pki/nssdb'
    nss.mkdir(mode=0o700, parents=True)
    alternate = home / '.local/share/pki/nssdb'
    alternate.parent.mkdir(parents=True)
    alternate.symlink_to(nss, target_is_directory=True)
    subprocess.run(['certutil', '-N', '-d', 'sql:' + str(nss), '--empty-password'], check=True, timeout=30)
    subprocess.run(['certutil', '-A', '-d', 'sql:' + str(nss), '-n', 'fleet', '-t', 'C,,',
                    '-i', str(certificate)], check=True, timeout=30)


def upload_encrypted(page, payload, name, folder, site, member_id=None):
    """Exercise the same explicit member selection and publish flow as Admin."""
    return page.evaluate("""async ({payload,name,folder,site,member}) => {
        const pool=await refreshUploadSiteTypes();
        const available=pool.upload_destinations.filter(d=>d.site_type===site && d.writable &&
            (!member || member===d.member_id));
        if(available.length!==1) throw new Error('fixture requires one explicit writable destination');
        const destination=available[0];
        const file=new File([Uint8Array.from(atob(payload),c=>c.charCodeAt(0))],name,{type:'audio/mpeg'});
        const encrypted=await FrontierMediaCrypto.encryptUploadFile(file);
        try {
            const id=crypto.randomUUID().replaceAll('-','');
            const result=await publishSelectedUpload(encrypted,file,{folder,destination,id},()=>{});
            const ciphertext_sha256=await uploadSHA256(encrypted.file,()=>{},()=>{});
            return {path:result.path,member_id:destination.member_id,ciphertext_sha256,
                ciphertext_bytes:encrypted.file.size};
        } finally {await encrypted.cleanup();}
    }""", {'payload': base64.b64encode(payload).decode(), 'name': name, 'folder': folder, 'site': site,
             'member': member_id})


def digest(data):
    return hashlib.sha256(data).hexdigest()


def syncsafe(size):
    return bytes((size >> shift) & 127 for shift in (21, 14, 7, 0))


def picture(index):
    # Distinct, valid source pictures expose accidental first-track reuse.
    def chunk(kind, data):
        return struct.pack('>I', len(data)) + kind + data + struct.pack('>I', zlib.crc32(kind + data))
    color = bytes((220 if index == 0 else 30, 220 if index == 1 else 30, 220 if index == 2 else 30))
    return (b'\x89PNG\r\n\x1a\n' + chunk(b'IHDR', struct.pack('>IIBBBBB', 64, 64, 8, 2, 0, 0, 0))
            + chunk(b'IDAT', zlib.compress((b'\x00' + color * 64) * 64)) + chunk(b'IEND', b''))


def fixture_tracks(source):
    path = Path(source).absolute()
    raw = regular(path, path.parent, CIPHER_CACHE_BYTES)
    if raw.startswith(b'ID3'):
        if len(raw) < 10 or any(byte >= 128 for byte in raw[6:10]):
            raise ValueError('invalid MP3 fixture ID3 header')
        size = sum((raw[6 + i] & 127) << shift for i, shift in enumerate((21, 14, 7, 0)))
        raw = raw[10 + size:]
    assert raw and raw[0] == 255, 'real MP3 audio frames required'
    result = []
    for index in range(3):
        image = picture(index)
        def frame(name, data):
            return name.encode() + syncsafe(len(data)) + b'\x00\x00' + data
        body = (frame('TIT2', b'\x03' + ('Queue track ' + str(index + 1)).encode())
                + frame('TPE1', b'\x03Queue acceptance') + frame('TALB', b'\x03Encrypted queue')
                + frame('APIC', b'\x03image/png\x00\x03\x00' + image))
        result.append({'name': f'{index + 1:02d}-queue.mp3', 'bytes': b'ID3\x04\x00\x00' + syncsafe(len(body)) + body + raw,
                       'picture_sha256': digest(image)})
    return result


def run(args):
    if not __debug__:
        raise RuntimeError('browser acceptance requires Python assertions')
    key = os.environ.pop('ADMIN_KEY', None)
    if args.fleet:
        fixture, key, ca = read_queue_fixture(Path(args.fleet))
        base = fixture['origin']
        if args.site != 'relay':
            raise ValueError('the native queue gate requires a Relay fixture')
    else:
        fixture = {}
        base = isolated_origin(args.base_url)
        if not base.startswith('https://') or not key:
            raise ValueError('isolated HTTPS fixture and disposable ADMIN_KEY required')
    output = Path(args.output)
    output.mkdir(mode=0o700, parents=True, exist_ok=True)
    tracks = fixture_tracks(args.audio)
    folder = 'music/Encrypted-queue-' + uuid.uuid4().hex + '/Album'
    proof = {'passed': False, 'fixture_directory': folder, 'relay_verified': False, 'artwork_starved': args.starve_artwork}
    with tempfile.TemporaryDirectory(prefix='fc-queue-') as profile, sync_playwright() as runtime:
        env = dict(os.environ)
        if fixture:
            trust_fixture_ca(Path(profile), ca)
            env['HOME'] = profile
        rules = ','.join('MAP ' + host + ' ' + ip for host, ip in fixture.get('hosts', {}).items())
        browser = runtime.chromium.launch(executable_path=os.environ.get('PLAYWRIGHT_CHROMIUM_EXECUTABLE'), headless=True,
            env=env, args=['--no-sandbox', '--disable-background-networking', '--autoplay-policy=no-user-gesture-required', '--no-proxy-server']
                 + (['--host-resolver-rules=' + rules] if rules else []))
        admin_context = browser.new_context()
        context = browser.new_context(viewport={'width': 1400, 'height': 1100})
        if args.starve_artwork:
            context.add_init_script('window.requestIdleCallback=()=>1;window.cancelIdleCallback=()=>{}')
        worker_requests = []
        unexpected_worker = set()
        key_requests = []
        key_statuses = []
        grant_sources = set()
        def observe_key(response):
            if response.url != base + '/api/v1/media/crypto/key':
                return
            key_statuses.append(response.status)
            if response.status == 200:
                grant = response.json()
                grant_sources.add((grant['source_owner_id'], grant['source_transport']))
        def record_request(request):
            if request.url == base + '/api/v1/media/crypto/key':
                key_requests.append(request.method)
            if request.service_worker and request.resource_type != 'script':
                # Chromium classifies this worker importScripts dependency as "other".
                if request.url.split('?', 1)[0] == base + '/static/js/compiled/media-crypto-common.js' and request.method == 'GET':
                    return
                route = 'opaque-local-follower-relay' if args.site == 'relay' else 'master-local'
                opaque = re.fullmatch(re.escape(base) + '/api/v1/media/' + route + '/[a-f0-9]{64}', request.url)
                worker_requests.append(bool(opaque and request.method == 'GET'))
                if not worker_requests[-1]:
                    path = urllib.parse.urlsplit(request.url).path
                    unexpected_worker.add((request.method, request.resource_type,
                                           path if path.startswith('/static/js/') else path.rsplit('/', 1)[0][:48]))
        context.on('request', record_request)
        context.on('response', observe_key)
        page = context.new_page()
        errors = []
        failures = []
        player_requests = []
        page.on('requestfailed', lambda request: failures.append(request.failure))
        page.on('pageerror', lambda error: errors.append(error.name))
        try:
            admin = admin_context.new_page()
            landing = admin.goto(base + '/api/v1/media/', wait_until='domcontentloaded')
            if not landing or landing.status != 200 or not admin.url.startswith(base + '/'):
                raise ValueError('verified fixture landing page required before login')
            login = admin.evaluate("""async key=>{const r=await fetch('/api/v1/media/admin/elevate',{
                method:'POST',mode:'same-origin',redirect:'error',body:new URLSearchParams({token:key})});
                return r.status;}""", key)
            assert login == 200, login
            admin.goto(base + '/api/v1/media/admin/', wait_until='networkidle')
            admin.wait_for_function('() => !!window.FrontierMediaCrypto && typeof publishSelectedUpload === "function"')
            proof['uploads'] = []
            for track in tracks:
                uploaded = upload_encrypted(admin, track['bytes'], track['name'], folder, args.site, args.member_id)
                assert uploaded['path'] == folder + '/' + track['name'], uploaded
                proof['uploads'].append({'path': uploaded['path'], 'plaintext_sha256': digest(track['bytes']),
                                         'ciphertext_bytes': uploaded['ciphertext_bytes'],
                                         'original_picture_sha256': track['picture_sha256']})
            # Only assert zero network reads for a fixture that fits the cache.
            if sum(item['ciphertext_bytes'] for item in proof['uploads']) > CIPHER_CACHE_BYTES:
                raise ValueError('use a smaller MP3 for the full-queue cache reuse test')
            tree = admin.evaluate("""async path=>await api('/api/v1/media/admin/tree?'+new URLSearchParams({path}))""", folder)
            expected_transport = 'Relay' if args.site == 'relay' else 'Local'
            assert len(tree['items']) == 3 and all(
                item['storage_member_id'] == uploaded['member_id'] for item in tree['items']), 'unexpected file placement'
            proof['placement'] = {'transport': expected_transport, 'count': len(tree['items'])}
            url = base + '/api/v1/media/music/category?' + urllib.parse.urlencode({'path': folder})
            page.on('request', lambda request: player_requests.append(urllib.parse.urlsplit(request.url).path))
            page.goto(url, wait_until='domcontentloaded')
            page.wait_for_function('() => typeof currentMediaList !== "undefined" && currentMediaList.length === 3 && art', timeout=45000)
            page.wait_for_function('() => art.currentTime>0.1 && frontierCloudContinuousAudio.status().active', timeout=45000)
            page.wait_for_timeout(2000)
            def assert_no_player_artwork():
                assert page.evaluate('''()=>typeof FrontierMusicMetadata==='undefined' &&
                    document.querySelectorAll('.media-item img').length===0 &&
                    currentMediaList.map(t=>t.title).join(',')==='01-queue,02-queue,03-queue' ''')
                assert not any(path in ('/api/v1/media/metadata', '/api/v1/media/cover') for path in player_requests), player_requests
            assert_no_player_artwork()
            proof['player_filename_labels_without_artwork'] = True
            entries = page.evaluate('currentMediaList.map(t=>({url:t.url,encrypted:!!t.encryption}))')
            assert len(entries) == 3 and all(entry['encrypted'] and
                re.fullmatch(r'/__fc_media/[a-f0-9]{32}/@sealed/[a-f0-9]{32}\?object=[a-f0-9]{32}',
                             urllib.parse.unquote(entry['url'])) for entry in entries), 'unsealed player URL'
            proof['sealed_player_urls_verified'] = True
            proof['manual'] = []
            for index in (1, 2, 0):
                page.locator(f'.media-item[data-index="{index}"]').click()
                page.wait_for_function('index => currentIndex===index && art.currentTime>0.1 && frontierCloudContinuousAudio.status().active && !frontierCloudContinuousAudio.status().pipeline_error', arg=index, timeout=45000)
                state = page.evaluate('({status:frontierCloudContinuousAudio.status(),title:art.title,track:currentMediaList[currentIndex].title})')
                assert state['title'] == state['track'], state
                assert_no_player_artwork()
                proof['manual'].append(state)
            proof['manual_mse_verified'] = True
            page.evaluate('window.queueVideo=art.video; window.queueSource=art.url')
            proof['automatic'] = []
            for index in (1, 2):
                page.wait_for_function('() => frontierCloudContinuousAudio.status().active_segment?.end !== null', timeout=45000)
                page.evaluate('art.currentTime=art.duration-2')
                page.wait_for_function('()=>!art.video.seeking', timeout=45000)
                assert page.evaluate('currentIndex') == index - 1, 'seek must settle before observing the automatic transition'
                page.wait_for_function('index => currentIndex===index && art.currentTime>0.1', arg=index, timeout=45000)
                assert page.evaluate('art.video===queueVideo && art.url===queueSource'), 'automatic transition recreated MSE'
                assert_no_player_artwork()
                proof['automatic'].append(page.evaluate('frontierCloudContinuousAudio.status()'))
            proof['automatic_mse_verified'] = True
            # Repeated category artwork reads exercise the real decryption worker.
            page.evaluate('art.pause()')
            page.wait_for_timeout(1000)
            category = context.new_page()
            # The page may display Blob images but CSP disallows fetch(blob:).
            # Observe the original Blob assigned to the rendered URL.
            category.add_init_script("""window.artworkTestBlobs = new Map();
                const create = URL.createObjectURL.bind(URL);
                URL.createObjectURL = blob => {
                    const url = create(blob);
                    window.artworkTestBlobs.set(url, blob);
                    return url;
                };""")
            parent = folder.rsplit('/', 1)[0]
            category.goto(base + '/api/v1/media/music/category?' + urllib.parse.urlencode({'path': parent}), wait_until='domcontentloaded')
            name = folder.split('/')[-1]
            category.wait_for_function('(name)=>[...document.querySelectorAll("a.card")].some(c=>c.title===name)', arg=name, timeout=45000)
            category.get_by_title(name, exact=True).scroll_into_view_if_needed()
            category.wait_for_function('(name)=>!![...document.querySelectorAll("a.card")].find(c=>c.title===name)?.querySelector("img")?.naturalWidth', arg=name, timeout=45000)
            shown = category.get_by_title(name, exact=True).locator('img').evaluate("""async image=>{
                const bytes=await window.artworkTestBlobs.get(image.src).arrayBuffer();
                return [...new Uint8Array(await crypto.subtle.digest('SHA-256',bytes))].map(x=>x.toString(16).padStart(2,'0')).join('');}""")
            assert shown == tracks[0]['picture_sha256'], 'category rendered a different original picture'
            proof['rendered_picture_sha256'] = shown
            original_hashes = category.evaluate("""async path=>{
                const response=await fetch('/api/v1/media/catalog/artwork?'+new URLSearchParams({path}));
                if(!response.ok)throw Error('category candidates unavailable');
                const candidates=(await response.json()).metadata_tracks;
                return Promise.all(candidates.map(async media=>{
                    const tags=await FrontierMusicMetadata.metadata(media);
                    if(Object.keys(tags).join(',')!=='cover')throw Error('category exposed text tags');
                    const image=window.artworkTestBlobs.get(tags.cover);
                    if(!image)throw Error('category cover unavailable');
                    const bytes=await image.arrayBuffer();
                    return {path:media.media_path,sha256:[...new Uint8Array(await crypto.subtle.digest('SHA-256',bytes))].map(x=>x.toString(16).padStart(2,'0')).join('')};}));
            }""", folder)
            category.close()
            assert [item['sha256'] for item in original_hashes] == [track['picture_sha256'] for track in tracks], original_hashes
            proof['original_picture_hashes'] = original_hashes
            proof['own_original_pictures_verified'] = True
            assert worker_requests and all(worker_requests), ('expected opaque ciphertext reads', len(worker_requests), unexpected_worker)
            before_cache = len(worker_requests)
            cache = page.evaluate("""async()=>{const entry={...currentMediaList[0]};await FrontierMediaCrypto.prepareCatalog([entry]);
                const one=await (await fetch(entry.url,{headers:{Range:'bytes=0-31'}})).arrayBuffer();
                const two=await (await fetch(entry.url,{headers:{Range:'bytes=0-31'}})).arrayBuffer();
                return {same:[...new Uint8Array(one)].join() === [...new Uint8Array(two)].join(),bytes:two.byteLength};}""")
            assert cache == {'same': True, 'bytes': 32}, cache
            proof['cache_reads'] = cache
            assert len(worker_requests) == before_cache, 'unexpected worker request on warm read'
            proof['cache_worker_network_requests'] = len(worker_requests) - before_cache
            proof['initial_worker_network_requests'] = before_cache
            proof['cipher_cache_reuse_verified'] = True
            page.screenshot(path=str(output / 'encrypted-queue.png'), full_page=True)
            assert errors == [], errors
            proof['page_errors'] = errors
            before_keys = len(key_requests)
            revisit = context.new_page()
            revisit.goto(url, wait_until='domcontentloaded')
            revisit.wait_for_function('() => typeof art!=="undefined" && art?.currentTime>0.1 && frontierCloudContinuousAudio.status().active', timeout=45000)
            revisit.evaluate('art.pause()')
            assert len(key_requests) > before_keys, 'a new page must obtain its own authorization'
            assert len(worker_requests) == before_cache, 'page navigation should reuse cached ciphertext while obtaining fresh keys'
            proof['cross_page_cache'] = {'fresh_key_requests': len(key_requests) - before_keys,
                                         'ciphertext_requests': len(worker_requests) - before_cache}
            revisit.close()
            # Hiding affects discovery. The same active object remains playable
            # at a known address, with a fresh decision even on a warm read.
            def listed(include_hidden):
                return page.evaluate("""async ({parent,name,include_hidden})=>{
                    const params=new URLSearchParams({media_type:'music',path:parent});
                    if(include_hidden)params.set('include_hidden','true');
                    const response=await fetch('/api/v1/media/catalog/categories?'+params);
                    if(!response.ok)throw Error('category discovery unavailable');
                    return (await response.json()).entries.some(entry=>entry.name===name);
                }""", {'parent': parent, 'name': name, 'include_hidden': include_hidden})
            assert listed(False), 'test album missing before hide'
            hidden_applied = False
            try:
                admin.evaluate("""async path=>await api('/api/v1/media/admin/hide',{
                    method:'POST',headers:requestHeaders(),body:JSON.stringify({paths:[path],hidden:true})})""", folder)
                hidden_applied = True
                assert not listed(False) and listed(True), 'hidden album discovery inconsistent'
                before_keys = len(key_statuses)
                data = page.evaluate("""async()=>{
                    const r=await fetch(currentMediaList[0].url,{headers:{Range:'bytes=0-31'}});
                    if(r.status!==206)throw Error('known address unavailable');
                    return [...new Uint8Array(await r.arrayBuffer())];
                }""")
                assert bytes(data) == tracks[0]['bytes'][:32] and 200 in key_statuses[before_keys:]
                proof['hidden_exact_address_reauthorized'] = True
            finally:
                if hidden_applied:
                    admin.evaluate("""async path=>await api('/api/v1/media/admin/hide',{
                        method:'POST',headers:requestHeaders(),body:JSON.stringify({paths:[path],hidden:false})})""", folder)
            assert listed(False), 'album missing after unhide'

            # Remove only this run's generated file by its original identity.
            # A previously cached ciphertext chunk cannot bypass revocation.
            target = next(item for item in tree['items'] if item['path'] == folder + '/' + tracks[0]['name'])
            deleted = admin.evaluate("""async target=>await api('/api/v1/media/admin/delete',{
                method:'POST',headers:requestHeaders(),body:JSON.stringify({targets:[target]})})""",
                {'path': target['path'], 'resource_id': target['media_id']})
            item, = deleted['items']
            assert item['state'] == 'deleted' and item['resource_id'] == target['media_id']
            before_keys = len(key_statuses)
            denied = page.evaluate("""async()=>{
                try {
                    const response=await fetch(currentMediaList[0].url,{headers:{Range:'bytes=0-31'}});
                    if(response.status===503)return true;
                    await response.body.getReader().read();
                    return false;
                } catch(error) {return true;}
            }""")
            assert denied and 503 in key_statuses[before_keys:], 'deleted source remained readable from cache'
            proof['warm_cache_deleted_source_denied'] = True
            assert grant_sources == {(uploaded['member_id'], expected_transport)}, 'unexpected source owner or transport'
            proof['relay_verified'] = args.site == 'relay'
            assert errors == [], errors
            proof['passed'] = True
            print('PASS:', expected_transport, 'encrypted queue, original artwork, warm reads, hidden and deleted tracks')
        except Exception as error:
            proof['error'] = type(error).__name__
            try:
                proof['failure_state'] = page.evaluate("""() => ({index:typeof currentIndex==='undefined'?null:currentIndex,
                    status:window.frontierCloudContinuousAudio?.status(), notice:typeof art==='undefined'?null:art?.notice?.show,
                    audio:typeof art==='undefined'?null:{time:art?.currentTime,duration:art?.duration,paused:art?.video?.paused,
                        readyState:art?.video?.readyState,error:art?.video?.error?.message},
                    tracks:typeof currentMediaList==='undefined'?null:currentMediaList.map(t=>({title:t.title,type:t.type,path:t.media_path}))})""")
                page.screenshot(path=str(output / 'failure.png'), full_page=True)
            except Exception as diagnostic_error:
                proof['diagnostic_error'] = type(diagnostic_error).__name__
            raise
        finally:
            proof['request_failures'] = failures
            browser.close()
            (output / 'evidence.json').write_text(json.dumps(proof, ensure_ascii=False, indent=2), encoding='utf-8')
            if fixture:
                private_json(Path(args.fleet).with_name('encrypted-queue-result.json'), proof)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    target = parser.add_mutually_exclusive_group(required=True)
    target.add_argument('--fleet')
    target.add_argument('--base-url')
    parser.add_argument('--site', choices=('primary', 'relay'), help='defaults to Relay for a fleet and primary otherwise')
    parser.add_argument('--member-id', help='exact fixture destination for multi-member fleets')
    parser.add_argument('--audio', required=True)
    parser.add_argument('--output', required=True)
    parser.add_argument('--starve-artwork', action='store_true', help='Disable idle callbacks while category covers and player transitions are exercised')
    arguments = parser.parse_args()
    if arguments.site is None:
        arguments.site = 'relay' if arguments.fleet else 'primary'
    run(arguments)
