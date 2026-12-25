"""Original encrypted artwork round-trip on an isolated HTTPS fixture."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import urllib.parse
import uuid
from playwright.sync_api import sync_playwright
from encrypted_queue_browser import isolated_origin, upload_encrypted
from media_native_browser import regular


def read_ciphertext(request, base, grant, upload):
    # Use the same opaque Local grant as the worker. Never forward a capability
    # to a redirect or to a host selected by an unverified response.
    source = urllib.parse.urljoin(base, grant['source_url'])
    if (grant['source_transport'] != 'Local' or grant['source_owner_id'] != upload['member_id']
            or not re.fullmatch(re.escape(base) + '/api/v1/media/master-local/[a-f0-9]{64}', source)
            or set(grant['source_headers']) != {'X-Media-Capability'}):
        raise ValueError('unexpected local ciphertext grant')
    size = grant['encryption']['ciphertext_size']
    stride = grant['encryption']['chunk_size'] + 16
    assert size == upload['ciphertext_bytes'] and stride > 16
    cipher = bytearray()
    for start in range(0, size, stride):
        end = min(start + stride, size) - 1
        headers = {**grant['source_headers'], 'Range': f'bytes={start}-{end}'}
        raw = request.get(source, headers=headers, max_redirects=0)
        assert raw.status == 206 and raw.headers['content-range'] == f'bytes {start}-{end}/{size}'
        assert len(raw.body()) == end - start + 1
        cipher.extend(raw.body())
    assert len(cipher) == size and hashlib.sha256(cipher).hexdigest() == upload['ciphertext_sha256']
    return cipher


def run(args):
    if not __debug__:
        raise RuntimeError('browser acceptance requires Python assertions')
    base = isolated_origin(args.base_url)
    if not base.startswith('https://') or not re.fullmatch('[a-f0-9]{64}', args.cover_sha256):
        raise ValueError('isolated HTTPS origin and fixture cover SHA-256 required')
    key = os.environ.pop('ADMIN_KEY')
    output = Path(args.output)
    output.mkdir(mode=0o700, parents=True, exist_ok=True)
    fixture = Path(args.fixture).absolute()
    payload = regular(fixture, fixture.parent, 4 * 1024 * 1024)
    assert payload.startswith(b'ID3') and len(payload) >= 10
    folder='music/加密封面验收-'+uuid.uuid4().hex
    uploads=[]
    with sync_playwright() as runtime:
        browser = runtime.chromium.launch(executable_path=os.environ.get('PLAYWRIGHT_CHROMIUM_EXECUTABLE'),
            headless=True, args=['--no-sandbox', '--no-proxy-server', '--disable-background-networking'])
        try:
            context=browser.new_context(viewport={'width':1360,'height':900})
            context.add_init_script("""window.artworkTestBlobs=new Map();
const createArtworkTestURL=URL.createObjectURL.bind(URL);
URL.createObjectURL=blob=>{const url=createArtworkTestURL(blob);window.artworkTestBlobs.set(url,blob);return url;};""")
            admin = browser.new_context()
            login = admin.request.post(base + '/api/v1/media/admin/elevate', form={'token': key}, max_redirects=0)
            assert login.status == 200
            assert context.request.get(base + '/api/v1/media/admin/storage-pool', max_redirects=0).status in (401, 403)
            page = admin.new_page()
            page.goto(base + '/api/v1/media/admin/', wait_until='networkidle')
            page.wait_for_function('() => !!window.FrontierMediaCrypto && typeof publishSelectedUpload === "function"')
            def record_upload(request):
                if re.fullmatch(re.escape(base) + '/api/v1/media/admin/upload/selected/[a-f0-9]{32}/bytes', request.url):
                    uploads.append(request.method)
            admin.on('request', record_upload)
            result = upload_encrypted(page, payload, '01-cover.mp3', folder + '/Album', 'primary')
            remaining=page.evaluate("""async () => {
                const directory=await (await navigator.storage.getDirectory()).getDirectoryHandle('frontiercloud-cipher-upload-v1');
                const names=[];for await (const [name] of directory.entries()) names.push(name);return names;
            }""")
            assert remaining==[],remaining
            assert result['path']==folder+'/Album/01-cover.mp3',result
            assert uploads == ['PUT'], uploads
            admin.close()
            candidates = context.request.get(base + '/api/v1/media/catalog/artwork',
                params={'path': folder + '/Album'}, max_redirects=0).json()
            assert not candidates.get('cover') and len(candidates['metadata_tracks']) == 1
            entry = candidates['metadata_tracks'][0]
            assert entry.get('encryption')
            grants = []
            def record_grant(response):
                if response.url == base + '/api/v1/media/crypto/key' and response.status == 200:
                    grants.append(response.json())
            context.on('response', record_grant)
            page = context.new_page()
            page.goto(base+'/api/v1/media/music/category?'+urllib.parse.urlencode({'path':folder}),wait_until='domcontentloaded')
            page.wait_for_function('() => !!document.querySelector(".card-artwork img")?.naturalWidth', timeout=45000)
            picture=page.locator('.card-artwork img').evaluate("""async image => {
                const bytes=await window.artworkTestBlobs.get(image.src).arrayBuffer();
                return {source:image.src.startsWith('blob:'),sha256:[...new Uint8Array(await crypto.subtle.digest('SHA-256',bytes))].map(x=>x.toString(16).padStart(2,'0')).join(''),width:image.naturalWidth,height:image.naturalHeight};
            }""")
            assert picture['source'] and picture['sha256']==args.cover_sha256,picture
            roundtrip=page.evaluate("""async entry => {
                await FrontierMediaCrypto.prepareCatalog([entry]);
                const response=await fetch(entry.url);const bytes=await response.arrayBuffer();
                const ranged=await fetch(entry.url,{headers:{Range:'bytes=3-9'}});
                return {status:response.status,sha256:[...new Uint8Array(await crypto.subtle.digest('SHA-256',bytes))].map(x=>x.toString(16).padStart(2,'0')).join(''),range_status:ranged.status,range:[...new Uint8Array(await ranged.arrayBuffer())]};
            }""",entry)
            assert roundtrip['status'] == 200 and roundtrip['sha256']==hashlib.sha256(payload).hexdigest() and roundtrip['range_status']==206 and bytes(roundtrip['range'])==payload[3:10],roundtrip
            grant = next((item for item in grants if item['encryption']['file_id'] == entry['encryption']['file_id']), None)
            assert grant, 'no matching authorized ciphertext source observed'
            cipher = read_ciphertext(context.request, base, grant, result)
            assert cipher != payload
            page.screenshot(path=str(output/'encrypted-album.png'))
            proof = {'real_chromium': True, 'private_https_fixture': True, 'original_picture': picture,
                     'browser_encrypted_upload': result, 'browser_temporary_files_after_upload': remaining,
                     'server_ciphertext_matches_browser': True, 'browser_roundtrip': roundtrip, 'fixture_path': result['path']}
            (output/'evidence.json').write_text(json.dumps(proof,ensure_ascii=False,indent=2))
            print(json.dumps(proof,ensure_ascii=False),flush=True)
        finally:
            browser.close()


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--base-url',required=True)
    parser.add_argument('--fixture',required=True)
    parser.add_argument('--cover-sha256',required=True)
    parser.add_argument('--output',required=True)
    run(parser.parse_args())
