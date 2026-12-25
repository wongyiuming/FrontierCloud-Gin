"""Real encrypted playback on the private five-node browser fixture."""
import argparse
import base64
import json
import os
from pathlib import Path
import re
import time
from urllib.parse import unquote

from playwright.sync_api import sync_playwright
from media_crypto_browser import choose_files


BASE = 'https://business.fixture.test'
MEDIA = BASE + '/api/v1/media'


def switch(output, action):
    (output / action).touch()
    deadline = time.monotonic() + 110
    while not (output / (action + '.done')).exists():
        assert time.monotonic() < deadline, action + ' timed out'
        time.sleep(.25)


def publish(admin, node, folder):
    member = node['member_id']
    admin.wait_for_function('id => uploadPoolReady && uploadDestinations.get(id)?.writable', arg=member)
    admin.locator('#uploadSiteType').select_option(member)
    assert admin.evaluate('currentPath') == 'music'
    choose_files(admin, '#uploadFolder', str(folder), 1)
    data = admin.evaluate("name => api('/api/v1/media/admin/tree?path=music%2F' + name)", folder.name)
    item, = data['items']
    assert item['storage_member_id'] == member
    assert item['path'] == 'music/' + folder.name + '/' + next(folder.iterdir()).name
    print('Published to', node['host'], flush=True)


def play(browser, node, folder, output, offline=False):
    # Each run is cold. No prior ciphertext, grants or Admin cookies can help.
    context = browser.new_context()
    assert context.request.get(MEDIA + '/admin/storage-pool', max_redirects=0).status in (401, 403)
    player = context.new_page()
    grants, sources, failures = [], [], []

    def response(reply):
        if reply.url == MEDIA + '/crypto/key' and reply.status == 200:
            grant = reply.json()
            grants.append((grant['source_owner_id'], grant['source_transport'], grant['source_url'],
                           list(grant['source_headers']), bool(grant.get('key_envelope'))))
        if reply.status == 206:
            sources.append(reply.url)
        if reply.status >= 500:
            failures.append(reply.url)

    context.on('response', response)
    context.on('requestfailed', lambda req: failures.append(req.url))
    direct = node['transport'] == 'Direct'
    mode = node['transport'].lower()
    endpoint = node['origin'] + '/internal/v1/opaque-media/' if direct else MEDIA + '/opaque-local-follower-relay/'
    if offline:
        switch(output, 'stop-' + mode)
    address = MEDIA + '/music/category?path=music%2F' + folder.name
    response_page = player.goto(address, wait_until='domcontentloaded')
    assert response_page.status == 200 and response_page.url == address
    # The category may navigate to the player. Observe the player once its
    # first key request completes, before allowing the owner to restart.
    deadline = time.monotonic() + 40
    while not grants and time.monotonic() < deadline:
        player.wait_for_timeout(150)
    assert grants, 'Master did not issue a cold playback grant'
    page_start = player.evaluate('performance.timeOrigin')
    if offline:
        assert grants[0][0:2] == (node['member_id'], node['transport']) and grants[0][4]
        player.wait_for_timeout(2500)
        assert not any(url.startswith(endpoint) for url in sources)
        assert player.evaluate('!art || !art.currentTime')
        switch(output, 'start-' + mode)
    player.wait_for_function('() => art && art.currentTime > 0.25 && window.frontierCloudContinuousAudio.status().active_segment',
                             timeout=90000)
    assert player.evaluate('performance.timeOrigin') == page_start
    assert player.evaluate('currentMediaList[currentIndex].media_path') == (
        'music/' + folder.name + '/' + next(folder.iterdir()).name)
    url = player.evaluate('currentMediaList[currentIndex].url')
    assert '/__fc_media/' in url and folder.name not in unquote(url) and '.mp3' not in unquote(url)
    result = player.evaluate("""async url => {
        const r = await fetch(url, {headers:{Range:'bytes=17-78'}});
        const bytes = new Uint8Array(await r.arrayBuffer());
        return [r.status, r.headers.get('content-range'), btoa(String.fromCharCode(...bytes))];
    }""", url)
    original = next(folder.iterdir()).read_bytes()
    assert result[:2] == [206, f'bytes 17-78/{len(original)}']
    assert base64.b64decode(result[2]) == original[17:79]
    assert grants
    for owner, mode, source, headers, envelope in grants:
        assert (owner, mode) == (node['member_id'], node['transport'])
        assert envelope and re.fullmatch(re.escape(endpoint) + '[a-f0-9]{64}', source)
        assert headers == (['X-Media-Capability'] if direct else ['X-Media-Relay'])
    assert any(url in sources for _, _, url, _, _ in grants), 'No native ciphertext read'
    if offline:
        assert any(url.startswith(endpoint) for url in failures) or player.evaluate(
            'window.frontierCloudContinuousFetchRetry.status().resume_count > 0')
    context.close()
    print('PASS:', node['host'], node['transport'], 'offline recovery' if offline else 'cold playback',
          'and byte-exact Range', flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--fixtures', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    fleet = json.loads((args.fixtures / 'fleet-public.json').read_text())
    nodes = fleet['direct'] + fleet['relay']
    assert [n['transport'] for n in nodes] == ['Direct', 'Direct', 'Relay', 'Relay']
    assert len(set(n['member_id'] for n in nodes)) == 4
    cases = [(node, args.fixtures / f'owner-{i}') for i, node in enumerate(nodes, 1)]
    key = os.environ.pop('ADMIN_KEY')
    with sync_playwright() as runtime:
        browser = runtime.chromium.launch(executable_path=os.environ.get('PLAYWRIGHT_CHROMIUM_EXECUTABLE'),
            args=['--no-sandbox', '--no-proxy-server', '--autoplay-policy=no-user-gesture-required'])
        manager = browser.new_context()
        assert manager.request.post(MEDIA + '/admin/elevate', form={'token': key}).status == 200
        admin = manager.new_page()
        admin.goto(MEDIA + '/admin/', wait_until='networkidle')
        admin.locator('.admin-module[data-admin-module="media"] .module-heading').click()
        admin.locator('.tree-row[data-path="music"]').dblclick()
        admin.wait_for_function("() => currentPath === 'music'")
        for node, folder in cases:
            publish(admin, node, folder)
        manager.close()
        switch(args.output, 'recreate-master')
        for node, folder in cases[1::2]:
            play(browser, node, folder, args.output)
        for node, folder in cases[::2]:
            play(browser, node, folder, args.output, offline=True)
        browser.close()


if __name__ == '__main__':
    main()
