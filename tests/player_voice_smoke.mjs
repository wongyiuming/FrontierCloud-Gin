import assert from 'node:assert/strict';
import fs from 'node:fs';
import vm from 'node:vm';

const source = fs.readFileSync('static/js/player-voice.js', 'utf8');

function fixture({support = 'SpeechRecognition', secure = true, kind = 'audio', allowed = true} = {}) {
    const elements = new Map(), actions = [], sessions = [], timers = new Set();
    function element(name) {
        if (elements.has(name)) return elements.get(name);
        const events = {};
        const node = {
            textContent: '', value: '', children: [],
            append(child) { this.children.push(child); },
            querySelector: element, focus() {},
            setAttribute(key, value) { this[key] = value; },
            addEventListener(key, callback) { events[key] = callback; },
            fire(key, event = {}) { events[key]({...event, preventDefault() {}}); },
            click() { this.fire('click'); },
            showModal() { this.open = true; },
            close() { this.open = false; this.fire('close'); },
        };
        elements.set(name, node);
        return node;
    }

    const window = Object.assign(element('window'), {
        location: {assign: url => actions.push(url)}, HTMLDialogElement: class {}, isSecureContext: secure,
        FrontierPlayerLayout: {metrics: () => ({wideLayout: true}), expand: () => actions.push('show'), collapse: () => actions.push('hide')},
    });
    if (support) window[support] = class {
        start() { sessions.push(this); this.onstart(); }
        abort() { this.aborted = true; this.onend(); }
        say(transcript, isFinal = true) {
            this.onresult({resultIndex: 0, results: [{isFinal, 0: {transcript}}]});
        }
    };
    const document = Object.assign(element('document'), {
        createElement: tag => element(tag === 'button' ? Symbol() : tag),
        body: element('body'), permissionsPolicy: {allowsFeature: () => allowed},
    });
    element('a.back-btn').addEventListener('click', () => actions.push('parent'));
    const state = {
        window, document, PLAYER_KIND: kind, activeLyricEntries: [{}],
        art: {video: {muted: false, volume: 0.5}, currentTime: 12, duration: 180,
            pause() { actions.push('pause'); }, play() { actions.push('play'); }},
        playNext: () => actions.push('next'), playPrev: () => actions.push('previous'),
        selectMedia: index => actions.push(index), currentIndex: 0, formatTime: String,
        openFullscreenLyrics: () => actions.push('lyrics'), closeFullscreenLyrics: () => actions.push('hideLyrics'),
        currentMediaList: ['测试甲', '测试乙', '测试乙'].map(title => ({title})),
        setTimeout(fn, delay) { assert.equal(delay, 12000); timers.add(fn); return fn; },
        clearTimeout(fn) { timers.delete(fn); },
    };
    vm.runInNewContext(source, state);
    element('.player-controls').children[0].click();
    const type = text => { element('#voiceText').value = text; element('form').fire('submit'); };
    const listen = () => { element('#voiceListen').click(); return sessions.at(-1); };
    return {state, actions, sessions, timers, element, type, listen};
}

const {type, actions, state, element} = fixture();
for (const [text, expected] of [
    ['请帮我播放 上一首！', 'previous'], ['下一首。', 'next'], ['切歌', 'next'], ['暂停一下', 'pause'],
    ['继续播放', 'play'], ['播放第２首', 1], ['第三个视频', 2], ['我想听《测试甲》', 0],
    ['返回分类', 'parent'], ['回到主页', '/api/v1/media'], ['回退到主页', '/api/v1/media'],
    ['返回首页', '/api/v1/media'], ['打开音乐', '/api/v1/media/music'], ['打开视频', '/api/v1/media/video'],
    ['展开队列', 'show'], ['收起队列', 'hide'], ['全屏歌词', 'lyrics'], ['退出全屏歌词', 'hideLyrics'],
]) {
    if (!element('dialog').open) element('.player-controls').children[0].click();
    type(text);
    assert.deepEqual(actions.splice(0), [expected], text);
}
for (const text of ['不要下一首', '下一首再回主页', '播放测试乙', '播放返回主页', '播放第零首',
    '播放第十一首', 'https://example.test', '回主页'.repeat(50), '上一首还是下一首', '删除全部', '快进-5秒']) type(text);
assert.deepEqual(actions, []);
for (const [text, seconds] of [['快进', 22], ['后退两秒', 20], ['跳到一分三十秒', 90], ['快进2分钟', 180],
    ['倒退三百秒', 0], ['跳到十秒', 10], ['跳到一百零五秒', 105], ['重播', 0]]) {
    type(text);
    assert.equal(state.art.currentTime, seconds, text);
}
assert.deepEqual(actions.splice(0), ['play']);
for (const [text, volume, muted] of [['静音', 0.5, true], ['取消静音', 0.5, false],
    ['把音量调到百分之六十五', 0.65, false], ['大声点', 0.75, false], ['小声一点', 0.65, false],
    ['音量１００％', 1, false], ['调高音量', 1, false], ['音量101', 1, false], ['音量0', 0, false]]) {
    type(text);
    assert.equal(state.art.video.volume, volume, text);
    assert.equal(state.art.video.muted, muted, text);
}
state.currentMediaList = [];
type('下一首');
type('播放第一首');
type('返回主页');
assert.deepEqual(actions, ['/api/v1/media']);

for (const support of ['SpeechRecognition', 'webkitSpeechRecognition']) {
    const f = fixture({support, kind: 'video'});
    assert.equal(f.sessions.length, 0);
    const first = f.listen();
    assert.equal(first.lang, 'zh-CN');
    assert.equal(first.continuous, false);
    assert.equal(first.interimResults, false);
    assert.equal(f.state.art.video.muted, true);
    first.say('下一首', false);
    assert.deepEqual(f.actions, []);
    first.say('下一个视频');
    first.say('下一首');
    assert.deepEqual(f.actions.splice(0), ['next']);
    assert.equal(first.aborted, true);
    assert.equal(f.timers.size, 0);
    assert.equal(f.state.art.video.muted, false);
    f.state.art.video.muted = true;
    f.listen().say('上一集');
    assert.equal(f.state.art.video.muted, true);
    assert.deepEqual(f.actions.splice(0), ['previous']);
    f.listen().say('取消静音');
    assert.equal(f.state.art.video.muted, false);
    const stale = f.listen();
    f.listen();
    const current = f.listen();
    stale.say('返回首页');
    current.onerror({error: 'not-allowed'});
    assert.match(f.element('#voiceStatus').textContent, /权限/);
    for (const cancel of [
        () => f.element('#voiceClose').click(), () => [...f.timers][0](),
        () => { f.state.document.hidden = true; f.state.document.fire('visibilitychange'); },
        () => f.state.window.fire('pagehide'),
    ]) {
        f.state.document.hidden = false;
        f.element('.player-controls').children[0].click();
        const attempt = f.listen();
        cancel();
        assert.equal(attempt.aborted, true);
        assert.equal(f.timers.size, 0);
        assert.equal(f.state.art.video.muted, false);
        attempt.say('回到主页');
    }
    assert.deepEqual(f.actions, []);
}
for (const options of [{support: null}, {secure: false}, {allowed: false}]) {
    const f = fixture(options);
    assert.equal(f.element('#voiceListen').disabled, true);
    f.listen();
    assert.equal(f.sessions.length, 0);
    f.type('上一首');
    assert.deepEqual(f.actions, ['previous']);
}
console.log('PASS: player voice and typed commands, exact matches, navigation, limits and one-shot microphone lifecycle');
