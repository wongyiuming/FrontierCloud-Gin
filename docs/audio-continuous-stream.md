# Audio Continuous Stream Core Contract

Audio background continuity is a core FrontierCloud business capability. This contract applies only to the music player. Video playback keeps its existing single-resource lifecycle and may stop normally at media end.

## Goal

A compatible music directory should play through one browser media session instead of repeatedly ending one media resource and starting another.

The browser model is:

```text
one FrontierAudioPlayer
-> one underlying media element
-> one MediaSource
-> one SourceBuffer in sequence mode
-> track A bytes | track B bytes | track C bytes | ...
```

A track boundary is business metadata, not a browser media-session boundary. Crossing from one compatible track to the next must not require a new `src`, `load()`, or `play()` call.

## Retired design

The previous pre-end handoff design is retired and must not be reintroduced:

- no T-200 ms timer;
- no second standby media element;
- no audible bridge;
- no standby-to-main takeover;
- no measured-clock takeover probe;
- no takeover recovery loop.

The temporary playback-continuity diagnostics are independent from this permanent architecture and may be removed on their own retirement schedule.

## Compatibility profile

The first continuous-stream profile is intentionally narrow:

```text
MIME: audio/mpeg
file extension: .mp3
MSE requirement: MediaSource.isTypeSupported('audio/mpeg')
SourceBuffer mode: sequence
```

FrontierCloud continues to accept the existing music upload formats. A non-MP3 audio object remains manually playable through the legacy single-track path, but it does not join automatic continuous playback. The playlist visibly marks it as incompatible and auto-next skips it.

This is deliberate. FrontierCloud does not silently transcode, remux, rewrite, or replace an uploaded media object.

If an administrator normalizes an incompatible file externally, upload the normalized file again through Admin. The browser encrypts the selected bytes without converting the audio. Authorized decryption restores those bytes.

## Resource model

The Web service does not create a physical concatenated media file and does not create a server-side derived-media cache.

The browser fetches each existing media URL and streams response bytes into the same SourceBuffer. The continuous-stream core must not add:

- FFmpeg to the production Web image;
- runtime transcoding;
- a derived-media volume;
- a continuous-media database table;
- a server-side concatenation endpoint.

The playback window covers the current compatible track and one look-ahead
track. Appends pause once the buffered range reaches 30 seconds ahead of
the media clock. The player removes played ranges within and across tracks
in steps of at least five seconds, keeping 30 seconds behind the clock. A
browser `QuotaExceededError` pauses appends until playback frees capacity.
The player then retries the same bytes silently without skipping the track.

The continuous MP3 core imposes no total-track size cap. The response reader splits browser chunks into 64 KiB startup and 512 KiB regular append batches. Playback backpressure and rolling removal bound live work independently of song length. A separate 16 MiB no-decoder-progress budget prevents a malformed endless body from accumulating in the MPEG parser. Decoded progress resets this budget. Safe-integer byte accounting remains enforced.

The Master issues the wrapped file key and short-lived read capability from
the confirmed policy, without probing the storage owner. The browser
authenticates and decrypts each chunk for playback and Range requests.
After the first successful append the worker prefetches ciphertext for the
current MP3, then the next compatible track within the remaining 32 MiB
budget. The cache stays in memory and each chunk expires after five minutes.
A larger track warms up to four blocks ahead of the current read. The worker
starts at the first unread block after the Range start plus successfully
appended bytes. A seek skips the prefix, even after cache expiry. Below ten
seconds of playable audio the player requests only the next missing block.
The normal window resumes at twenty seconds. The authenticated final block
allows the next song's prefix to proceed. Playback and prefetch share an in-flight
chunk read under the same authorization. For sealed audio, the owning public
page's MSE player can start a prefetched track without a network round trip
while the identity matches and its grant remains valid. Expiry, known
invalidation or an identity change requires fresh Master authorization.
A cache miss during an owner outage waits for that route to recover. See the
[browser encryption contract](browser-media-encryption.md).

## Playback performance invariants

MSE is the production playback path for compatible MP3 and must preserve the old player's responsiveness.

The following are P0 release contracts:

- the visible duration for the active business track is stable; it must never use the currently buffered MSE range as the track's total duration;
- the visible duration is a write-once presentation value: once MP3 metadata/response length yields a valid estimate it is latched for that track and later SourceBuffer growth or completed-segment duration must not overwrite it;
- if no valid early estimate is available, the presentation duration remains unknown until the completed segment can provide the one allowed fallback value; the UI must never fall back to `HTMLMediaElement.duration` or `MediaSource.duration` while an MSE session is active;
- network chunks are accumulated into bounded append batches instead of issuing one `SourceBuffer.appendBuffer()` / `updateend` cycle for every fetch chunk;
- SourceBuffer capacity is bounded by playback-clock backpressure, and quota pressure retries the same append without changing playlist state or displaying a warning;
- the first append is intentionally small enough for fast startup, while later appends are larger to reduce main-thread and SourceBuffer churn;
- normal MSE fetches may use the browser HTTP cache. The worker serves decrypted responses with `Cache-Control: no-store` and manages its bounded ciphertext cache separately.
- an all-compatible MP3 catalog must not perform a second per-row DOM decoration scan after the normal playlist render;
- compatibility warning DOM work is performed only when an incompatible-format item actually exists.

The current first-append target is 64 KiB and the regular append batch target is 512 KiB. Received bytes wait at most one second for a batch to fill before being submitted to the backpressured append pipeline. This prevents a slow Direct transfer from starving the decoder while playable bytes sit in JavaScript. The pending network read is retained across a timed flush; it must never be duplicated or reordered. Browser-controlled chunks are split at the batch limits, so a multi-MiB read cannot bypass playback-clock backpressure. Stopping a session aborts its in-flight transfer. These are implementation constants and may be tuned only together with browser regression tests.

## Serialized writes and interruption policy

Both appendBuffer and remove use the same promise queue, held until updateend.
A prior waitUpdateEnd followed by an asynchronous capacity wait is not a lock:
timeupdate can start removal between that wait and appendBuffer.

A recoverable network/header/body failure keeps reading the same logical track.
The wrapper resumes from the exact delivered byte offset with 350ms to 3000ms
bounded backoff, checks Content-Range and object identity where available, and
cancels old transfers when a deliberate user switch aborts the session. There is
no retry-count limit that automatically skips the track. Already buffered audio
may continue until it runs out; then playback waits in place. Finite buffering
cannot guarantee uninterrupted audio during an arbitrarily long outage.

Automatic recovery and cancelled play requests stay silent. A native media
network error gets one reload at the previous position. Only actual playback
resets this allowance. A failed lookahead must not interrupt buffered audio.
If playback stops and requires manual selection, the player shows a single
English retry instruction. Autoplay restrictions prompt the user to tap Play.
The player keeps decoder and authorization diagnostics out of these notices.
Selecting a track or resuming playback clears the notice.

Header waits and ordinary page body reads time out after 30 seconds.
For a virtual response marked `X-Fc-Owner-Idle: 1`, the worker enforces
the 30-second idle limit at the owner. Headers and nonempty body reads
restart the timer. A progressing block can take longer than 30 seconds to
authenticate, subject to its grant deadline. The page retains a 330-second
fallback for a lost worker. Older workers keep the ordinary page timeout.
Idle timers stop between reads, including during MSE backpressure.
The page-local `frontierCloudContinuousFetchRetry.status()` reports retry,
resume, page timeout, owner idle and cache hit counts, plus the latest page
header time. Sealed audio reports the last owner header and total times,
received bytes and last decryption time. Shared reads include elapsed work
before a foreground reader joined. Cache hits preserve the last owner sample.
No diagnostic includes an object ID, URL, credential or media name.

A manual selection cancels the entire old transfer, its
retry delay and pending media events. An interruption before the first byte
still pins the original strong ETag and total length.

For a repeatable loopback test, supply Playwright and a Chromium executable
to `node tests/audio_continuous_browser.mjs --silent --browser <path>`.
Run separately with `--disconnect`, `--stall`, `--rapid` and `--manual`.
The silent fixture serves real MPEG frames and accelerates time by seeking
inside decoded ranges. It exercises a reset and eight-second outage, a hung
body through buffer exhaustion, thirty selections and manual startup.
It does not reproduce a public network or real-time listening.

Run `--silent --native-reconnect` to fail a range request after a seek and
verify silent recovery at the requested position. Run `--silent --native-failure`
to fail the reload as well, then verify one retry instruction and successful
manual selection. The fixture records notice text throughout the run so a
transient failure immediately cleared by playback still fails the test.

Use `--silent --lookahead-failure` to deny the next track while the current
track is buffered. Seeking inside the buffer must stay silent. Exhaustion
must produce one retry instruction even if the time range still includes a
short undecodable tail. Re-enabling reads and selecting the track must resume
playback and clear the instruction.

Use `--silent --sealed` to exercise the compiled Service Worker over two
loopback HTTPS origins. The fixture requires OpenSSL on PATH or `--openssl
<path>`. It pins an ephemeral test certificate and serves encrypted silent
frames. The simulated owner stops delivering bytes after both songs have
been requested. Add `--warm-switch` to disable both Master grant issuance and
owner reads after prefetch. The test uses Next, Previous and playlist selection
and checks the first SourceBuffer append, the `playing` event and advancing
media time with zero new authorization requests or owner reads. Run it with
`--transport Direct` (default), `--transport Local` and `--transport Relay`.
The latter two simulate same-origin byte endpoints on the loopback Master.
These timings measure browser events on silent frames, not speaker output.

Use `--soak` instead for 315 seconds of uninterrupted playback at 4x speed
with the owner available, across the five-minute cache expiry. The test
requires six or more automatic transitions in one media session.

Run the following cases separately with `--silent --sealed`. Add `--recover`
to interrupt a ciphertext response and temporarily deny a required grant.
The same playback session must recover both times.
Use `--slow-owner` to deliver the first sealed block over 32 seconds with
continuous progress. Only one request for the block is allowed. Use
`--idle-owner` to stop after the first 32 KiB and verify one worker timeout
and one silent resume. Run each scenario separately.
Add `--corrupt` to damage a ciphertext chunk. Playback must stop before any
unauthenticated audio is appended. Explicitly selecting the track again
must succeed once the simulated owner serves the original bytes.

This retry adapter covers GET requests without Range or with a valid open-ended
`bytes=N-` Range. Finite and suffix ranges, malformed ranges and HEAD requests
retain the native response boundaries and headers. Request headers and abort
signals are inherited unless explicitly overridden; HTTP 416 terminates a
resumable request instead of retrying an invalid offset.

A network or decoder failure must never finalize a partial segment, set a
runtime-skip catalog flag, display a yellow interruption row, or append a later
track as a substitute. Decoder/state errors are diagnosed separately and hold the
session rather than silently claiming a truncated track completed. Initialization
failure alone may use the established unsupported-MSE single-track fallback.

The 30-second limit is playback-clock backpressure, not a promise that two
complete songs have been downloaded. One 512KiB append can take the current
range above this threshold; it is rechecked before the next append.

## Track boundary semantics

When the underlying global MSE time crosses into the next appended segment, FrontierCloud updates business state only:

- `currentIndex`;
- active playlist row;
- title;
- synchronized lyrics;
- MediaSession metadata;
- playback accounting.

The player UI exposes local track time even though the underlying media element uses one monotonically increasing MSE timeline.

Normal compatible-track transitions do not call `MediaSource.endOfStream()` and do not intentionally create a media `ended` boundary.

## Manual controls

Manual selection of a compatible MP3 starts a continuous session from that track.

Seeking inside the active buffered range moves the media clock directly. Seeking outside it restarts the same business track with an open-ended HTTP Range request instead of clamping the requested time to the buffered edge. The byte offset is estimated from the stable track duration and total response size, aligned to a 64 KiB boundary, and moved back by one alignment block so the MP3 decoder has a short resynchronization lead. The player keeps the requested local time visible while the new range is buffered and resumes only if it was playing before the seek.

The media-fetch retry layer treats that explicit Range start as its base offset. If the ranged response is interrupted, the next silent retry starts at `range start + bytes already delivered`; it must not restart at byte zero or display a playlist failure notice.

Manual selection of an incompatible audio file remains available and uses the existing single-track player. Automatic next/previous selection skips incompatible tracks while continuous audio is supported by the browser.

If the MSE session itself cannot initialize, FrontierCloud fails soft to the existing single-track player rather than making all audio unavailable.

## Media-folder placement affinity

Admin selects a specific writable member by its stable ID. The first live
reservation in an empty media folder establishes its placement. Once that reservation exists, every direct child media file in the same folder is pinned to that physical storage member.

Example:

```text
music/Artist/Disc-1/01.mp3
music/Artist/Disc-1/02.mp3
```

Both files must share one storage member.

A child media folder is a new independent affinity unit:

```text
music/Artist/Disc-1/* -> Direct Follower A
music/Artist/Disc-2/* -> Direct Follower B
```

The administrator can select a different ready Direct member for the first reservation in `Disc-2`.

Affinity follows live media ownership and unresolved durable reservations. Expiry alone cannot prove that bytes are gone. No separate folder-to-node table is introduced.

A bound folder never silently spills to another same-type member. If its owner is offline, read-only, missing, or too full, the upload fails. A request selecting another member also fails.

Historical folders already split across more than one storage member are not migrated by this change. New uploads into such a split folder fail closed so the inconsistency does not grow.

## Storage and upload invariants

This feature does not change FrontierCloud's storage ownership model:

- every managed media object still has exactly one physical owner;
- every media upload still enters through the existing Admin business workflow;
- the uploaded object is stored without hidden format conversion;
- Local, Direct, and Relay transport remain authoritative per resource;
- the Master global catalog remains authoritative for placement.

The folder-affinity rule is an upload-placement constraint, not a new storage service.

## Video boundary

The continuous-stream script is loaded only by the audio player template. The video player must not install the MSE audio core, must not inherit audio compatibility skipping, and must not change its end-of-media behavior because of this feature.

## Release gates

The release must protect at least the following:

- the retired T-200 ms/standby/bridge implementation is absent;
- the continuous core installs only for `PLAYER_KIND === 'audio'`;
- the profile remains `audio/mpeg` unless implementation, tests, and documentation are changed together;
- the SourceBuffer uses `sequence` mode;
- normal continuous playback does not call `endOfStream()`;
- no second audio media element is created by the continuity core;
- an unbuffered seek issues a Range request and retains the requested local time instead of clamping to the buffered edge;
- a retry after an explicit seek Range resumes from the ranged base offset plus delivered bytes;
- active-track presentation duration is write-once and never grows with `bufferedEnd()`, `HTMLMediaElement.duration`, or `MediaSource.duration`;
- MSE writes are batched rather than one append per fetch chunk;
- append and remove operations never overlap;
- repeated 503/body interruption resumes the same offset, without runtime warning or skip;
- cancellation prevents stale requests from contaminating the new session;
- all-MP3 playlists take the no-extra-decoration fast path;
- incompatible formats are visibly marked and skipped by automatic continuation;
- manual single-track fallback remains available;
- media-folder affinity uses the immediate parent only;
- a bound folder cannot spill to another member when its owner becomes unavailable;
- each child folder binds independently to the writable member selected for its first reservation.
- video pages do not load the audio continuous-stream core.

Lightweight policy and JS smoke tests run in bounded hosted CI. Native runtime, database, real Chromium, five-node HTTPS, Compose and Admin/Public acceptance run on the development host only. See the [2026-10-07 incident report](audits/2026-10-07-audio-sourcebuffer.md).
