# Public website security baseline

This baseline describes application and edge behavior for a pinned
[Compose deployment](../protocol/v2/native-deployment.md). The Master
exposes Nginx on the public web ports. Nginx reaches Web over the private
`/run/frontiercloud-edge/web.sock` socket. Direct and Relay storage run
their own HTTPS listeners. Keep the original role-specific Compose file
and [verified image lock](public-image-delivery.md) together.

## Findings and scope

| Finding | Treatment |
| --- | --- |
| Main media pages lacked CSP | Gin now issues a fresh 256-bit nonce per HTML response, marks trusted source before substitution, forbids inline event attributes and eval, and disables HTML caching. Nginx preserves one canonical policy. |
| Player used inline `onclick` | Delegated DOM listeners preserve selection after catalog refresh without relaxing script CSP. |
| Nginx version disclosed | `server_tokens off` suppresses the version, including errors. It does not conceal that Nginx exists and is not a substitute for patching. |
| HTTP/1.1-only ALPN | Enable HTTP/2 on TLS servers. Share the TLS 1.2/1.3 and AEAD cipher policy with the default TLS server. Retain HTTP/1.1 fallback. |
| Error pages lost headers | Add the complete edge headers on the maintenance location. Allow only hashes of its fixed trusted inline script/style, including upstream-generated 503 redirects. |
| Duplicate Karaoke headers | Every local proxy hide list includes the shared security and audit response filter. Tests check that security headers occur once. Recording and media relays ignore upstream internal redirects. |
| Admin canonical redirect | Nginx returns a relative 308 for the Admin path without a trailing slash. Test the real login redirect. |
| Discovery URLs | Use `SERVER_NAME` and the configured TLS mode for canonical URLs. Test sitemap, robots and security.txt on the private fixed-port TLS fixture. |
| HSTS scored as weak | Keep the existing one-year HTTPS-only policy. Do not add `includeSubDomains` or preload without auditing all current/future subdomains. |
| Missing discovery files | Publish robots rules and a sitemap of only three public landing pages, never media filenames, resource IDs, recordings or Admin URLs. These are crawler hints, not access controls. |
| Missing `security.txt` | Publish RFC 9116 contact/expiry/canonical fields only when `SECURITY_CONTACT` names a real monitored HTTPS form or mailbox. Without a supplied contact the endpoint intentionally returns 404, not a fabricated address. |
| MX/SPF/DMARC | Use the optional no-mail DNS policy below only on a domain without mail service. |
| CAA and DNSSEC | Verify the issuer and authoritative DNS configuration with the operator. CDN, WAF and Anycast are optional. |
| OCSP stapling | Let's Encrypt has retired OCSP. Do not configure a nonfunctional responder. |

The direct Go surface, including `only_stroge`, has restrictive CSP, nosniff,
frame denial and permissions headers even without Nginx. Karaoke and rendered
audio/video player pages allow same-origin microphone use. Category listings
on the same routes retain the default denial. The edge requires both a
successful player route and the exact upstream permission. Camera and
geolocation remain denied. No broad
script `unsafe-inline`/`unsafe-eval` exception is added.

### Experimental player commands

While parked, use `开启驾驶语音` on the audio player to enable continuous
Mandarin commands. Grant microphone access if prompted. Speak each command
directly or prefix it with `小云`. There is no need to reopen a dialog or mute
the player. Say `关闭语音` or use the large stop button to turn off listening
and forget the preference. The stop control stays available when the queue
collapses. Speech from passengers or the speakers may trigger a command.

Only a successful start saves the opt-in flag in local storage. A new audio
player automatically starts only with that flag and a verified microphone
grant. With Web Locks, one tab at a time owns continuous recognition. Closing
the dialog and switching visibility do not cancel driving mode. A normal
recognizer disconnect starts a fresh session with a short delay. Repeated
failures back off to 30 seconds. Permission denial stops automatic retries.
When a browser freezes a page or denies background access, the player tries
to resume on return with a valid grant. Navigating away, including to the
home page, releases the microphone. Browser or vehicle policies can interrupt
listening. Some embedded browsers provide no speech service even if they
allow microphone capture. Media Session controls depend on vehicle support.

For a single command, open the voice panel with the microphone button or
`V` and use `说一句` when continuous mode is off.
The [browser speech service](https://developer.mozilla.org/en-US/docs/Web/API/SpeechRecognition)
can process audio online. The panel states this before activation. The app
does not record audio or send transcripts to its servers. Typed input and
example buttons use the same local command parser without microphone access.
Text is cleared on close. Cancel, hide, navigation, timeout (12 seconds)
and the first final result all end a single-command session. Late results
are ignored in both modes.

| Intent | Examples |
| --- | --- |
| Previous and next | `上一首`, `下一首`, `换一首`, `上一集`, `下一个视频` |
| Playback | `暂停`, `继续播放`, `从头播放` |
| Current queue | `播放第三首`, `播放《标题》` (unique exact title) |
| Track time | `快进十秒`, `后退两分钟`, `跳到一分三十秒` |
| Volume | `大声点`, `把音量调到百分之四十`, `静音`, `取消静音` |
| Navigation | `回退到主页`, `返回分类`, `打开音乐`, `打开视频` |
| Audio layout | `全屏歌词`, `退出全屏歌词`, `展开队列`, `收起队列` (wide layout for queue controls) |

Navigation uses fixed site destinations or the existing parent link. Selection
and seeking use the current player and its track-local timeline. No additional
microphone or recognition service runs on the Master, Direct or Relay nodes.

### Other browser policies

Inline CSS supports dynamic player sizing. HTTPS connect, media and image
sources support operator-selected direct storage endpoints. Blob media
supports buffered playback and recording preview.
Authenticated Swagger/ReDoc retain their existing third-party documentation
scripts as nonced trusted tags, with a documentation-only stylesheet origin.
This is not an assertion that the application has no XSS or supply-chain risk.

## Manual DNS and operator configuration

Check current authoritative records and mail use before making DNS changes.
Application deployment does not update DNS or registrar settings.

For a domain that **neither sends nor receives mail**, add exactly one Null MX,
one SPF TXT and one DMARC TXT (do not create duplicate SPF/DMARC records):

| Type | Name | Value |
| --- | --- | --- |
| MX | `@` | priority `0`, destination `.` |
| TXT | `@` | `v=spf1 -all` |
| TXT | `_dmarc` | `v=DMARC1; p=reject; sp=reject; adkim=s; aspf=s` |

No report mailbox (`rua`/`ruf`) is invented. These policies must change before
introducing legitimate mail, including mail from any subdomain. If the DNS UI
rejects `.` as the MX destination, use its documented API/import support.
Never replace Null MX with a nonexistent hostname or the website IP.

If Let's Encrypt remains the only CA, CAA can be restricted with `0 issue
"letsencrypt.org"`. Optionally deny unused wildcard issuance with `0 issuewild
""`. First confirm every certificate automation and DNS-challenge provider.
Enable signing with the authoritative DNS provider and publish its exact DS
through the registrar. Verify the chain. Check IPv6 reachability before
publishing AAAA records. Test streams, Range, uploads, timeouts and storage
ports before enabling a proxy or CDN.

On the Master, set `SECURITY_CONTACT` in `.env` to one monitored HTTPS report
form or `mailto:` URI. Omit credentials, query strings, fragments and spaces.
The mailbox may use a different domain. Recreate Web with the existing image
lock to apply the change. From the [README project](../README.md) run
`docker compose up -d --no-build --pull never --wait --wait-timeout 600`,
then check `/.well-known/security.txt`.

The site uses HTTP 80 and HTTPS 443. `HTTP_PORT` and `HTTPS_PORT` are retired.
The application rejects nonstandard values if passed to it. An optional
`PUBLIC_ORIGIN` must match the TLS mode, configured hostname and standard
port. Discovery URLs never derive from request Host. Certificates are
automatically managed. Storage port settings are separate and follow the
[storage certificate contract](storage-certificate-control.md).

## Verification and promotion

Run the [development-host checks](validation-and-promotion.md), including
Go race tests, real SQLite/Gin behavior, Nginx maintenance and
`scripts/test-browser-security.sh`. The browser script creates a disposable
private Compose project with its own test CA, locally issued TLS certificate
and synthetic media uploaded through Admin. It accepts no live URL. Its
default Chromium scenario checks HTTP/2, TLS 1.2/1.3, rejection of TLS 1.0/1.1,
one CSP header, authenticated Range reads, playback, Admin and Karaoke scripts,
microphone scope, blocking of injected inline scripts and handlers, and the
actual maintenance document's script and style under CSP.

`scripts/test-nginx-response-headers.sh` additionally runs a real isolated
Nginx with a deliberately untrusted synthetic upstream, no published ports or
external network, and a 64 MiB / 0.5 CPU bound. It checks canonical single
headers, hidden audit IDs/cookies, and ignored storage internal redirects.

Promote through reviewed same-repository PRs, `dev -> pre-release -> main`.
Require successful push CI for the exact source and identical reviewed
and merged trees at each step. Repeat the [freeze checks](staging-cd.md)
on the development host and obtain explicit release confirmation before the
main merge. Production deployment is a separate operator action using the
published commit, matching Compose YAML and verified GHCR digests.

Hosted test jobs remain bounded to three minutes. Record the browser and
multi-node results separately. Local TLS and simulated network tests cannot
verify public CA issuance, DNS propagation, NAT or carrier behavior. A public
configuration scan alone cannot establish application security.

## Primary references

- [CSP](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Content-Security-Policy)
- [Nginx HTTP/2](https://nginx.org/en/docs/http/ngx_http_v2_module.html)
- [RFC 9116 security.txt](https://www.rfc-editor.org/rfc/rfc9116)
- [Let's Encrypt OCSP retirement](https://letsencrypt.org/2025/08/06/ocsp-service-has-reached-end-of-life/)
- [RFC 7505 Null MX](https://www.rfc-editor.org/rfc/rfc7505.html)
- [Cloudflare DNSSEC](https://developers.cloudflare.com/dns/dnssec/)
- [Let's Encrypt CAA](https://letsencrypt.org/docs/caa/)
