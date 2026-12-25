# Current capabilities and limits

This page tracks the current source. It describes implementation, not a fresh
production inspection or a new execution of every acceptance gate.

| Feature | Current behavior | Limit |
| --- | --- | --- |
| Roles | Standalone, one Master, Direct / Relay storage | No independent storage business site, multi-Master or automatic failover. |
| Nodes | Compact summaries; manually expand resource, certificate and retirement details | Data refresh preserves expansion only for the current page session. |
| Continuous audio | Compatible MP3 uses one MSE session, rolling buffering and interrupted-read retry | No 128 MiB total-track cap; other formats retain browser/single-track limits. |
| Artwork | Visible directory cards load embedded MP3 covers on demand at original quality. | The player uses filenames and directory labels without fetching covers. |
| Encryption | Browsers use chunked AES-GCM. The Master issues playback key envelopes and read capabilities from the confirmed policy even while the storage owner is offline. | Cache misses need the selected reader. Reauthorization needs the Master and active ingress. Encryption provides no DRM guarantee. |
| Upload recovery | Admin chooses a writable member. The browser encrypts files before transfer and the Master verifies the owner's receipt. | An interrupted transfer retains its reservation until completion or verified cleanup. |
| Personal recordings | An authenticated user selects an eligible Direct storage node for a new sealed recording. | Guest preview stays in the browser. A Master alone cannot accept a new sealed recording. |
| TLS | Go issuance/renewal; Admin status and audited certificate/key export | Certificate agent has no project-upgrade responsibility. |
| Releases | Deploy reviewed images with Docker Compose | Per host; no automatic new service, mount or environment deployment. |

## Cache lifetimes

- Versioned Logo: one-year browser HTTP cache, subject to browser eviction.
- The legacy plaintext artwork endpoint allows five minutes of private HTTP
  caching and ETag revalidation. Encrypted directory covers live in page memory.
- The service worker caches at most 32 MiB of authenticated ciphertext for five
  minutes per chunk. MP3 prefetch prioritizes the current track, then the next
  compatible track within the remaining budget. Larger tracks use rolling reads.
  Reuse requires fresh authorization and GCM verification. Restarting the worker
  discards the cache.
- Catalog and artwork-candidate caches have separate bounds; neither may bypass
  hidden, deleted, replaced or no-longer-authorized object checks.

Reload may reuse HTTP cache or a surviving worker's ciphertext. Restarting a
browser does not guarantee encrypted covers avoid another download. See
[metadata/artwork](music-metadata.md), [encryption](browser-media-encryption.md)
and [continuous playback](audio-continuous-stream.md).

## Removed and unshipped features

Updater, Admin release/rollback controls, the external CD receiver, Compute Worker,
format conversion and its deployment controller are removed. Video uses browser
decoding without automatic repair of incompatible audio. Voice control has only
been evaluated; it is not implemented.

Persisted `Follower`, `only_stroge`, historical schema snapshots, recovery journals
and absence regressions retain compatibility/recovery value. Old names alone
are not grounds for deletion. Dated audits prove only their recorded source/scope.
