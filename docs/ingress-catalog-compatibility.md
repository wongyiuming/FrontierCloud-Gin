# Public catalog compatibility for the encrypted tree

This matrix describes the public catalog on the encrypted tree. The Master
remains the sole authority. Changing [public ingress](public-ingress.md)
requires separate readiness checks and an explicit administrator selection.

| Surface | Existing scope and selection | Existing order |
| --- | --- | --- |
| Public categories, default | Active media beneath the requested parent, excluding paths hidden directly or by an ancestor. A child category appears only when it contains matching media. | Directory preference descending; Unicode case-folded child name ascending; original child name ascending for ties. |
| Public categories, `include_hidden=true` | Existing public route explicitly includes hidden categories; the parameter is not an Admin login or a user identity. | The same directory ordering. |
| Public media catalog | Active media that are direct children of the requested category. Ordinary category lists filter hidden entries. An exact address opens its hidden category, and the existing reveal gesture opens the expanded lists. | Media preference descending; full media path ascending under Go string comparison; media ID ascending for ties. |
| Single-object media and lyrics | Hiding a category controls discovery. Playback of an exact audio or video still uses the active ingress, current object and placement, and normal browser key session. Linked lyrics use their own association and access checks. Preserve the internal default-lyric fallback without presenting it as a user-managed lyric. | Not a catalog ordering rule. |
| Karaoke recordings | Authenticated account session and user ID scope recordings separately from the public media catalog. | Existing recording-list contract, not a public media-tree cursor. |

The public catalog has no per-user media ACL. `include_hidden` controls which
entries are displayed. Playback is available through an exact address and
follows the same object authorization checks regardless of listing visibility.
A continuation cursor carries no user privileges.

The encrypted tree stores directory and media preferences in the playback
facts of the corresponding objects. The allowed range is -7 through 500000.
The catalog returns the playback score, but `sortTracks` ignores it.
Renaming a directory preserves its preference and the identities of its tracks.

Relevant regression baselines include `TestPublicPagesAndCatalogContract`,
`TestDirectoryCaseFoldTiesMatchPublicAdminAndDrag`, and
`TestEqualPriorityCatalogStableAcrossSessionsAndCache`. The encrypted catalog
and artwork paths are covered by `TestOpaqueCatalogPreparerUsesRealGinAndTree`.

The Master reads bounded tree pages internally, gathers the selected entries
and sorts them for display before returning the catalog. Tree traversal order
does not determine display order. Before publishing the response, the Master
rechecks the owner, ingress and tree state. Exhausting a scan or response
budget fails the request with HTTP 503. The client must never interpret that
failure as an empty directory or a complete partial listing.
