# Historical evidence

These reports describe the revisions, test fixtures and machines used on their
recorded dates. Their command transcripts, database choices and network settings
are historical. For an installation use the [release instructions](../../README.md).
Use [candidate acceptance](../staging-cd.md) to validate a new tree.

## Retired deployment records

The [v1.0.0 snapshot](https://github.com/wongyiuming/FrontierCloud-Gin/tree/b404ad47aaa6a0b582945643a7169aa3344f936b/docs/audits)
preserves the original transcripts for the retired host installer. The table
counts only the records moved out of the current documentation.

| Date | Records | Subject |
| --- | ---: | --- |
| 2026-10-14 | 5 | Wrapper, environment checks and restore |
| 2026-10-15 | 9 | Update inputs, certificate experiments and album checks |
| 2026-10-16 | 1 | Player thumbnail rollout |
| 2026-10-18 | 2 | Automatic upgrade and documentation review |

The [2026-11-13 feature comparison](https://github.com/wongyiuming/FrontierCloud-Gin/blob/b404ad47aaa6a0b582945643a7169aa3344f936b/docs/preprod-feature-ledger.md)
used a staging deployment that has since been removed. The pre-release branch
now freezes a candidate for review on isolated development hosts.

To inspect an original record locally, list the dated paths with
`git ls-tree -r --name-only v1.0.0 -- docs/audits` and use
`git show v1.0.0:docs/audits/<filename>`. Keep any local copies private.
