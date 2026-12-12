package business

import (
	"context"

	"github.com/wongyiuming/FrontierCloud-Gin/internal/store"
)

// CheckLegacyPhysicalWritesAllowed is a read-only, fail-closed observation.
// A tree root, missing table or unreadable database prohibits legacy physical
// writes. The caller must separately hold the actual runtime/maintenance fence
// until its decision is no longer actionable; a query alone cannot serialize
// against a concurrent tree initialization or protect other hosts/raw SQL.
func (r *Repository) CheckLegacyPhysicalWritesAllowed(ctx context.Context) error {
	if r == nil || r.db == nil || ctx == nil || ctx.Err() != nil {
		return store.ErrNodeState
	}
	if err := legacyTreeAbsent(ctx, r.db); err != nil || ctx.Err() != nil {
		return store.ErrNodeState
	}
	return nil
}

// legacyCheckedQuery is private to one active write transaction. Nested
// helpers can reuse its check without rescanning for every item in a batch.
type legacyCheckedQuery struct{ queryer }

func legacyTreeAbsent(ctx context.Context, q queryer) error {
	if _, ok := q.(*legacyCheckedQuery); ok {
		return nil
	}
	var roots int64
	if err := q.QueryRowContext(ctx, `SELECT COUNT(*) FROM sealed_tree_meta`).Scan(&roots); err != nil || roots != 0 {
		return store.ErrNodeState
	}
	return nil
}

// legacyWrite checks the durable tree root inside the same write transaction
// as the old plaintext mutation. SQLite BEGIN IMMEDIATE serializes this with
// offline initialization; the runtime remains SQLite-only.
func (r *Repository) legacyWrite(ctx context.Context, fn func(queryer) error) error {
	return r.write(ctx, func(q queryer) error {
		if err := legacyTreeAbsent(ctx, q); err != nil {
			return err
		}
		return fn(&legacyCheckedQuery{queryer: q})
	})
}
