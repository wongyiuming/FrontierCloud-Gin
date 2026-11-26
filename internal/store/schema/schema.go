package schema

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/wongyiuming/FrontierCloud-Gin/migrations"
)

var definition = regexp.MustCompile("(?i)^CREATE (?:UNIQUE )?(TABLE|INDEX)(?: IF NOT EXISTS)?\\s+[" + "\x60" + "\"]?(\\w+)")

// Initialize creates the selected version in an empty database or verifies an existing database.
func Initialize(ctx context.Context, db *sql.DB, backend string) error {
	statements, err := migrations.Statements(backend)
	if err != nil {
		return err
	}
	if backend == "mysql" {
		return initializeMySQL(ctx, db, statements)
	}
	conn, err := db.Conn(ctx)
	if err != nil {
		return err
	}
	defer conn.Close()
	if _, err = conn.ExecContext(ctx, "BEGIN IMMEDIATE"); err != nil {
		return err
	}
	defer conn.ExecContext(context.WithoutCancel(ctx), "ROLLBACK")
	var objects int
	if err = conn.QueryRowContext(ctx, "SELECT COUNT(*) FROM sqlite_schema WHERE name NOT LIKE 'sqlite_%'").Scan(&objects); err != nil {
		return err
	}
	if objects == 0 {
		for _, statement := range statements {
			if _, err = conn.ExecContext(ctx, statement); err != nil {
				return fmt.Errorf("initialize schema: %w", err)
			}
		}
		if _, err = conn.ExecContext(ctx, "INSERT INTO ip_security_projection(singleton) VALUES (1)"); err != nil {
			return err
		}
		if _, err = conn.ExecContext(ctx, "INSERT INTO frontiercloud_schema VALUES (1, ?, ?)", migrations.Generation, time.Now().Unix()); err != nil {
			return err
		}
	}
	if err = verifySQLite(ctx, conn, statements); err != nil {
		return err
	}
	if err = checkEmptyTree(ctx, conn, statements, true, false); err != nil {
		return err
	}
	_, err = conn.ExecContext(ctx, "COMMIT")
	return err
}

func requireCurrent(ctx context.Context, q interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}) error {
	var generation int
	if err := q.QueryRowContext(ctx, "SELECT generation FROM frontiercloud_schema WHERE singleton=1").Scan(&generation); err != nil {
		return fmt.Errorf("cannot read installed schema version (requires %d): %w", migrations.Generation, err)
	}
	if generation != migrations.Generation {
		return fmt.Errorf("installed schema version %d differs from required version %d", generation, migrations.Generation)
	}
	return nil
}

func verifySQLite(ctx context.Context, conn *sql.Conn, statements []string) error {
	var issues []error
	if err := requireCurrent(ctx, conn); err != nil {
		issues = append(issues, err)
	}
	rows, err := conn.QueryContext(ctx, "SELECT name,sql FROM sqlite_schema WHERE sql IS NOT NULL AND type IN ('table','index')")
	if err != nil {
		return err
	}
	defer rows.Close()
	objects := map[string]string{}
	for rows.Next() {
		var name, ddl string
		if err := rows.Scan(&name, &ddl); err != nil {
			return err
		}
		objects[name] = ddl
	}
	if err := rows.Err(); err != nil {
		return err
	}
	var reference *sql.DB
	for _, ddl := range statements {
		match := definition.FindStringSubmatch(ddl)
		if len(match) != 3 {
			return fmt.Errorf("invalid embedded schema definition")
		}
		kind, name := strings.ToLower(match[1]), match[2]
		actual, present := objects[name]
		switch {
		case !present:
			issues = append(issues, fmt.Errorf("missing %s %s", kind, name))
		case actual == strings.Replace(ddl, " IF NOT EXISTS", "", 1):
			continue
		case kind == "index":
			issues = append(issues, fmt.Errorf("incompatible index %s", name))
		default:
			if reference == nil {
				reference, err = sql.Open("sqlite", ":memory:")
				if err != nil {
					return err
				}
				defer reference.Close()
				reference.SetMaxOpenConns(1)
				for _, statement := range statements {
					if _, err = reference.ExecContext(ctx, statement); err != nil {
						return fmt.Errorf("load reference schema: %w", err)
					}
				}
			}
			issues = append(issues, compareColumns(ctx, conn, reference, name))
		}
	}
	if len(issues) != 0 {
		return fmt.Errorf("database schema does not match this release:\n%w", errors.Join(issues...))
	}
	return nil
}

type column struct {
	name, dataType              string
	notNull, primaryKey, hidden int
	defaultValue                sql.NullString
}

func columns(ctx context.Context, q interface {
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
}, table string) ([]column, error) {
	rows, err := q.QueryContext(ctx, `SELECT name,type,"notnull",dflt_value,pk,hidden FROM pragma_table_xinfo(?) ORDER BY cid`, table)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var result []column
	for rows.Next() {
		var c column
		if err := rows.Scan(&c.name, &c.dataType, &c.notNull, &c.defaultValue, &c.primaryKey, &c.hidden); err != nil {
			return nil, err
		}
		result = append(result, c)
	}
	return result, rows.Err()
}

func compareColumns(ctx context.Context, actual *sql.Conn, reference *sql.DB, table string) error {
	current, err := columns(ctx, actual, table)
	if err != nil {
		return fmt.Errorf("table %s: inspect columns: %w", table, err)
	}
	expected, err := columns(ctx, reference, table)
	if err != nil {
		return fmt.Errorf("table %s: inspect reference columns: %w", table, err)
	}
	var differences []string
	for _, target := range expected {
		index := slices.IndexFunc(current, func(c column) bool { return c.name == target.name })
		if index < 0 {
			differences = append(differences, "missing column "+target.name)
		} else if current[index] != target {
			differences = append(differences, "incompatible column "+target.name)
		}
	}
	for _, found := range current {
		if !slices.ContainsFunc(expected, func(c column) bool { return c.name == found.name }) {
			differences = append(differences, "unexpected column "+found.name)
		}
	}
	if len(differences) == 0 {
		differences = append(differences, "definition differs; compare constraints, column order, and CREATE TABLE")
	}
	return fmt.Errorf("table %s: %s", table, strings.Join(differences, ", "))
}

// VerifyPreparedSQLiteRuntime checks the fixed schema without initializing a database.
func VerifyPreparedSQLiteRuntime(ctx context.Context, db *sql.DB) error {
	conn, err := db.Conn(ctx)
	if err != nil {
		return err
	}
	defer conn.Close()
	statements, err := migrations.Statements("sqlite")
	if err != nil {
		return err
	}
	if err := verifySQLite(ctx, conn, statements); err != nil {
		return err
	}
	var unsettled bool
	if err := conn.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM legacy_read_control_intents)").Scan(&unsettled); err != nil || unsettled {
		return fmt.Errorf("unresolved legacy-read control state")
	}
	return nil
}

// ValidateSQLiteTree checks the installed schema inside the caller's fenced transaction.
func ValidateSQLiteTree(ctx context.Context, conn *sql.Conn, requireEmpty bool) error {
	return validateTree(ctx, conn, requireEmpty, false)
}

func ValidateEmptySQLiteTreeWithOwner(ctx context.Context, conn *sql.Conn) error {
	return validateTree(ctx, conn, true, true)
}

func validateTree(ctx context.Context, conn *sql.Conn, requireEmpty, preparedOwner bool) error {
	statements, err := migrations.Statements("sqlite")
	if err != nil {
		return err
	}
	if err := verifySQLite(ctx, conn, statements); err != nil {
		return err
	}
	return checkEmptyTree(ctx, conn, statements, requireEmpty, preparedOwner)
}

func checkEmptyTree(ctx context.Context, conn *sql.Conn, statements []string, requireEmpty, preparedOwner bool) error {
	for _, ddl := range statements {
		table := definition.FindStringSubmatch(ddl)[2]
		if !(strings.HasPrefix(table, "sealed_tree_") && requireEmpty ||
			strings.HasPrefix(table, "selected_upload_") || strings.HasPrefix(table, "selected_s3_") ||
			table == "legacy_read_control_intents" || table == "sealed_recording_audio" && requireEmpty) {
			continue
		}
		var occupied bool
		if err := conn.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM "+table+")").Scan(&occupied); err != nil || occupied != (preparedOwner && table == "sealed_tree_owner_fence") {
			return fmt.Errorf("tree preparation requires settled state in %s", table)
		}
	}
	return nil
}

// MySQL is used by isolated repository tests. The product deployment selects SQLite.
func initializeMySQL(ctx context.Context, db *sql.DB, statements []string) error {
	conn, err := db.Conn(ctx)
	if err != nil {
		return err
	}
	defer conn.Close()
	var acquired int
	if err = conn.QueryRowContext(ctx, "SELECT GET_LOCK(CONCAT('fc-schema:', LEFT(SHA2(DATABASE(),256),48)), 60)").Scan(&acquired); err != nil || acquired != 1 {
		return fmt.Errorf("cannot acquire schema lock: %v", err)
	}
	defer conn.ExecContext(context.WithoutCancel(ctx), "SELECT RELEASE_LOCK(CONCAT('fc-schema:', LEFT(SHA2(DATABASE(),256),48)))")
	var tables int
	if err = conn.QueryRowContext(ctx, "SELECT COUNT(*) FROM information_schema.tables WHERE table_schema=DATABASE()").Scan(&tables); err != nil {
		return err
	}
	if tables != 0 {
		return requireCurrent(ctx, conn)
	}
	for _, ddl := range statements {
		if _, err = conn.ExecContext(ctx, ddl); err != nil {
			return err
		}
	}
	if _, err = conn.ExecContext(ctx, "INSERT INTO ip_security_projection(singleton) VALUES (1)"); err != nil {
		return err
	}
	_, err = conn.ExecContext(ctx, "INSERT INTO frontiercloud_schema VALUES (1, ?, ?)", migrations.Generation, time.Now().Unix())
	return err
}
