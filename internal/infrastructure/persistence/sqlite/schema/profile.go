package sqlite

import (
	"fmt"
	auditmigration "github.com/domainry/domainry-audit/internal/infrastructure/persistence/database/migration"
	"github.com/domainry/domainry-orm/query"
)

type Profile struct{}

func (Profile) ColumnType(kind auditmigration.ColumnKind) (string, error) {
	switch kind {
	case auditmigration.Key191, auditmigration.Key64, auditmigration.Key40, auditmigration.Key32, auditmigration.Long, auditmigration.JSON:
		return "TEXT", nil
	case auditmigration.BigInt:
		return "BIGINT", nil
	default:
		return "", fmt.Errorf("Audit SQLite column kind %q is unsupported", kind)
	}
}

func (Profile) RequestID() query.Expression {
	metadata := query.Column("metadata_json")
	return query.Func("json_extract", metadata, query.Value("$.request_id"))
}
