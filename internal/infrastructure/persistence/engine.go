package persistence

import (
	"fmt"
	auditmigration "github.com/domainry/domainry-audit/internal/infrastructure/persistence/database/migration"
	mysqlschema "github.com/domainry/domainry-audit/internal/infrastructure/persistence/mysql/schema"
	postgresschema "github.com/domainry/domainry-audit/internal/infrastructure/persistence/postgres/schema"
	sqliteschema "github.com/domainry/domainry-audit/internal/infrastructure/persistence/sqlite/schema"
	ormdialect "github.com/domainry/domainry-orm/dialect"
	"github.com/domainry/domainry-orm/query"
)

type Engine interface {
	auditmigration.Profile
	RequestID() query.Expression
}

var engineFactories = map[ormdialect.Name]func() Engine{
	ormdialect.SQLite:   func() Engine { return sqliteschema.Profile{} },
	ormdialect.MySQL:    func() Engine { return mysqlschema.Profile{} },
	ormdialect.Postgres: func() Engine { return postgresschema.Profile{} },
}

func NewEngine(driver string) (Engine, error) {
	dialect, err := ormdialect.Parse(driver)
	if err != nil {
		return nil, fmt.Errorf("Audit database driver %q is unsupported: %w", driver, err)
	}
	factory := engineFactories[dialect.Name()]
	if factory == nil {
		return nil, fmt.Errorf("Audit database driver %q is unsupported", driver)
	}
	return factory(), nil
}

// RequestIDExpression compares a top-level scalar irrespective of JSON encoding or whitespace.
func RequestIDExpression(r query.Renderer) (query.Expression, error) {
	named, ok := r.(interface{ Name() ormdialect.Name })
	if !ok {
		return nil, fmt.Errorf("audit request ID requires a named SQL dialect")
	}
	engine, err := NewEngine(string(named.Name()))
	if err != nil {
		return nil, err
	}
	return engine.RequestID(), nil
}
