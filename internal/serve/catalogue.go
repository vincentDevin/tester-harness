package serve

import (
	"context"
	"fmt"

	"go.uber.org/zap"

	"tester-harness/internal/catalogue"
	pgdb "tester-harness/internal/database/postgres"
)

// catalogueSource yields the exploit catalogue's entries and its version.
type catalogueSource interface {
	Load(ctx context.Context) ([]catalogue.Entry, string, error)
}

// loadCatalogue imports the exploit catalogue from src unless the stored copy
// already has the same version. The import replaces the stored copy in one
// transaction, so a failed read or import keeps it.
func loadCatalogue(ctx context.Context, src catalogueSource, store *pgdb.ExploitCatalogue, log *zap.Logger) error {
	entries, version, err := src.Load(ctx)
	if err != nil {
		return fmt.Errorf("load exploit catalogue: %w", err)
	}
	statuses, err := store.Status(ctx)
	if err != nil {
		return err
	}
	for _, st := range statuses {
		if st.Catalogue == catalogue.SourceMetasploit && st.Version == version {
			log.Info("exploit catalogue up to date", zap.String("version", version), zap.Int("entries", st.Entries))
			return nil
		}
	}
	res, err := store.Replace(ctx, catalogue.SourceMetasploit, entries)
	if err != nil {
		return fmt.Errorf("import exploit catalogue %s: %w", version, err)
	}
	log.Info("exploit catalogue imported",
		zap.String("version", res.Version), zap.Int("entries", res.Entries), zap.Int("removed", res.Removed))
	return nil
}
