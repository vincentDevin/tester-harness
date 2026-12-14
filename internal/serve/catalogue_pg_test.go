package serve

import (
	"context"
	"errors"
	"testing"

	"go.uber.org/zap"

	"tester-harness/internal/catalogue"
	pgdb "tester-harness/internal/database/postgres"
	"tester-harness/internal/testkit/pgtest"
)

type fakeCatalogueSource struct {
	entries []catalogue.Entry
	version string
	err     error
}

func (f fakeCatalogueSource) Load(context.Context) ([]catalogue.Entry, string, error) {
	return f.entries, f.version, f.err
}

func catalogueVersion(version string, modules ...string) fakeCatalogueSource {
	src := fakeCatalogueSource{version: version}
	for _, m := range modules {
		src.entries = append(src.entries, catalogue.Entry{
			Catalogue: catalogue.SourceMetasploit, CatalogueVersion: version, Module: m, Name: m, Rank: 600,
		})
	}
	return src
}

// TestLoadCatalogue checks that the catalogue is imported, that an unchanged
// version is not re-imported, that a failed read or import keeps the stored
// copy, and that a new version replaces it.
func TestLoadCatalogue(t *testing.T) {
	t.Parallel()
	dsn := pgtest.Acquire(t)
	ctx := context.Background()
	pool, err := pgdb.New(ctx, dsn, zap.NewNop())
	if err != nil {
		t.Fatalf("postgres.New: %v", err)
	}
	t.Cleanup(pool.Close)
	store := pgdb.NewExploitCatalogue(pool)
	log := zap.NewNop()

	const (
		smb = "exploit/windows/smb/ms17_010_eternalblue"
		ftp = "exploit/unix/ftp/vsftpd_234_backdoor"
	)
	status := func() pgdb.CatalogueStatus {
		t.Helper()
		sts, err := store.Status(ctx)
		if err != nil || len(sts) != 1 {
			t.Fatalf("Status = %+v, %v; want one catalogue", sts, err)
		}
		return sts[0]
	}
	hasModule := func(module string) bool {
		t.Helper()
		_, err := store.GetModule(ctx, catalogue.SourceMetasploit, module)
		return err == nil
	}

	v1 := catalogueVersion("6.4.0@sha256:aaa", smb, ftp)
	if err := loadCatalogue(ctx, v1, store, log); err != nil {
		t.Fatalf("first load: %v", err)
	}
	first := status()
	if first.Version != v1.version || first.Entries != 2 || !hasModule(smb) {
		t.Fatalf("after first load: %+v, smb found=%v", first, hasModule(smb))
	}

	if err := loadCatalogue(ctx, v1, store, log); err != nil {
		t.Fatalf("reload of the same version: %v", err)
	}
	if again := status(); !again.ImportedAt.Equal(*first.ImportedAt) {
		t.Errorf("same version was re-imported: imported_at %v -> %v", first.ImportedAt, again.ImportedAt)
	}

	if err := loadCatalogue(ctx, fakeCatalogueSource{err: errors.New("sandbox unreachable")}, store, log); err == nil {
		t.Error("failed read: want an error")
	}
	if err := loadCatalogue(ctx, catalogueVersion("6.4.1", "exploit/dup", "exploit/dup"), store, log); err == nil {
		t.Error("failed import: want an error")
	}
	if st := status(); st.Version != v1.version || st.Entries != 2 || !hasModule(ftp) {
		t.Errorf("after failed reloads: %+v, want the stored %s copy kept", st, v1.version)
	}

	if err := loadCatalogue(ctx, catalogueVersion("6.4.2", smb), store, log); err != nil {
		t.Fatalf("load of a new version: %v", err)
	}
	if st := status(); st.Version != "6.4.2" || st.Entries != 1 || hasModule(ftp) || !hasModule(smb) {
		t.Errorf("after new version: %+v, ftp found=%v", st, hasModule(ftp))
	}
}
