package certstream

import (
	"testing"
	"time"

	"filippo.io/sunlight"
	"github.com/linkdata/certstream/internal/testpg"
)

func TestPgDBRunBatchYearZero(t *testing.T) {
	t.Parallel()
	ctx, db, cs, streamID, _ := cleanTestFixture(t)
	ls := &LogStream{LogOperator: &LogOperator{CertStream: cs}, Id: streamID}
	seen := time.Date(2026, 12, 15, 10, 0, 0, 0, time.UTC)
	modern := retentionEntry(t, ls, 1, seen.Add(time.Hour))
	modern.Seen = seen
	// The certificate crosses February 29 in astronomical year zero.
	ancient := ls.makeTileLogEntry(2, &sunlight.LogEntry{
		Certificate: makeTestCertificate(t, time.Date(0, time.February, 29, 0, 0, 0, 0, time.UTC)),
		Timestamp:   seen.UnixMilli(),
	}, true)
	if ancient.Certificate == nil {
		t.Fatalf("parse year-zero certificate: %v", ancient.Err)
	}
	entries := []*LogEntry{modern, ancient}
	if err := db.runShardBatch(ctx, 0, entries); err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		var stored PgLogEntry
		row := db.QueryRow(ctx, db.Pfx(`SELECT seen, logindex, cert, stream FROM CERTDB_entry WHERE stream = $1 AND logindex = $2`), streamID, entry.LogIndex)
		if err := ScanLogEntry(row, &stored); err != nil {
			t.Fatalf("read stored log index %d: %v", entry.LogIndex, err)
		}
		cert, err := db.GetCertificateByLogEntry(ctx, &stored)
		if err != nil {
			t.Fatalf("read certificate at log index %d: %v", entry.LogIndex, err)
		}
		if !cert.NotBefore.Equal(entry.Certificate.NotBefore) || !cert.NotAfter.Equal(entry.Certificate.NotAfter) || !stored.Seen.Equal(entry.Seen) {
			t.Errorf("log index %d stored times = (%v, %v, %v), want (%v, %v, %v)",
				entry.LogIndex, cert.NotBefore, cert.NotAfter, stored.Seen, entry.Certificate.NotBefore, entry.Certificate.NotAfter, entry.Seen)
		}
	}
}

func TestRenderSQLYearZero(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	conn := testpg.Connect(ctx, t, testpg.NewDatabase(ctx, t))
	east := time.FixedZone("UTC+1", 3600)
	west := time.FixedZone("UTC-1", -3600)
	for _, tc := range []struct {
		name string
		date time.Time
	}{
		{"leap day", time.Date(0, time.February, 29, 13, 14, 15, 0, east)},
		{"local AD and UTC BC", time.Date(1, time.January, 1, 0, 30, 0, 0, east)},
		{"local BC and UTC AD", time.Date(0, time.December, 31, 23, 30, 0, 0, west)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			const query = `SELECT $1::timestamp, $1::timestamptz`
			var local, instant time.Time
			if err := conn.QueryRow(t.Context(), RenderSQL(query, tc.date)).Scan(&local, &instant); err != nil {
				t.Fatal(err)
			}
			_, offset := tc.date.Zone()
			wallTime := tc.date.Add(time.Duration(offset) * time.Second).UTC()
			if !local.Equal(wallTime) || !instant.Equal(tc.date) {
				t.Fatalf("rendered local time and instant = (%v, %v), want (%v, %v)", local, instant, wallTime, tc.date)
			}
		})
	}
}
