package store

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"

	"github.com/netbirdio/netbird/management/server/activity"
)

func openSQLiteEventsDB(t *testing.T) *gorm.DB {
	t.Helper()
	db, err := gorm.Open(sqlite.Open(filepath.Join(t.TempDir(), "events.db")))
	require.NoError(t, err)
	sqlDB, err := db.DB()
	require.NoError(t, err)
	t.Cleanup(func() { _ = sqlDB.Close() })
	return db
}

func activityCodes(t *testing.T, db *gorm.DB) []activity.Activity {
	t.Helper()
	var codes []activity.Activity
	require.NoError(t, db.Model(&activity.Event{}).Order("id").Pluck("activity", &codes).Error)
	return codes
}

func TestMigrateCloudActivityCodes_RenumbersOnce(t *testing.T) {
	ctx := context.Background()
	db := openSQLiteEventsDB(t)
	require.NoError(t, db.AutoMigrate(&activity.Event{}))

	// Events written by a fork build before the renumber: 148 and 161 are outside the
	// old Cloud Access range and must not move.
	for _, code := range []activity.Activity{148, 149, 155, 160, 161} {
		require.NoError(t, db.Create(&activity.Event{Activity: code, AccountID: "acc"}).Error)
	}

	require.NoError(t, migrateCloudActivityCodes(ctx, db))
	assert.Equal(t,
		[]activity.Activity{148, activity.CloudAccessAllowed, activity.CloudRoleCreated, activity.CloudCredentialRequested, 161},
		activityCodes(t, db), "cloud access events should move to their new codes")

	// Upstream's code 149 written after the migration must survive a restart.
	require.NoError(t, db.Create(&activity.Event{Activity: activity.AccountPQMLKEMModeUpdated, AccountID: "acc"}).Error)
	require.NoError(t, migrateCloudActivityCodes(ctx, db))
	codes := activityCodes(t, db)
	assert.Equal(t, activity.AccountPQMLKEMModeUpdated, codes[len(codes)-1], "second run must not renumber new 149 events")
}

func TestMigrateCloudActivityCodes_FreshDatabase(t *testing.T) {
	ctx := context.Background()
	db := openSQLiteEventsDB(t)

	// No events table yet: the migration only records itself.
	require.NoError(t, migrateCloudActivityCodes(ctx, db))
	require.NoError(t, db.AutoMigrate(&activity.Event{}))
	require.NoError(t, db.Create(&activity.Event{Activity: activity.AccountPQMLKEMModeUpdated, AccountID: "acc"}).Error)

	require.NoError(t, migrateCloudActivityCodes(ctx, db))
	assert.Equal(t, []activity.Activity{activity.AccountPQMLKEMModeUpdated}, activityCodes(t, db),
		"a fresh database must never renumber upstream events")
}
