package store

import (
	"context"
	"fmt"

	log "github.com/sirupsen/logrus"
	"gorm.io/gorm"

	"github.com/netbirdio/netbird/management/server/activity"
)

const (
	cloudActivityRenumberMigration = "cloud_activity_codes_plus_10000"
	cloudActivityOldFirst          = 149
	cloudActivityOldLast           = 160
	cloudActivityOffset            = 10000
)

// forkMigration records a fork-only events migration that has run. Each one must run
// at most once, because the codes it frees are reused by upstream afterwards.
type forkMigration struct {
	Name string `gorm:"primaryKey"`
}

func (forkMigration) TableName() string {
	return "fork_migrations"
}

// migrateCloudActivityCodes moves Cloud Access events stored as 149-160 to their
// current codes (old + 10000), freeing 149 onwards for upstream's activity codes.
func migrateCloudActivityCodes(ctx context.Context, db *gorm.DB) error {
	if err := db.AutoMigrate(&forkMigration{}); err != nil {
		return fmt.Errorf("create fork migrations table: %w", err)
	}

	return db.Transaction(func(tx *gorm.DB) error {
		var done int64
		if err := tx.Model(&forkMigration{}).Where("name = ?", cloudActivityRenumberMigration).Count(&done).Error; err != nil {
			return fmt.Errorf("check fork migration: %w", err)
		}
		if done > 0 {
			return nil
		}

		if tx.Migrator().HasTable(&activity.Event{}) {
			res := tx.Model(&activity.Event{}).
				Where("activity BETWEEN ? AND ?", cloudActivityOldFirst, cloudActivityOldLast).
				Update("activity", gorm.Expr("activity + ?", cloudActivityOffset))
			if res.Error != nil {
				return fmt.Errorf("renumber cloud activity codes: %w", res.Error)
			}
			log.WithContext(ctx).Infof("renumbered %d cloud access events", res.RowsAffected)
		}

		if err := tx.Create(&forkMigration{Name: cloudActivityRenumberMigration}).Error; err != nil {
			return fmt.Errorf("record fork migration: %w", err)
		}
		return nil
	})
}
