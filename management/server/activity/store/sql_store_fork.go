package store

import "gorm.io/gorm"

func (store *Store) DB() *gorm.DB {
	return store.db
}
