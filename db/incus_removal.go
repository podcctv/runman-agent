package db

import (
	"errors"
	"time"

	"gorm.io/gorm"
)

// IncusRemoval is an explicit deletion intent for one generation in the local
// Incus project's inventory. Keep unresolved submissions across agent restarts.
type IncusRemoval struct {
	VMID         string `gorm:"primaryKey"`
	InstanceUUID string
	Phase        string
	OperationID  string
	NextCheck    time.Time `gorm:"index"`
	Checks       int
	Failures     int
	ManualOnly   bool
	CreatedAt    time.Time
}

func (d *DB) GetIncusRemoval(id string) (*IncusRemoval, error) {
	var removal IncusRemoval
	err := d.orm.First(&removal, "vm_id = ?", id).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, nil
	}
	return &removal, err
}

func (d *DB) SaveIncusRemoval(removal *IncusRemoval) error {
	return d.orm.Save(removal).Error
}

func (d *DB) NextIncusRemoval(now time.Time) (*IncusRemoval, error) {
	var removal IncusRemoval
	err := d.orm.Where("next_check <= ? AND manual_only = ?", now, false).
		Order("next_check, vm_id").First(&removal).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, nil
	}
	return &removal, err
}

func (d *DB) CompleteIncusRemoval(id string) error {
	return d.orm.Transaction(func(tx *gorm.DB) error {
		for _, record := range []any{&VMConfig{}, &IncusVMConfig{}, &IncusRemoval{}} {
			if err := tx.Delete(record, "vm_id = ?", id).Error; err != nil {
				return err
			}
		}
		return nil
	})
}
