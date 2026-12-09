package manager

import (
	"context"
	"errors"
	"time"
)

// ErrExists is returned by Store.Create when an object with that name already
// exists.
var ErrExists = errors.New("manager: object already exists")

// ObjectInfo is the store metadata returned by Store.List for one object.
type ObjectInfo struct {
	Name       string
	Size       int64
	Generation int64
	Created    time.Time
}

// Store is the untrusted object store used as the drop between instances.
type Store interface {
	// List returns up to limit objects whose names start with prefix and sort
	// after startAfter, in name order, with the store's own size, generation
	// and creation time.
	List(ctx context.Context, prefix, startAfter string, limit int) ([]ObjectInfo, error)
	// Read returns exactly that generation of the object, or an error. It reads
	// at most limit bytes and fails if the object is longer.
	Read(ctx context.Context, name string, generation int64, limit int64) ([]byte, error)
	// Create writes a new object and fails with ErrExists if the name is taken.
	Create(ctx context.Context, name string, data []byte) (generation int64, err error)
	// Delete removes that generation only. A missing object is not an error.
	Delete(ctx context.Context, name string, generation int64) error
}
