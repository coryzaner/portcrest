package platform

import (
	"context"

	"usbcontrol.dev/agent/internal/policy"
)

type Enforcer interface {
	Scan() ([]Observed, error)
	Apply(doc policy.Document, grants []policy.Grant, devices []Observed) error
	Watch(ctx context.Context, wake chan<- struct{}) error
}
