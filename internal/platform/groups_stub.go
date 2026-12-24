//go:build !windows

package platform

func DomainGroups() ([]string, bool) {
	return nil, false
}
