//go:build !android

package mobile

import "sync"

var (
	platformProtectMu sync.Mutex
	platformProtectFn func(fd int) error
)

func setPlatformProtectFunc(f func(fd int) error) {
	platformProtectMu.Lock()
	platformProtectFn = f
	platformProtectMu.Unlock()
}

func invokePlatformProtectForTest(fd int) error {
	platformProtectMu.Lock()
	fn := platformProtectFn
	platformProtectMu.Unlock()
	if fn == nil {
		return nil
	}
	return fn(fd)
}
