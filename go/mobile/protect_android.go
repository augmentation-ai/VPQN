//go:build android

package mobile

import "tailscale.com/net/netns"

func setPlatformProtectFunc(f func(fd int) error) {
	netns.SetAndroidProtectFunc(f)
}
