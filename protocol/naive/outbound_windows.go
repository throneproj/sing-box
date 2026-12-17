//go:build with_naive_outbound

package naive

import (
	E "github.com/sagernet/sing/common/exceptions"

	"golang.org/x/sys/windows"
)

// libcronet.dll needs Windows 10, but Windows 8 and 8.1 still load it.
func checkPlatform() error {
	if windows.RtlGetVersion().MajorVersion < 10 {
		return E.New("naive outbound requires Windows 10 or later")
	}
	return nil
}
