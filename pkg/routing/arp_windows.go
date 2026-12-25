//go:build windows

package routing

import (
	"encoding/binary"
	"fmt"
	"net"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// failedMacTTL is how long an unanswered ARP request is remembered. SendARP
// blocks for about three seconds on a dead host, so repeating it for every
// probe would stall the scan.
const failedMacTTL = 30 * time.Second

var procSendARP = windows.NewLazySystemDLL("iphlpapi.dll").NewProc("SendARP")

// resolveMac asks the system for the MAC of an on-link IPv4 address. Unlike
// `arp -a`, which only dumps the cache, SendARP sends a request when the
// address is not cached yet.
func resolveMac(ip string) (net.HardwareAddr, error) {
	ip4 := net.ParseIP(ip).To4()
	if ip4 == nil {
		return nil, fmt.Errorf("cannot resolve mac of %q: not an ipv4 address", ip)
	}
	if err := procSendARP.Find(); err != nil {
		return nil, err
	}
	var mac [8]byte
	size := uint32(len(mac))
	ret, _, _ := procSendARP.Call(
		uintptr(binary.NativeEndian.Uint32(ip4)), // IPAddr is in network byte order
		0,
		uintptr(unsafe.Pointer(&mac[0])),
		uintptr(unsafe.Pointer(&size)),
	)
	if ret != 0 {
		return nil, fmt.Errorf("arp request for %s failed: %w", ip, windows.Errno(ret))
	}
	if size != 6 {
		return nil, errMacNotFound
	}
	return net.HardwareAddr(mac[:6]), nil
}
