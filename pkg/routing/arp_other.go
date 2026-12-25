//go:build !windows

package routing

import (
	"context"
	"net"
	"os/exec"
	"time"
)

// failedMacTTL is zero because `arp -n` only reads the cache: an address that
// is missing now can appear as soon as the kernel talks to it.
const failedMacTTL = time.Duration(0)

func resolveMac(ip string) (net.HardwareAddr, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	output, err := exec.CommandContext(ctx, "arp", "-n", ip).CombinedOutput()
	if err != nil {
		return nil, err
	}
	return parseARPHardwareAddr(ip, string(output))
}
