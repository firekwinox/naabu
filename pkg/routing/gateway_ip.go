package routing

import (
	"errors"
	"net"
	"strings"
	"sync"
	"time"
)

var (
	gatewayMacMu sync.RWMutex
	GatewayMac   = make(map[string]net.HardwareAddr)
	// failedMac records when an address last failed to resolve.
	failedMac = make(map[string]time.Time)

	errMacNotFound = errors.New("gateway mac not found")
)

// LookupMac returns what is already known about ip without any blocking
// lookup. known is false when GetGatewayMac has to resolve the address first; a
// known address with a nil MAC recently failed to resolve.
func LookupMac(ip string) (mac net.HardwareAddr, known bool) {
	gatewayMacMu.RLock()
	defer gatewayMacMu.RUnlock()
	if mac, ok := GatewayMac[ip]; ok {
		return mac, true
	}
	failedAt, failed := failedMac[ip]
	return nil, failed && time.Since(failedAt) < failedMacTTL
}

// GetGatewayMac returns the MAC of an on-link address, resolving it when it is
// not cached. It can block for a few seconds on a host that does not answer.
func GetGatewayMac(gateway string) (net.HardwareAddr, error) {
	if gateway == "" {
		return nil, errMacNotFound
	}
	if mac, known := LookupMac(gateway); known {
		if mac == nil {
			return nil, errMacNotFound
		}
		return mac, nil
	}

	mac, err := resolveMac(gateway)

	gatewayMacMu.Lock()
	defer gatewayMacMu.Unlock()
	if err != nil {
		if failedMacTTL > 0 {
			failedMac[gateway] = time.Now()
		}
		return nil, err
	}
	delete(failedMac, gateway)
	GatewayMac[gateway] = mac
	return mac, nil
}

// parseARPHardwareAddr extracts the MAC for ip from arp command output.
// Supports Linux `arp -n`, macOS `arp -n`, and Windows `arp -a` formats.
func parseARPHardwareAddr(ip, output string) (net.HardwareAddr, error) {
	target := net.ParseIP(ip)
	lines := strings.Split(output, "\n")
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		fields := strings.Fields(line)
		if target != nil {
			// Match the IP as a whole field so 192.168.1.1 does not hit 192.168.1.10.
			hasIP := false
			for _, f := range fields {
				f = strings.Trim(f, "[](),")
				if f == ip {
					hasIP = true
					break
				}
				if parsed := net.ParseIP(f); parsed != nil && parsed.Equal(target) {
					hasIP = true
					break
				}
			}
			if !hasIP {
				continue
			}
		}
		for _, part := range fields {
			part = strings.Trim(part, "[](),")
			mc, err := net.ParseMAC(part)
			if err != nil {
				continue
			}
			return mc, nil
		}
	}
	return nil, errMacNotFound
}
