//go:build !linux && !darwin

package proxy

import "net"

const canPreconnect = false

func preconnectHealthy(net.Conn) bool { return false }
