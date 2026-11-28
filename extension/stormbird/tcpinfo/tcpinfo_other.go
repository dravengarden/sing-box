//go:build !linux

package tcpinfo

import "net"

func readTCPConn(_ *net.TCPConn) Snapshot {
	return Snapshot{}
}
