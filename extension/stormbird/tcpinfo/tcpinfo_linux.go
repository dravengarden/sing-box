//go:build linux

package tcpinfo

import (
	"net"
	"time"

	"golang.org/x/sys/unix"
)

func readTCPConn(conn *net.TCPConn) Snapshot {
	raw, err := conn.SyscallConn()
	if err != nil {
		return Snapshot{}
	}
	var info *unix.TCPInfo
	var sockErr error
	ctrlErr := raw.Control(func(fd uintptr) {
		info, sockErr = unix.GetsockoptTCPInfo(int(fd), unix.IPPROTO_TCP, unix.TCP_INFO)
	})
	if ctrlErr != nil || sockErr != nil || info == nil {
		return Snapshot{}
	}
	return Snapshot{
		Valid:           true,
		RTT:             time.Duration(info.Rtt) * time.Microsecond,
		RTTVar:          time.Duration(info.Rttvar) * time.Microsecond,
		Retransmits:     uint32(info.Retransmits),
		TotalRetrans:    info.Total_retrans,
		Lost:            info.Lost,
		RcvOOOPack:      info.Rcv_ooopack,
		Unacked:         info.Unacked,
		SndCwnd:         info.Snd_cwnd,
		DeliveryRateBps: info.Delivery_rate * 8,
		SegsIn:          info.Segs_in,
		DataSegsOut:     info.Data_segs_out,
		BytesReceived:   info.Bytes_received,
		BytesAcked:      info.Bytes_acked,
	}
}
