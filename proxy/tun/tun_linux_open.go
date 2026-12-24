//go:build linux

package tun

import (
	"context"
	"runtime"

	"github.com/xtls/xray-core/common/errors"
	"golang.org/x/sys/unix"
)

// The tun of Linux, and of Android, which is Linux, is opened the same way on both: with a queue for every core that
// runs Go where the system has tuns with several, and with a virtio_net_hdr on every packet where it takes it.

// openQueues opens the tun named name, and the other queues of it where the system has tuns with several. It returns
// the first queue, the others, and the size of the virtio_net_hdr of their packets, zero if they have none
func openQueues(name string) (int, []int, int, error) {
	// a queue for every core that runs Go, each with a reader of its own
	queues, features := runtime.GOMAXPROCS(0), unix.IFF_MULTI_QUEUE
	if queues == 1 {
		features = 0
	}
	fd, vnet, err := openQueue(name, features)
	if err != nil && features != 0 {
		features = 0
		fd, vnet, err = openQueue(name, 0)
	}
	if err != nil {
		return -1, nil, 0, err
	}

	var others []int
	if features != 0 {
		// with what the first has: a queue that is opened sets them for all of them
		if vnet != 0 {
			features |= unix.IFF_VNET_HDR
		}
		for range queues - 1 {
			q, err := open(name, features)
			if err != nil {
				errors.LogInfoInner(context.Background(), err, "[tun] opened ", len(others)+1, " of ", queues, " queues")
				break
			}
			others = append(others, q)
		}
	}
	return fd, others, vnet, nil
}

// openQueue opens the tun, or another queue of it, with the size of the virtio_net_hdr of its packets.
// With a virtio_net_hdr on every packet the system leaves its TCP segments as large as they are,
// with their checksums not completed, and takes such segments. Since Linux 6.2 it leaves the UDP datagrams that an app
// sends at once (UDP_SEGMENT, as QUIC does) in one packet too. Without it where that is refused
func openQueue(name string, features int) (int, int, error) {
	fd, err := open(name, features|unix.IFF_VNET_HDR)
	if err == nil {
		const tcp, udp = unix.TUN_F_CSUM | unix.TUN_F_TSO4 | unix.TUN_F_TSO6, unix.TUN_F_USO4 | unix.TUN_F_USO6
		if unix.IoctlSetInt(fd, unix.TUNSETOFFLOAD, tcp|udp) != nil && unix.IoctlSetInt(fd, unix.TUNSETOFFLOAD, tcp) != nil {
			_ = unix.Close(fd)
			err = unix.EINVAL
		}
	}
	if err == nil {
		return fd, vnetSize, nil
	}
	fd, err = open(name, features)
	return fd, 0, err
}

// open the file that implements tun interface in the OS. It is not inherited by the programs Xray runs, such as
// resolvectl, which would keep the tun open after Xray closes it
func open(name string, features int) (int, error) {
	path := tunDevicePath()
	fd, err := unix.Open(path, unix.O_RDWR|unix.O_CLOEXEC, 0)
	if err != nil {
		return -1, errors.New("failed to open ", path).Base(err)
	}

	ifr, err := unix.NewIfreq(name)
	if err != nil {
		_ = unix.Close(fd)
		return -1, err
	}

	flags := unix.IFF_TUN | unix.IFF_NO_PI | features
	ifr.SetUint16(uint16(flags))
	err = unix.IoctlIfreq(fd, unix.TUNSETIFF, ifr)
	if err != nil {
		_ = unix.Close(fd)
		return -1, err
	}

	err = unix.SetNonblock(fd, true)
	if err != nil {
		_ = unix.Close(fd)
		return -1, err
	}

	return fd, nil
}
