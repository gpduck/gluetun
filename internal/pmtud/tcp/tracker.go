package tcp

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"sync"
	"syscall"
	"time"

	"github.com/qdm12/gluetun/internal/pmtud/constants"
)

type tracker struct {
	mutex               sync.Mutex
	localPortToDispatch map[uint16]chan<- []byte
}

func newTracker() *tracker {
	return &tracker{
		localPortToDispatch: make(map[uint16]chan<- []byte),
	}
}

func (t *tracker) register(port uint16, ch chan<- []byte) {
	t.mutex.Lock()
	defer t.mutex.Unlock()
	t.localPortToDispatch[port] = ch
}

func (t *tracker) unregister(port uint16) {
	t.mutex.Lock()
	defer t.mutex.Unlock()
	delete(t.localPortToDispatch, port)
}

func (t *tracker) cleanup() {
	t.mutex.Lock()
	defer t.mutex.Unlock()
	for port := range t.localPortToDispatch {
		delete(t.localPortToDispatch, port)
	}
}

// listen listens for incoming TCP packets and dispatches them to the
// correct channel based on the destination port.
// If the context has a deadline associated, this one is used on the socket.
// Note it returns a nil error on context cancellation.
// It closes all the registered channels upon exit, and clears them
// from its internal state.
func (t *tracker) listen(ctx context.Context, fd fileDescriptor,
	remotePort uint16, ipv4 bool,
) error {
	defer t.cleanup()

	deadline, hasDeadline := ctx.Deadline()
	for ctx.Err() == nil {
		fmt.Println("listen for loop run!")
		if hasDeadline {
			remaining := time.Until(deadline)
			if remaining <= 0 {
				fmt.Println("no remaining time")
				return nil
			}
			err := setSocketTimeout(fd, remaining)
			if err != nil {
				return fmt.Errorf("setting socket receive timeout: %w", err)
			}
		}

		reply := make([]byte, constants.MaxEthernetFrameSize)
		n, _, err := recvFrom(fd, reply, 0)
		fmt.Println("received from")
		if err != nil {
			switch {
			case errors.Is(err, syscall.EAGAIN),
				errors.Is(err, syscall.EWOULDBLOCK):
				pollSleep(ctx)
				continue
			case ctx.Err() != nil:
				return nil
			default:
				return fmt.Errorf("receiving on socket: %w", err)
			}
		}
		reply = reply[:n]

		if ipv4 {
			var ok bool
			reply, ok = stripIPv4Header(reply)
			if !ok {
				fmt.Println("DEBUGX: not an ipv4 packet")
				continue // not an IPv4 packet
			}
		}

		const minTCPHeaderLength = 20
		if len(reply) < minTCPHeaderLength {
			fmt.Println("DEBUGX: reply too small for tcp")
			continue
		}

		srcPort := binary.BigEndian.Uint16(reply[0:2])
		dstPort := binary.BigEndian.Uint16(reply[2:4])

		if srcPort != remotePort {
			fmt.Println("DEBUGX: skip packet: wrong remote port",
				srcPort, "not expected port", remotePort, "dstport=", dstPort)
			continue
		}

		t.mutex.Lock()
		ch, exists := t.localPortToDispatch[dstPort]
		t.mutex.Unlock()
		if !exists {
			fmt.Println("DEBUGX: no channel for local port", dstPort)
			continue
		}
		fmt.Println("writing reply to channel")
		ch <- reply
	}
	fmt.Println("ctx done")
	return nil
}

func pollSleep(ctx context.Context) {
	fmt.Println("poll sleep...")
	const sleepBetweenPolls = 10 * time.Millisecond
	timer := time.NewTimer(sleepBetweenPolls)
	select {
	case <-ctx.Done():
		timer.Stop()
	case <-timer.C:
	}
}
