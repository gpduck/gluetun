package tcp

import (
	"os"
	"runtime"
	"testing"

	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

func enterNetNS(t *testing.T, nsName string) {
	// 1. Lock the thread so it doesn't switch to a different CPU thread
	// that is still in the root namespace.
	runtime.LockOSThread()

	namespaceFile, err := os.Open("/var/run/netns/" + nsName)
	require.NoError(t, err)
	defer namespaceFile.Close()

	// 3. Switch the current thread to that namespace
	err = unix.Setns(int(namespaceFile.Fd()), unix.CLONE_NEWNET)
	require.NoError(t, err)
}
