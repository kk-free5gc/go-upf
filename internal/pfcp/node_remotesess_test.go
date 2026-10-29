package pfcp

import (
	"net"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/free5gc/go-upf/internal/forwarder"
	"github.com/free5gc/go-upf/internal/logger"
	logger_util "github.com/free5gc/util/logger"
)

// #WNC PDU-DROP/UPF-ORPHAN
// TestLocalNodeRemoteSessSkipsDeletedSlots rebuilds the session list from live test10: SEIDs 1 and 3 were
// deleted, so their slots in LocalNode.sess are nil, and the SMF then answered a Session Report for SEID 2
// with SEID 0. RemoteSess has to skip the nil slots and find SEID 2 instead of panicking.
func TestLocalNodeRemoteSessSkipsDeletedSlots(t *testing.T) {
	addr := &net.UDPAddr{IP: net.ParseIP("192.168.0.2"), Port: 8805}
	var lnode LocalNode
	rnode := NewRemoteNode(
		"smf1",
		addr,
		&lnode,
		forwarder.Empty{},
		logger.PfcpLog.WithField(logger_util.FieldControlPlaneNodeID, "smf1"),
	)

	for rSeid := uint64(1); rSeid <= 3; rSeid++ {
		rnode.NewSess(rSeid)
	}
	rnode.DeleteSess(1)
	rnode.DeleteSess(3)

	sess, err := lnode.RemoteSess(2, addr)
	require.NoError(t, err)
	assert.Equal(t, uint64(2), sess.LocalID)

	_, err = lnode.RemoteSess(1, addr)
	assert.Error(t, err)
}
