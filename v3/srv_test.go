package ldap

import (
	"net"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestShuffleUnweighted(t *testing.T) {
	const runs = 1000
	first := map[string]int{}
	for i := 0; i < runs; i++ {
		servers := []*net.SRV{
			{Target: "a", Priority: 0}, {Target: "b", Priority: 0},
			{Target: "c", Priority: 10, Weight: 1}, {Target: "d", Priority: 10},
			{Target: "e", Priority: 20},
		}
		rest := append([]*net.SRV(nil), servers[2:]...)

		shuffleUnweighted(servers)

		first[servers[0].Target]++
		assert.ElementsMatch(t, []string{"a", "b"}, []string{servers[0].Target, servers[1].Target})
		// Weighted groups keep the order chosen by net.LookupSRV.
		require.Equal(t, rest, servers[2:])
	}
	// Expect about half each; the bounds are over 12 standard deviations away.
	assert.InDelta(t, runs/2, first["a"], 200)

	shuffleUnweighted(nil)
}
