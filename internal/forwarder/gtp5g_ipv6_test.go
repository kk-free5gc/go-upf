// WNC: IPv6 Router Advertisement injection unit tests (Created by WNC)
// This file tests the IPv6 capability detection and RA injection validation logic
// for the gtp5g kernel module integration.
//
// Test Coverage:
// - SupportsIPv6() feature flag detection
// - InjectRA() capability guard validation
// - RA packet length validation (minimum 48 bytes)
// - Feature flag edge cases
//
// Related implementation: gtp5g.go, gtp5glink.go
package forwarder

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

// WNC: Test SupportsIPv6() version checking logic
func TestGtp5g_SupportsIPv6(t *testing.T) {
	tests := []struct {
		name           string
		ipv6Supported  bool
		expectedResult bool
	}{
		{
			name:           "IPv6 supported (modern kernel with feature flag)",
			ipv6Supported:  true,
			expectedResult: true,
		},
		{
			name:           "IPv6 not supported (older kernel or disabled)",
			ipv6Supported:  false,
			expectedResult: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// Create Gtp5g instance with ipv6Supported flag directly
			// (simulates what checkVersion() would set based on kernel feature query)
			g := &Gtp5g{
				ipv6Supported: tt.ipv6Supported,
			}

			result := g.SupportsIPv6()
			assert.Equal(t, tt.expectedResult, result,
				"SupportsIPv6() with ipv6Supported=%v should return %v", tt.ipv6Supported, tt.expectedResult)
		})
	}
}

// WNC: Test InjectRA capability guard
func TestGtp5g_InjectRA_CapabilityCheck(t *testing.T) {
	tests := []struct {
		name          string
		ipv6Supported bool
		expectError   bool
		errorContains string
	}{
		{
			name:          "IPv6 supported - should succeed (no error from capability check)",
			ipv6Supported: true,
			expectError:   true, // Will fail on nil client, but NOT on capability check
			errorContains: "gtp5gnl client not initialized",
		},
		{
			name:          "IPv6 not supported - should fail immediately",
			ipv6Supported: false,
			expectError:   true,
			errorContains: "lacks IPv6 support",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			g := &Gtp5g{
				ipv6Supported: tt.ipv6Supported,
				client:        nil, // Intentionally nil to test capability check first
			}

			// Create minimal valid RA packet (48 bytes minimum)
			raPacket := make([]byte, 48)

			err := g.InjectRA(1, 1, raPacket)

			if tt.expectError {
				assert.Error(t, err)
				assert.Contains(t, err.Error(), tt.errorContains,
					"Error should contain '%s'", tt.errorContains)
			} else {
				// This test setup will always error due to nil client
				// In a real scenario with mock client, this would pass
				assert.Error(t, err)
			}
		})
	}
}

// WNC: Test InjectRA packet length validation
func TestGtp5g_InjectRA_PacketValidation(t *testing.T) {
	g := &Gtp5g{
		ipv6Supported: true, // IPv6 supported
		client:        nil,
	}

	tests := []struct {
		name          string
		packetLen     int
		expectError   bool
		errorContains string
	}{
		{
			name:        "Valid packet length (48 bytes)",
			packetLen:   48,
			expectError: true, // Will fail on nil client
			errorContains: "gtp5gnl client not initialized",
		},
		{
			name:        "Valid packet length (64 bytes)",
			packetLen:   64,
			expectError: true, // Will fail on nil client
			errorContains: "gtp5gnl client not initialized",
		},
		{
			name:          "Packet too short (47 bytes)",
			packetLen:     47,
			expectError:   true,
			errorContains: "RA packet too short",
		},
		{
			name:          "Packet too short (0 bytes)",
			packetLen:     0,
			expectError:   true,
			errorContains: "RA packet too short",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			raPacket := make([]byte, tt.packetLen)

			err := g.InjectRA(1, 1, raPacket)

			assert.Error(t, err)
			assert.Contains(t, err.Error(), tt.errorContains)
		})
	}
}

// WNC: Test feature flag behavior edge cases
func TestGtp5g_SupportsIPv6_EdgeCases(t *testing.T) {
	tests := []struct {
		name           string
		ipv6Supported  bool
		expectedResult bool
		description    string
	}{
		{
			name:           "Feature flag enabled",
			ipv6Supported:  true,
			expectedResult: true,
			description:    "Should support IPv6 when feature flag is true",
		},
		{
			name:           "Feature flag disabled",
			ipv6Supported:  false,
			expectedResult: false,
			description:    "Should not support IPv6 when feature flag is false",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			g := &Gtp5g{
				ipv6Supported: tt.ipv6Supported,
			}

			result := g.SupportsIPv6()
			assert.Equal(t, tt.expectedResult, result, tt.description)
		})
	}
}
