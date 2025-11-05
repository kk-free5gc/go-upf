// WNC: Router Advertisement Injection HTTP Handler (Created by WNC)
//
// This file implements the HTTP request handler for injecting ICMPv6 Router Advertisements
// into active UE PDU sessions via the gtp5g kernel module.
//
// Purpose:
// - Handles POST /upf/v1/inject-ra requests from SMF
// - Validates RA packet format and session parameters
// - Bridges HTTP API to gtp5g kernel module injection
//
// Request Flow:
// 1. SMF sends POST with SEID, PDR ID, and base64-encoded RA packet
// 2. Handler validates JSON structure and decodes RA packet
// 3. Validates minimum packet size (48 bytes: IPv6 header + ICMPv6 RA)
// 4. Calls gtp5g driver InjectRA() method
// 5. Returns success/failure response with WNC-prefixed logging
//
// Security Considerations:
// - Base64 decoding prevents binary data injection attacks
// - Packet length validation prevents buffer overflows
// - SEID/PDR validation ensures correct session targeting
//
// Error Handling:
// - 400 Bad Request: Invalid JSON, base64, or packet too short
// - 500 Internal Server Error: Driver not supporting RA or injection failure
// - 200 OK: Successful RA injection
//
// Related files:
// - server.go: HTTP server initialization and routing
// - internal/forwarder/gtp5g.go: gtp5g driver implementation
// - internal/forwarder/gtp5glink.go: gtp5g netlink communication
package http

import (
	"encoding/base64"
	"net/http"

	"github.com/gin-gonic/gin"
)

// WNC: Router Advertisement injection request/response structures (Phase 3.2.4)

type InjectRARequest struct {
	SEID     uint64 `json:"seid" binding:"required"`     // PFCP Session ID
	PDRID    uint16 `json:"pdrId" binding:"required"`    // PDR ID identifying the UE
	RAPacket string `json:"raPacket" binding:"required"` // Base64-encoded ICMPv6 RA packet
}

type InjectRAResponse struct {
	Success bool   `json:"success"`
	Message string `json:"message"`
}

// HandleInjectRA processes Router Advertisement injection requests from SMF
//
// POST /upf/v1/inject-ra
//
// Request body:
//   {
//     "seid": 12345,
//     "pdrId": 1,
//     "raPacket": "base64-encoded RA packet"
//   }
//
// Response (200 OK):
//   {"success": true, "message": "WNC: RA packet injected successfully"}
//
// Response (400/500 Error):
//   {"success": false, "message": "WNC: Error description"}
func (s *Server) HandleInjectRA(c *gin.Context) {
	var req InjectRARequest

	// Parse request body
	if err := c.ShouldBindJSON(&req); err != nil {
		s.log.Errorf("WNC: Invalid RA injection request: %v", err)
		c.JSON(http.StatusBadRequest, InjectRAResponse{
			Success: false,
			Message: "WNC: Invalid request format: " + err.Error(),
		})
		return
	}

	s.log.Infof("WNC: Received RA injection request (SEID=%d, PDR_ID=%d)", req.SEID, req.PDRID)

	// Decode base64 RA packet
	raPacket, err := base64.StdEncoding.DecodeString(req.RAPacket)
	if err != nil {
		s.log.Errorf("WNC: Failed to decode base64 RA packet: %v", err)
		c.JSON(http.StatusBadRequest, InjectRAResponse{
			Success: false,
			Message: "WNC: Invalid base64 encoding: " + err.Error(),
		})
		return
	}

	s.log.Debugf("WNC: Decoded RA packet: %d bytes", len(raPacket))

	// Validate minimum packet size (IPv6 header 40 bytes + ICMPv6 RA 8 bytes minimum)
	if len(raPacket) < 48 {
		s.log.Errorf("WNC: RA packet too short (%d bytes, minimum 48)", len(raPacket))
		c.JSON(http.StatusBadRequest, InjectRAResponse{
			Success: false,
			Message: "WNC: RA packet too short (minimum 48 bytes required)",
		})
		return
	}

	// Get gtp5g driver and inject RA
	gtp5g, ok := s.driver.(interface {
		InjectRA(seid uint64, pdrID uint16, raPacket []byte) error
	})

	if !ok {
		s.log.Errorf("WNC: Driver does not support RA injection")
		c.JSON(http.StatusInternalServerError, InjectRAResponse{
			Success: false,
			Message: "WNC: RA injection not supported by current driver",
		})
		return
	}

	// Inject RA via gtp5g
	if err := gtp5g.InjectRA(req.SEID, req.PDRID, raPacket); err != nil {
		s.log.Errorf("WNC: Failed to inject RA (SEID=%d, PDR_ID=%d): %v", req.SEID, req.PDRID, err)
		c.JSON(http.StatusInternalServerError, InjectRAResponse{
			Success: false,
			Message: "WNC: Failed to inject RA: " + err.Error(),
		})
		return
	}

	s.log.Infof("WNC: RA packet injected successfully (SEID=%d, PDR_ID=%d, %d bytes)",
		req.SEID, req.PDRID, len(raPacket))

	c.JSON(http.StatusOK, InjectRAResponse{
		Success: true,
		Message: "WNC: RA packet injected successfully",
	})
}
