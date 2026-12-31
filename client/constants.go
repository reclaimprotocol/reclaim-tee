package client

import (
	"time"

	"github.com/reclaimprotocol/reclaim-tee/shared"
)

// Timeout and Duration Constants
const (
	DefaultConnectionTimeout  = 30 * time.Second // Default WebSocket connection timeout
	DefaultProcessingTimeout  = 30 * time.Second // Default processing completion timeout
	DefaultTCPReadTimeout     = 1 * time.Second  // TCP connection read timeout
	DefaultWSHandshakeTimeout = 30 * time.Second // WebSocket handshake timeout
)

// Buffer and Processing Constants
const (
	// TCPBufferSize lets one read return a full incremental batch of maximum-size
	// TLS records. The client submits a batch after every read, then waits one
	// network round trip, so a smaller buffer multiplies the round trips.
	TCPBufferSize             = shared.MaxIncrementalBatchRecords * (5 + 16384 + 256)
	HTTPResponsePreviewLength = 200 // HTTP response preview length for logging
	AsteriskCollapseThreshold = 100 // Number of consecutive asterisks before collapsing
)

// Display and Formatting Constants
const (
	CollapsedAsteriskPattern = "*********" // Pattern used for collapsed asterisks display
)
