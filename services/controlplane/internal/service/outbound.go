// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package service

import (
	"net/http"
	"os"

	"github.com/su2626/bastionos/libs/go/platform/config"
	"github.com/su2626/bastionos/services/controlplane/internal/outbound"
)

// outboundTransport is the way out of the calls to the vendor
// (BASTION_OUTBOUND_PROXY, BASTION_OUTBOUND_CA_FILE). A wrong value is a
// configuration error.
func outboundTransport(c *config.Loader) *http.Transport {
	var ca []byte
	if f := c.String("OUTBOUND_CA_FILE", ""); f != "" {
		var err error
		if ca, err = os.ReadFile(f); err != nil { // #nosec G304 -- a path the operator sets
			c.Fail("BASTION_OUTBOUND_CA_FILE: %s", err.Error())
			return nil
		}
		if len(ca) == 0 {
			c.Fail("BASTION_OUTBOUND_CA_FILE: %s is empty", f)
			return nil
		}
	}
	t, err := outbound.Transport(c.String("OUTBOUND_PROXY", ""), ca)
	if err != nil {
		c.Fail("BASTION_OUTBOUND_PROXY, BASTION_OUTBOUND_CA_FILE: %s", err.Error())
		return nil
	}
	return t
}
