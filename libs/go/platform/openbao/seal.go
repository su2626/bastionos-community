// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package openbao

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"sync"
	"time"

	"github.com/openbao/openbao/api/v2"
)

// Sealing during a full freeze (ADR-0047).

// SealPath is the path the control plane needs to seal OpenBao. It is in
// the policy only with Config.AllowSeal: a token that holds it can deny
// every secret to everyone who uses that OpenBao.
const SealPath = "sys/seal"

// HAStatusPath lists the nodes of a cluster. With it, the control plane can
// tell whether another node still serves once one is sealed. It is in the
// policy with SealPath.
const HAStatusPath = "sys/ha-status"

// SealStatus is what OpenBao reports about its seal.
type SealStatus struct {
	// Sealed is set once a node is sealed.
	Sealed bool
	// Partial is set with Sealed when another node of the cluster is open,
	// or could not be checked: secrets may still be read.
	Partial bool
	// SelfUnsealing is set for an OpenBao that opens by itself at each start
	// with a key kept beside it (seal "static"), as the bundled one does.
	SelfUnsealing bool
	// Progress is the number of unseal keys given so far, Threshold the
	// number needed.
	Progress, Threshold int
}

// NodesOpenError is returned by Seal when OpenBao is not known to be sealed
// whole.
type NodesOpenError struct {
	// Open nodes still answer unsealed; Unchecked ones did not answer. Both
	// are 0 when OpenBao did not say which nodes it has.
	Open, Unchecked int
}

func (e *NodesOpenError) Error() string {
	switch {
	case e.Open > 0:
		return fmt.Sprintf("%d OpenBao node(s) still open", e.Open)
	case e.Unchecked > 0:
		return fmt.Sprintf("%d OpenBao node(s) did not answer: they may still be open", e.Unchecked)
	}
	return "a node is sealed, but the token may not list the others (" + HAStatusPath + "): they may still be open"
}

const (
	// staticSeal is the seal type of an OpenBao that holds its own key.
	staticSeal = "static"
	// maxNodes bounds the nodes asked.
	maxNodes = 16
)

// sealSettle is how long every node must stay sealed before Seal reports
// success, sealPause the wait between two attempts, and nodeTimeout how
// long a node may take to answer.
var sealSettle, sealPause, nodeTimeout = 3 * time.Second, 500 * time.Millisecond, 3 * time.Second

// node is one address of OpenBao and what it answered.
type node struct {
	addr string
	st   *api.SealStatusResponse
	err  error
}

// survey is the state of every address known.
type survey struct {
	nodes []node
	// listed is set when the cluster's own nodes are known, not only the
	// configured address.
	listed bool
}

// left returns nil when every node is sealed, a *NodesOpenError otherwise.
func (s survey) left() error {
	e := &NodesOpenError{}
	for _, n := range s.nodes {
		switch {
		case n.err != nil:
			e.Unchecked++
		case !n.st.Sealed:
			e.Open++
		}
	}
	if s.listed && e.Open == 0 && e.Unchecked == 0 {
		return nil
	}
	return e
}

// status sums the survey up. The error is that of the configured address,
// when no node answered.
func (s survey) status() (SealStatus, error) {
	var out SealStatus
	answered := false
	for _, n := range s.nodes {
		if n.err != nil {
			continue
		}
		out.SelfUnsealing = out.SelfUnsealing || n.st.Type == staticSeal
		// The sealed node with the fewest keys is the one left to open.
		if n.st.Sealed && (!out.Sealed || n.st.Progress < out.Progress) {
			out.Sealed, out.Progress, out.Threshold = true, n.st.Progress, n.st.T
		}
		if !answered && !out.Sealed {
			out.Threshold = n.st.T
		}
		answered = true
	}
	if !answered {
		return SealStatus{}, s.nodes[0].err
	}
	out.Partial = out.Sealed && s.left() != nil
	return out, nil
}

// at returns the client of one address, with the token or without. The
// addresses are those of the configuration and those OpenBao lists; they
// all go through the same certificate checks as the configured one.
func (c *Client) at(addr string, token bool) (*api.Client, error) {
	nc, err := c.api.CloneWithHeaders()
	if err != nil {
		return nil, err
	}
	nc.ClearToken()
	if err := nc.SetAddress(addr); err != nil {
		return nil, err
	}
	nc.SetClientTimeout(nodeTimeout)
	if token {
		c.mu.RLock()
		if c.token != nil && c.token.Auth != nil {
			nc.SetToken(c.token.Auth.ClientToken)
		}
		c.mu.RUnlock()
	}
	return nc, nil
}

// each runs do on every node at once.
func each(nodes []node, do func(n *node)) {
	var wg sync.WaitGroup
	for i := range nodes {
		wg.Go(func() { do(&nodes[i]) })
	}
	wg.Wait()
}

// ask surveys the configured address and every node known.
func (c *Client) ask(ctx context.Context) survey {
	c.mu.RLock()
	addrs := append([]string{c.cfg.Addr}, c.cfg.Nodes...)
	// The deployment's own list wins: OpenBao may give addresses that
	// cannot be reached from here. One that misses nodes does not.
	if len(c.nodes) > len(c.cfg.Nodes) {
		addrs = append(addrs, c.nodes...)
	}
	c.mu.RUnlock()
	s := survey{listed: len(addrs) > 1}
	for _, a := range addrs {
		if len(s.nodes) < maxNodes && !slices.ContainsFunc(s.nodes, func(n node) bool { return n.addr == a }) {
			s.nodes = append(s.nodes, node{addr: a})
		}
	}
	each(s.nodes, func(n *node) {
		nc, err := c.at(n.addr, false)
		if err != nil {
			n.err = err
			return
		}
		n.st, err = nc.Sys().SealStatusWithContext(ctx)
		if n.err = scrub(err); n.err == nil && n.st == nil {
			n.err = errors.New("openbao: empty seal status")
		}
	})
	// The configured address may be a load balancer, which stops answering
	// once every node is sealed. It is then no node of its own: those
	// listed tell the state, as long as one answers.
	if s.listed && s.nodes[0].err != nil && !slices.Contains(addrs[1:], c.cfg.Addr) &&
		slices.ContainsFunc(s.nodes, func(n node) bool { return n.err == nil }) {
		s.nodes = s.nodes[1:]
	}
	return s
}

// learnNodes keeps the addresses of the cluster's nodes, which only an open
// node lists. It does nothing without a token, or without the right to read
// HAStatusPath.
func (c *Client) learnNodes(ctx context.Context) {
	c.mu.RLock()
	held := c.token != nil
	c.mu.RUnlock()
	if !held {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, nodeTimeout)
	defer cancel()
	ha, err := c.api.Sys().HAStatusWithContext(ctx)
	if err != nil {
		return
	}
	base, err := url.Parse(c.cfg.Addr)
	if err != nil {
		return
	}
	var nodes []string
	for _, n := range ha.Nodes {
		addr, err := nodeURL(n.APIAddress, base)
		if err != nil {
			// Counted as a node that cannot be checked.
			addr = "invalid:" + n.ClusterAddress
		}
		nodes = append(nodes, addr)
	}
	if len(nodes) == 0 {
		return
	}
	c.mu.Lock()
	c.nodes = nodes
	c.mu.Unlock()
}

// Seal seals every node of OpenBao with the client's token, which needs
// update and sudo on sys/seal: sealing one leaves the others serving. It
// succeeds once all have been sealed for a few seconds; when ctx ends
// before, or nodes do not answer, the error says what is left.
func (c *Client) Seal(ctx context.Context) error {
	c.learnNodes(ctx)
	var since time.Time // no node seen open
	var left error
	for {
		s := c.ask(ctx)
		if ctx.Err() == nil || left == nil {
			left = s.left()
		}
		open := false
		each(s.nodes, func(n *node) {
			if n.err != nil || n.st.Sealed {
				return
			}
			nc, err := c.at(n.addr, true)
			if err == nil {
				err = nc.Sys().SealWithContext(ctx)
			}
			n.err = scrub(err)
		})
		for _, n := range s.nodes {
			if n.st == nil || n.st.Sealed {
				continue
			}
			open = true
			if n.err != nil && !Unreachable(n.err) && ctx.Err() == nil {
				return n.err // refused: asking again would not help
			}
		}
		switch {
		case open:
			since = time.Time{}
		case since.IsZero():
			since = time.Now()
		case time.Since(since) >= sealSettle:
			return left
		}
		select {
		case <-ctx.Done():
			if left == nil && open {
				left = &NodesOpenError{Open: 1}
			}
			return left
		case <-time.After(sealPause):
		}
	}
}

// CanSeal reports whether the client's token may seal OpenBao.
func (c *Client) CanSeal(ctx context.Context) (bool, error) {
	caps, err := capabilities(ctx, c.api, []string{SealPath})
	if err != nil {
		return false, err
	}
	g := caps[SealPath]
	if slices.Contains(g, "deny") {
		return false, nil
	}
	return slices.Contains(g, "root") || (slices.Contains(g, "update") && slices.Contains(g, "sudo")), nil
}

// SealStatus asks every node for its seal state; it needs no token.
func (c *Client) SealStatus(ctx context.Context) (SealStatus, error) {
	s := c.ask(ctx)
	if slices.ContainsFunc(s.nodes, func(n node) bool { return n.err == nil && !n.st.Sealed }) {
		c.learnNodes(ctx)
	}
	return s.status()
}

// Unseal sends one unseal key to every sealed node and returns the state
// after it; it needs no token. The key is never logged, and the error keeps
// only the status (scrub).
func (c *Client) Unseal(ctx context.Context, key string) (SealStatus, error) {
	s := c.ask(ctx)
	if _, err := s.status(); err != nil {
		return SealStatus{}, err
	}
	each(s.nodes, func(n *node) {
		if n.err != nil || !n.st.Sealed {
			return
		}
		nc, err := c.at(n.addr, false)
		if err == nil {
			n.st, err = nc.Sys().UnsealWithContext(ctx, key)
		}
		if n.err = scrub(err); n.err == nil && n.st == nil {
			n.err = errors.New("openbao: empty seal status")
		}
	})
	for _, n := range s.nodes {
		var se *StatusError
		if errors.As(n.err, &se) && se.Code < http.StatusInternalServerError {
			return SealStatus{}, n.err // the key is refused
		}
	}
	return s.status()
}
