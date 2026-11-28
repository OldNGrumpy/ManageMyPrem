// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

//go:build windows || (linux && pcsc)

package openpgpcard

import (
	"errors"
	"fmt"
	"strings"

	"github.com/ebfe/scard" // BSD-2-Clause
)

// PCSC opens OpenPGP cards over PC/SC (Windows: winscard.dll; Linux: pcsclite with -tags pcsc and cgo).
type PCSC struct{}

type pcscTransport struct {
	ctx    *scard.Context
	card   *scard.Card
	reader string
}

// resetErr marks a card reset or removal as ErrCardReset (N361).
func resetErr(err error) error {
	if errors.Is(err, scard.ErrResetCard) || errors.Is(err, scard.ErrRemovedCard) {
		return fmt.Errorf("%w (%v)", ErrCardReset, err)
	}
	return err
}

func (t *pcscTransport) Transmit(apdu []byte) ([]byte, error) {
	r, err := t.card.Transmit(apdu)
	return r, resetErr(err)
}

func (t *pcscTransport) Begin() error { return resetErr(t.card.BeginTransaction()) }
func (t *pcscTransport) End() error   { return t.card.EndTransaction(scard.LeaveCard) }

// Reconnect takes the reset (or reinserted) card again; the caller selects the application and reads its state.
func (t *pcscTransport) Reconnect() error {
	err := t.card.Reconnect(scard.ShareShared, scard.ProtocolAny, scard.LeaveCard)
	if err == nil {
		return nil
	}
	// Removed and put back: connect from scratch.
	t.card.Disconnect(scard.LeaveCard)
	card, cerr := t.ctx.Connect(t.reader, scard.ShareShared, scard.ProtocolAny)
	if cerr != nil {
		return fmt.Errorf("%v; connect: %w", err, cerr)
	}
	t.card = card
	return nil
}

func (t *pcscTransport) Close() error {
	t.card.Disconnect(scard.LeaveCard)
	return t.ctx.Release()
}

// Open opens the card whose OpenPGP serial is serial (8 hex digits), or the only OpenPGP card present when serial
// is "". Readers without an OpenPGP application are skipped; with several cards present the serial must be given.
func (PCSC) Open(serial string) (*Card, error) {
	ctx, err := scard.EstablishContext()
	if err != nil {
		return nil, fmt.Errorf("openpgp card: PC/SC: %w", err)
	}
	readers, err := ctx.ListReaders()
	ctx.Release()
	if err != nil || len(readers) == 0 {
		return nil, errors.New("openpgp card: no smart card reader or card found (plugged in? on Linux: pcscd running?)")
	}
	var cards []*Card
	var names []string
	for _, r := range readers {
		c, err := openReader(r)
		if err != nil {
			continue
		}
		cards = append(cards, c)
		names = append(names, c.Info.Serial+" ("+r+")")
	}
	var pick *Card
	switch {
	case len(cards) == 0:
		return nil, errors.New("openpgp card: no card with an OpenPGP application found")
	case serial != "":
		for _, c := range cards {
			if strings.EqualFold(c.Info.Serial, serial) {
				pick = c
			}
		}
		if pick == nil {
			err = fmt.Errorf("openpgp card: no OpenPGP card with serial %s (found: %s)", serial, strings.Join(names, ", "))
		}
	case len(cards) == 1:
		pick = cards[0]
	default:
		err = fmt.Errorf("openpgp card: several OpenPGP cards (%s): choose one with --serial or openpgp@SERIAL", strings.Join(names, ", "))
	}
	for _, c := range cards {
		if c != pick {
			c.Close()
		}
	}
	return pick, err
}

// openReader connects to the card in reader r (shared) and selects the OpenPGP application. No transaction is held
// between Card methods (N361): each method is one short transaction, so no other program interleaves commands
// between VERIFY and the signature, and none sits idle while a person types.
func openReader(r string) (*Card, error) {
	ctx, err := scard.EstablishContext()
	if err != nil {
		return nil, err
	}
	card, err := ctx.Connect(r, scard.ShareShared, scard.ProtocolAny)
	if err != nil {
		ctx.Release()
		return nil, err
	}
	t := &pcscTransport{ctx: ctx, card: card, reader: r}
	c, err := Open(t)
	if err != nil {
		t.Close()
		return nil, err
	}
	return c, nil
}
