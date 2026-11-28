// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package logs

import (
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	"mmp/common/payload"
)

// EventLog reads the Windows Event Log through wevtapi.dll (LLD Client 8.3): one XPath query per channel with the
// channel's rules OR'ed and EventRecordID above the stored one (the channel's cursor; the bookmark of 8.3 kept as the
// record ID, N286), messages formatted with the publisher's metadata. The executor runs as SYSTEM and can read the
// Security channel.
type EventLog struct{}

var (
	wevtapi               = windows.NewLazySystemDLL("wevtapi.dll")
	procEvtQuery          = wevtapi.NewProc("EvtQuery")
	procEvtNext           = wevtapi.NewProc("EvtNext")
	procEvtRender         = wevtapi.NewProc("EvtRender")
	procEvtClose          = wevtapi.NewProc("EvtClose")
	procEvtOpenPublisher  = wevtapi.NewProc("EvtOpenPublisherMetadata")
	procEvtFormatMessage  = wevtapi.NewProc("EvtFormatMessage")
	errNoMoreItems        = windows.Errno(259)
	errInsufficientBuffer = windows.Errno(122)
)

const (
	evtQueryChannelPath      = 0x1
	evtQueryForwardDirection = 0x100
	evtQueryReverseDirection = 0x200
	evtRenderEventXML        = 1
	evtFormatMessageEvent    = 1
)

func evtClose(h uintptr) {
	if h != 0 {
		procEvtClose.Call(h)
	}
}

func query(channel, xpath string, reverse bool) (uintptr, error) {
	c, err := windows.UTF16PtrFromString(channel)
	if err != nil {
		return 0, err
	}
	q, err := windows.UTF16PtrFromString(xpath)
	if err != nil {
		return 0, err
	}
	flags := uintptr(evtQueryChannelPath | evtQueryForwardDirection)
	if reverse {
		flags = evtQueryChannelPath | evtQueryReverseDirection
	}
	h, _, e := procEvtQuery.Call(0, uintptr(unsafe.Pointer(c)), uintptr(unsafe.Pointer(q)), flags)
	if h == 0 {
		return 0, fmt.Errorf("EvtQuery %s: %v", channel, e)
	}
	return h, nil
}

// next returns up to n event handles (nil at the end).
func next(rs uintptr, n int) ([]uintptr, error) {
	hs := make([]uintptr, n)
	var got uint32
	r, _, e := procEvtNext.Call(rs, uintptr(n), uintptr(unsafe.Pointer(&hs[0])), 1000, 0, uintptr(unsafe.Pointer(&got)))
	if r == 0 {
		if errors.Is(e, errNoMoreItems) {
			return nil, nil
		}
		return nil, fmt.Errorf("EvtNext: %v", e)
	}
	return hs[:got], nil
}

func renderXML(ev uintptr) (string, error) {
	var used, props uint32
	buf := make([]uint16, 4096)
	for {
		r, _, e := procEvtRender.Call(0, ev, evtRenderEventXML, uintptr(len(buf)*2), uintptr(unsafe.Pointer(&buf[0])),
			uintptr(unsafe.Pointer(&used)), uintptr(unsafe.Pointer(&props)))
		if r != 0 {
			return windows.UTF16ToString(buf[:used/2]), nil
		}
		if !errors.Is(e, errInsufficientBuffer) || int(used/2) <= len(buf) {
			return "", fmt.Errorf("EvtRender: %v", e)
		}
		buf = make([]uint16, used/2+1)
	}
}

type publishers map[string]uintptr

func (p publishers) handle(name string) uintptr {
	if h, ok := p[name]; ok {
		return h
	}
	n, err := windows.UTF16PtrFromString(name)
	var h uintptr
	if err == nil {
		h, _, _ = procEvtOpenPublisher.Call(0, uintptr(unsafe.Pointer(n)), 0, 0, 0)
	}
	p[name] = h
	return h
}

func (p publishers) close() {
	for _, h := range p {
		evtClose(h)
	}
}

// message formats the event's message with its publisher's metadata; "" when it can't.
func message(pub, ev uintptr) string {
	if pub == 0 {
		return ""
	}
	var used uint32
	buf := make([]uint16, 2048)
	for i := 0; i < 3; i++ {
		r, _, e := procEvtFormatMessage.Call(pub, ev, 0, 0, 0, evtFormatMessageEvent, uintptr(len(buf)), uintptr(unsafe.Pointer(&buf[0])),
			uintptr(unsafe.Pointer(&used)))
		if r != 0 {
			return strings.TrimSpace(windows.UTF16ToString(buf[:used]))
		}
		if !errors.Is(e, errInsufficientBuffer) || int(used) <= len(buf) {
			return ""
		}
		buf = make([]uint16, used+1)
	}
	return ""
}

type evtXML struct {
	System struct {
		Provider struct {
			Name string `xml:"Name,attr"`
		} `xml:"Provider"`
		EventID     string `xml:"EventID"`
		Level       int64  `xml:"Level"`
		TimeCreated struct {
			SystemTime string `xml:"SystemTime,attr"`
		} `xml:"TimeCreated"`
		EventRecordID int64  `xml:"EventRecordID"`
		Channel       string `xml:"Channel"`
		Computer      string `xml:"Computer"`
	} `xml:"System"`
	EventData struct {
		Data []struct {
			Name  string `xml:"Name,attr"`
			Value string `xml:",chardata"`
		} `xml:"Data"`
	} `xml:"EventData"`
}

// newestRecord is the channel's newest EventRecordID (0 for an empty channel).
func newestRecord(channel string) (int64, error) {
	rs, err := query(channel, "*", true)
	if err != nil {
		return 0, err
	}
	defer evtClose(rs)
	hs, err := next(rs, 1)
	if err != nil || len(hs) == 0 {
		return 0, err
	}
	defer evtClose(hs[0])
	x, err := renderXML(hs[0])
	if err != nil {
		return 0, err
	}
	var ev evtXML
	if err := xml.Unmarshal([]byte(x), &ev); err != nil {
		return 0, err
	}
	return ev.System.EventRecordID, nil
}

// Read implements Reader; the sources are "eventlog:<channel>".
func (EventLog) Read(ctx context.Context, f *payload.LogFilters, cursors map[string]string, max int) ([]Raw, map[string]string, error) {
	nextC := map[string]string{}
	for k, v := range cursors {
		nextC[k] = v
	}
	if f.Windows == nil {
		return nil, nextC, nil
	}
	byChannel := map[string][]payload.EventlogRule{}
	var order []string
	for _, r := range f.Windows.Eventlog {
		if _, ok := byChannel[r.Channel]; !ok {
			order = append(order, r.Channel)
		}
		byChannel[r.Channel] = append(byChannel[r.Channel], r)
	}
	pubs := publishers{}
	defer pubs.close()
	var out []Raw
	var errs []string
	for _, ch := range order {
		if ctx.Err() != nil || len(out) >= max {
			break
		}
		src := "eventlog:" + ch
		after, err := strconv.ParseInt(cursors[src], 10, 64)
		if cursors[src] == "" || err != nil {
			n, err := newestRecord(ch)
			if err != nil {
				errs = append(errs, err.Error())
				continue
			}
			nextC[src] = strconv.FormatInt(n, 10)
			continue
		}
		rs, err := query(ch, EventXPath(byChannel[ch], after), false)
		if err != nil {
			errs = append(errs, err.Error())
			continue
		}
		got := 0
		for len(out) < max {
			hs, err := next(rs, min(64, max-len(out)))
			if err != nil {
				errs = append(errs, err.Error())
				break
			}
			if len(hs) == 0 {
				break
			}
			got += len(hs)
			for _, h := range hs {
				x, err := renderXML(h)
				var ev evtXML
				if err == nil {
					err = xml.Unmarshal([]byte(x), &ev)
				}
				if err != nil {
					evtClose(h)
					continue
				}
				msg := message(pubs.handle(ev.System.Provider.Name), h)
				evtClose(h)
				if msg == "" {
					var parts []string
					for _, d := range ev.EventData.Data {
						if d.Name != "" {
							parts = append(parts, d.Name+"="+d.Value)
						} else if d.Value != "" {
							parts = append(parts, d.Value)
						}
					}
					msg = strings.Join(parts, " ")
				}
				ts := int64(0)
				if t, err := time.Parse(time.RFC3339Nano, ev.System.TimeCreated.SystemTime); err == nil {
					ts = t.Unix()
				}
				out = append(out, Raw{TS: ts, Source: src, Native: "eventlog", Level: ev.System.Level, Message: msg,
					Fields: map[string]string{"provider": ev.System.Provider.Name, "event_id": ev.System.EventID,
						"record_id": strconv.FormatInt(ev.System.EventRecordID, 10)}})
				if ev.System.EventRecordID > after {
					after = ev.System.EventRecordID
					nextC[src] = strconv.FormatInt(after, 10)
				}
			}
		}
		evtClose(rs)
		if got == 0 { // a cleared channel starts its record IDs again: follow it
			if n, err := newestRecord(ch); err == nil && n < after {
				nextC[src] = strconv.FormatInt(n, 10)
			}
		}
	}
	if len(errs) > 0 && len(out) == 0 {
		return nil, nextC, errors.New("eventlog: " + strings.Join(errs, "; "))
	}
	return out, nextC, nil
}
