package main

import (
	"context"
	"fmt"
	"math"
	"slices"
	"sync"
	"time"

	"github.com/chromedp/cdproto/cdp"
	"github.com/chromedp/cdproto/emulation"
	"github.com/chromedp/cdproto/fetch"
	"github.com/chromedp/cdproto/network"
	"github.com/chromedp/cdproto/page"
	"github.com/chromedp/chromedp"
)

// options are one capture's bounds.
type options struct {
	url       string
	allow     allowList
	width     int
	height    int
	fullPage  bool
	wait      time.Duration
	userAgent string
}

// capture loads the page in the browser of ctx, letting through only the
// requests the allow-list allows, and returns a PNG of it and the hosts it
// refused requests to. A full-page capture is cut at maxHeight.
func capture(ctx context.Context, o options) ([]byte, []string, error) {
	var mu sync.Mutex
	refused := map[string]bool{}
	paused := chromedp.Events(ctx, fetch.RequestPaused)
	go func() {
		for ev, err := range paused {
			if err != nil {
				return
			}
			if o.allow.allows(ev.Request.URL) {
				_, _ = chromedp.Call(ctx, fetch.ContinueRequest, fetch.ContinueRequestParams{RequestID: ev.RequestID})
				continue
			}
			mu.Lock()
			refused[hostOf(ev.Request.URL)] = true
			mu.Unlock()
			_, _ = chromedp.Call(ctx, fetch.FailRequest, fetch.FailRequestParams{RequestID: ev.RequestID, ErrorReason: network.ErrorReasonBlockedByClient})
		}
	}()
	blocked := func() []string {
		mu.Lock()
		defer mu.Unlock()
		out := make([]string, 0, len(refused))
		for h := range refused {
			out = append(out, h)
		}
		slices.Sort(out)
		return out
	}

	if _, err := chromedp.Call(ctx, fetch.Enable, fetch.EnableParams{}); err != nil {
		return nil, blocked(), fmt.Errorf("intercept requests: %w", err)
	}
	if _, err := chromedp.Call(ctx, emulation.SetDeviceMetricsOverride, emulation.SetDeviceMetricsOverrideParams{
		Width: int64(o.width), Height: int64(o.height), DeviceScaleFactor: 1,
	}); err != nil {
		return nil, blocked(), fmt.Errorf("size the page: %w", err)
	}
	if err := chromedp.Do(ctx, chromedp.Navigate(o.url), chromedp.Sleep(o.wait)); err != nil {
		return nil, blocked(), fmt.Errorf("load %s: %w", o.url, err)
	}
	params := page.CaptureScreenshotParams{Format: page.CaptureScreenshotFormatPng}
	if o.fullPage {
		metrics, err := chromedp.Call(ctx, page.GetLayoutMetrics, cdp.Empty{})
		if err != nil {
			return nil, blocked(), fmt.Errorf("measure the page: %w", err)
		}
		h := float64(o.height)
		if metrics.CSSContentSize != nil {
			h = math.Min(math.Ceil(metrics.CSSContentSize.Height), maxHeight)
		}
		beyond := true
		params.CaptureBeyondViewport = &beyond
		params.Clip = &page.Viewport{Width: float64(o.width), Height: math.Max(h, 1), Scale: 1}
	}
	shot, err := chromedp.Call(ctx, page.CaptureScreenshot, params)
	if err != nil {
		return nil, blocked(), fmt.Errorf("capture: %w", err)
	}
	return shot.Data, blocked(), nil
}
