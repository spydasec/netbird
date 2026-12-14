//go:build !android && !ios && !freebsd && !js

package services

import (
	"archive/zip"
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/netbirdio/netbird/client/proto"
)

func (h *linkHarness) zipNames(t *testing.T) []string {
	t.Helper()
	resp := h.do(t, http.MethodGet, "/api/share", nil)
	require.Equal(t, http.StatusOK, resp.StatusCode)
	b, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	zr, err := zip.NewReader(bytes.NewReader(b), int64(len(b)))
	require.NoError(t, err)
	var names []string
	for _, f := range zr.File {
		names = append(names, f.Name)
	}
	return names
}

func (h *linkHarness) autoAccept(t *testing.T) {
	t.Helper()
	_, err := h.link.SetAutoAccept(context.Background(), true, h.dir)
	require.NoError(t, err)
}

func TestBirdDropLinkShareIgnoresSwappedPath(t *testing.T) {
	base := t.TempDir()
	secret := filepath.Join(base, "secret")
	require.NoError(t, os.Mkdir(secret, 0o700))
	require.NoError(t, os.WriteFile(filepath.Join(secret, "id_rsa"), []byte("SECRET"), 0o600))

	t.Run("file", func(t *testing.T) {
		h := newLinkHarness(t, true)
		h.noPIN(t)
		p := filepath.Join(base, "f.txt")
		require.NoError(t, os.WriteFile(p, []byte("ok"), 0o644))
		_, err := h.link.Share(context.Background(), p)
		require.NoError(t, err)

		require.NoError(t, os.Remove(p))
		require.NoError(t, os.Symlink(filepath.Join(secret, "id_rsa"), p))

		resp := h.do(t, http.MethodGet, "/api/share", nil)
		body, err := io.ReadAll(resp.Body)
		require.NoError(t, err)
		assert.Equal(t, "ok", string(body), "the file shared is served, not the symlink target")
	})

	t.Run("folder", func(t *testing.T) {
		h := newLinkHarness(t, true)
		h.noPIN(t)
		shared := filepath.Join(base, "shared")
		require.NoError(t, os.Mkdir(shared, 0o755))
		require.NoError(t, os.WriteFile(filepath.Join(shared, "ok.txt"), []byte("ok"), 0o644))
		require.NoError(t, os.Symlink(filepath.Join(secret, "id_rsa"), filepath.Join(shared, "out")))
		_, err := h.link.Share(context.Background(), shared)
		require.NoError(t, err)

		require.NoError(t, os.Rename(shared, shared+".old"))
		require.NoError(t, os.Symlink(secret, shared))

		assert.Equal(t, []string{"shared/ok.txt"}, h.zipNames(t),
			"the folder shared is served, and symlinks inside it are skipped")
	})
}

func TestBirdDropLinkShareHidesLocalPath(t *testing.T) {
	h := newLinkHarness(t, true)
	h.noPIN(t)
	p := filepath.Join(t.TempDir(), "f.txt")
	require.NoError(t, os.WriteFile(p, []byte("ok"), 0o644))
	_, err := h.link.Share(context.Background(), p)
	require.NoError(t, err)

	resp := h.do(t, http.MethodGet, "/api/info", nil)
	body, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	assert.Contains(t, string(body), `"name":"f.txt"`, "the browser gets the name")
	assert.NotContains(t, string(body), filepath.Dir(p), "the browser does not get the local path")
}

func TestBirdDropLinkAutoAcceptLimitsOpenUploads(t *testing.T) {
	h := newLinkHarness(t, false)
	h.noPIN(t)
	h.autoAccept(t)
	for range birdDropLinkMaxOpen {
		h.offer(t, "a.txt", 1, "file")
	}
	resp := h.postJSON(t, "/api/offers", map[string]any{"name": "b.txt", "size": 1, "kind": "file"})
	assert.Equal(t, http.StatusTooManyRequests, resp.StatusCode,
		"accepted uploads count toward the limit, so auto-accept cannot run unbounded uploads")
}

func TestBirdDropLinkAcceptedUploadExpires(t *testing.T) {
	h := newLinkHarness(t, false)
	h.noPIN(t)
	h.link.startWait = 50 * time.Millisecond
	h.autoAccept(t)
	id := h.offer(t, "a.txt", 1, "file")

	assert.Eventually(t, func() bool { return h.lastTransfer(t).State == BirdDropFailed },
		2*time.Second, 10*time.Millisecond, "an accepted upload that never starts is dropped")
	resp := h.do(t, http.MethodPut, "/api/offers/"+id, strings.NewReader("x"))
	assert.Equal(t, http.StatusConflict, resp.StatusCode, "the dropped upload cannot start later")
}

func TestBirdDropLinkRefusesTooLargeOrWithoutSpace(t *testing.T) {
	h := newLinkHarness(t, false)
	h.noPIN(t)
	resp := h.postJSON(t, "/api/offers", map[string]any{"name": "a.bin", "size": int64(birdDropLinkMaxSize) + 1, "kind": "file"})
	assert.Equal(t, http.StatusBadRequest, resp.StatusCode, "an upload over the size limit is refused")

	h.link.free = func(string) (uint64, bool) { return 10, true }
	id := h.offer(t, "a.bin", 11, "file")
	assert.ErrorIs(t, h.link.Accept(context.Background(), id, h.dir), errBirdDropLinkNoSpace,
		"an upload larger than the free space cannot be accepted")

	h.autoAccept(t)
	h.offer(t, "b.bin", 11, "file")
	st := h.link.State(context.Background())
	assert.Len(t, st.Offers, 2, "with auto-accept on, an upload that does not fit still asks")
}

func TestBirdDropLinkTextNeverAutoAccepted(t *testing.T) {
	h := newLinkHarness(t, false)
	h.noPIN(t)
	h.autoAccept(t)
	h.offer(t, "", 5, "text")

	st := h.link.State(context.Background())
	require.Len(t, st.Offers, 1, "the text waits for an answer")
	assert.Equal(t, BirdDropKindClipboard, st.Offers[0].Kind)
	h.mu.Lock()
	assert.Len(t, h.announced, 1, "the text offer was announced")
	h.mu.Unlock()
	assert.Empty(t, h.desktop.copied, "the clipboard is untouched")
}

func TestBirdDropLinkStopDuringUploadKeepsNothing(t *testing.T) {
	h := newLinkHarness(t, false)
	h.noPIN(t)
	h.autoAccept(t)
	id := h.offer(t, "a.txt", 3, "file")

	pr, pw := io.Pipe()
	req, err := http.NewRequest(http.MethodPut, h.base+"/api/offers/"+id, pr)
	require.NoError(t, err)
	req.ContentLength = 3
	done := make(chan struct{})
	go func() {
		defer close(done)
		if resp, err := http.DefaultClient.Do(req); err == nil {
			_ = resp.Body.Close()
		}
	}()
	_, err = pw.Write([]byte("ab"))
	require.NoError(t, err)
	require.Eventually(t, func() bool {
		h.link.mu.Lock()
		defer h.link.mu.Unlock()
		return h.link.active == 1
	}, 2*time.Second, 5*time.Millisecond)

	stopped := make(chan struct{})
	go func() { h.link.Stop(); close(stopped) }()
	time.Sleep(100 * time.Millisecond)
	_, _ = pw.Write([]byte("c"))
	_ = pw.Close()
	<-stopped
	<-done

	assert.NotContains(t, h.files(t), "a.txt", "the canceled upload is not kept")
	h.mu.Lock()
	defer h.mu.Unlock()
	for _, tr := range h.transfers {
		assert.NotEqual(t, BirdDropDone, tr.State, "the canceled upload is never reported done")
	}
}

func TestBirdDropLinkForgetsFinishedOffers(t *testing.T) {
	h := newLinkHarness(t, false)
	h.noPIN(t)
	h.link.keepDone = 20 * time.Millisecond
	id := h.offer(t, "a.txt", 1, "file")
	resp := h.do(t, http.MethodDelete, "/api/offers/"+id, nil)
	require.Equal(t, http.StatusNoContent, resp.StatusCode)

	assert.Eventually(t, func() bool {
		h.link.mu.Lock()
		defer h.link.mu.Unlock()
		return len(h.link.offers) == 0
	}, 2*time.Second, 10*time.Millisecond, "a finished offer is forgotten")
}

func TestBirdDropLinkLimitsOfferRate(t *testing.T) {
	h := newLinkHarness(t, false)
	h.noPIN(t)
	for range birdDropLinkOfferRate {
		id := h.offer(t, "a.txt", 1, "file")
		h.do(t, http.MethodDelete, "/api/offers/"+id, nil)
	}
	resp := h.postJSON(t, "/api/offers", map[string]any{"name": "a.txt", "size": 1, "kind": "file"})
	assert.Equal(t, http.StatusTooManyRequests, resp.StatusCode, "offers beyond the rate are refused")
	h.mu.Lock()
	assert.Len(t, h.announced, birdDropLinkOfferRate, "refused offers open no window")
	h.mu.Unlock()
}

func TestBirdDropLinkRefusesCrossSiteRequests(t *testing.T) {
	h := newLinkHarness(t, false)
	h.noPIN(t)
	body := `{"name":"a.txt","size":1,"kind":"file"}`
	cases := map[string]map[string]string{
		"plain text body":  {"Content-Type": "text/plain"},
		"foreign origin":   {"Content-Type": "application/json", "Origin": "https://evil.example"},
		"cross-site fetch": {"Content-Type": "application/json", "Sec-Fetch-Site": "cross-site"},
	}
	for name, header := range cases {
		resp := h.doWith(t, http.MethodPost, "/api/offers", strings.NewReader(body), header)
		assert.GreaterOrEqual(t, resp.StatusCode, 400, "%s is refused", name)
	}
	h.mu.Lock()
	assert.Empty(t, h.announced, "no offer was made")
	h.mu.Unlock()

	u, err := url.Parse(h.base)
	require.NoError(t, err)
	same := map[string]string{"Content-Type": "application/json", "Origin": "http://" + u.Host, "Sec-Fetch-Site": "same-origin"}
	resp := h.doWith(t, http.MethodPost, "/api/offers", strings.NewReader(body), same)
	assert.Equal(t, http.StatusCreated, resp.StatusCode, "the link page itself still works")
}

func TestBirdDropLinkUploadErrorHidesLocalPath(t *testing.T) {
	h := newLinkHarness(t, false)
	h.noPIN(t)
	h.autoAccept(t)
	id := h.offer(t, "a.txt", 1, "file")
	require.NoError(t, os.RemoveAll(h.dir))

	resp := h.do(t, http.MethodPut, "/api/offers/"+id, strings.NewReader("x"))
	body, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	assert.Equal(t, http.StatusBadRequest, resp.StatusCode)
	assert.NotContains(t, string(body), h.dir, "the browser does not learn the save folder")
	assert.Contains(t, h.lastTransfer(t).Message, h.dir, "the desktop still gets the detail")
}

func TestBirdDropLinkOffersBelongToTheirSession(t *testing.T) {
	h := newLinkHarness(t, false)
	pin := h.link.State(context.Background()).PIN
	login := func() *http.Client {
		jar, err := cookiejar.New(nil)
		require.NoError(t, err)
		c := &http.Client{Jar: jar, Timeout: 5 * time.Second}
		req, err := http.NewRequest(http.MethodPost, h.base+"/api/pin", strings.NewReader(`{"pin":"`+pin+`"}`))
		require.NoError(t, err)
		req.Header.Set("Content-Type", "application/json")
		resp, err := c.Do(req)
		require.NoError(t, err)
		_ = resp.Body.Close()
		require.Equal(t, http.StatusNoContent, resp.StatusCode)
		return c
	}
	h.client = login()
	id := h.offer(t, "a.txt", 1, "file")

	other := login()
	for _, m := range []string{http.MethodDelete, http.MethodPut} {
		req, err := http.NewRequest(m, h.base+"/api/offers/"+id, strings.NewReader("x"))
		require.NoError(t, err)
		resp, err := other.Do(req)
		require.NoError(t, err)
		_ = resp.Body.Close()
		assert.Equal(t, http.StatusNotFound, resp.StatusCode, "another session cannot %s the offer", m)
	}
	assert.Len(t, h.link.State(context.Background()).Offers, 1, "the offer is still waiting")
}

func TestBirdDropLinkOnlyAdmitsTheOverlay(t *testing.T) {
	l := &BirdDropLink{overlay: []netip.Prefix{netip.MustParsePrefix("100.64.0.0/10")}}
	assert.True(t, l.onOverlayLocked(netip.MustParseAddr("100.78.1.2")), "a peer is admitted")
	assert.False(t, l.onOverlayLocked(netip.MustParseAddr("192.168.1.20")), "a LAN device is refused")

	_, ok := parseOverlayPrefix("100.78.1.2")
	assert.False(t, ok, "an address without its network cannot bound the senders")
	_, ok = parseOverlayPrefix("0.0.0.0/0")
	assert.False(t, ok, "an unspecified address is refused")
}

func TestBirdDropLinkStopsWhenBlockedByAdmin(t *testing.T) {
	h := newLinkHarness(t, false)
	b := NewBirdDrop(nil, nil, nil, nil)
	LinkBirdDropBlocking(b, h.link)

	b.applySnapshot(&proto.BirddropWatchEvent{BlockedByAdmin: true}, false)
	assert.False(t, h.link.State(context.Background()).Running, "blocking stops the link")

	_, err := h.link.Start(context.Background(), h.dir)
	assert.ErrorIs(t, err, errBirdDropLinkBlocked, "the link cannot start while blocked")
}

func TestCopyToNewNeverReplaces(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "part"), []byte("new"), 0o644))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "a.txt"), []byte("old"), 0o644))
	root, err := os.OpenRoot(dir)
	require.NoError(t, err)
	defer root.Close()

	assert.ErrorIs(t, copyToNew(root, "part", "a.txt"), os.ErrExist, "an existing file is not replaced")
	got, err := os.ReadFile(filepath.Join(dir, "a.txt"))
	require.NoError(t, err)
	assert.Equal(t, "old", string(got))

	require.NoError(t, copyToNew(root, "part", "b.txt"))
	got, err = os.ReadFile(filepath.Join(dir, "b.txt"))
	require.NoError(t, err)
	assert.Equal(t, "new", string(got))
}
