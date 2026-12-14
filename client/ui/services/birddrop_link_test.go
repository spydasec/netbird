//go:build !android && !ios && !freebsd && !js

package services

import (
	"archive/zip"
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/cookiejar"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"testing/fstest"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/netbirdio/netbird/client/proto"
)

type linkDaemon struct {
	proto.UnimplementedDaemonServiceServer
}

func (linkDaemon) Status(_ context.Context, req *proto.StatusRequest) (*proto.StatusResponse, error) {
	// Like the real daemon, the peer list and local address come only on request.
	if !req.GetGetFullPeerStatus() {
		return &proto.StatusResponse{Status: "Connected"}, nil
	}
	return &proto.StatusResponse{FullStatus: &proto.FullStatus{
		LocalPeerState: &proto.LocalPeerState{IP: "127.0.0.1/8", Fqdn: "shab.netbird.cloud"},
		Peers:          []*proto.PeerState{{IP: "127.0.0.1", Fqdn: "nb-phone.netbird.cloud"}},
	}}, nil
}

type linkHarness struct {
	link    *BirdDropLink
	client  *http.Client
	base    string
	dir     string
	desktop *fakeBirdDropDesktop

	mu        sync.Mutex
	announced []BirdDropOffer
	transfers []BirdDropTransfer
}

func newLinkHarness(t *testing.T, share bool) *linkHarness {
	t.Helper()
	h := &linkHarness{dir: t.TempDir(), desktop: &fakeBirdDropDesktop{}}
	web := fstest.MapFS{
		"link.html":        {Data: []byte("<html>link</html>")},
		"assets/link.js":   {Data: []byte("console.log(1)")},
		"assets/sub/x.css": {Data: []byte("a{}")},
	}
	h.link = NewBirdDropLink(startBirdDropDaemon(t, linkDaemon{}), nil, h.desktop, web,
		func(tr BirdDropTransfer) {
			h.mu.Lock()
			h.transfers = append(h.transfers, tr)
			h.mu.Unlock()
		},
		func(o BirdDropOffer) {
			h.mu.Lock()
			h.announced = append(h.announced, o)
			h.mu.Unlock()
		})
	h.link.port = 0
	t.Cleanup(h.link.Stop)

	var st BirdDropLinkState
	var err error
	if share {
		st, err = h.link.StartShare(context.Background())
	} else {
		st, err = h.link.Start(context.Background(), h.dir)
	}
	require.NoError(t, err)
	require.True(t, st.Running)
	h.base = strings.TrimSuffix(st.URL, "/")

	jar, err := cookiejar.New(nil)
	require.NoError(t, err)
	h.client = &http.Client{Jar: jar, Timeout: 5 * time.Second}
	return h
}

func (h *linkHarness) do(t *testing.T, method, path string, body io.Reader) *http.Response {
	t.Helper()
	return h.doWith(t, method, path, body, nil)
}

func (h *linkHarness) doWith(t *testing.T, method, path string, body io.Reader, header map[string]string) *http.Response {
	t.Helper()
	req, err := http.NewRequest(method, h.base+path, body)
	require.NoError(t, err)
	for k, v := range header {
		req.Header.Set(k, v)
	}
	resp, err := h.client.Do(req)
	require.NoError(t, err)
	t.Cleanup(func() { _ = resp.Body.Close() })
	return resp
}

func (h *linkHarness) postJSON(t *testing.T, path string, v any) *http.Response {
	t.Helper()
	b, err := json.Marshal(v)
	require.NoError(t, err)
	return h.doWith(t, http.MethodPost, path, bytes.NewReader(b), map[string]string{"Content-Type": "application/json"})
}

func (h *linkHarness) noPIN(t *testing.T) {
	t.Helper()
	h.link.SetRequirePIN(context.Background(), false)
}

func (h *linkHarness) offer(t *testing.T, name string, size int64, kind string) string {
	t.Helper()
	resp := h.postJSON(t, "/api/offers", map[string]any{"name": name, "size": size, "kind": kind})
	require.Equal(t, http.StatusCreated, resp.StatusCode, "the offer is created")
	var out struct{ ID string }
	require.NoError(t, json.NewDecoder(resp.Body).Decode(&out))
	return out.ID
}

func (h *linkHarness) lastTransfer(t *testing.T) BirdDropTransfer {
	t.Helper()
	h.mu.Lock()
	defer h.mu.Unlock()
	require.NotEmpty(t, h.transfers, "a transfer was reported")
	return h.transfers[len(h.transfers)-1]
}

func (h *linkHarness) files(t *testing.T) []string {
	t.Helper()
	entries, err := os.ReadDir(h.dir)
	require.NoError(t, err)
	var names []string
	for _, e := range entries {
		names = append(names, e.Name())
	}
	return names
}

func (h *linkHarness) lastEvent(t *testing.T, id string) string {
	t.Helper()
	resp := h.do(t, http.MethodGet, "/api/offers/"+id+"/events", nil)
	require.Equal(t, http.StatusOK, resp.StatusCode)
	var last linkOfferStatus
	sc := bufio.NewScanner(resp.Body)
	for sc.Scan() {
		line, ok := strings.CutPrefix(sc.Text(), "data: ")
		if ok {
			require.NoError(t, json.Unmarshal([]byte(line), &last))
		}
	}
	return last.State
}

func TestBirdDropLinkRefusesWrongCodeOrHost(t *testing.T) {
	h := newLinkHarness(t, false)
	host := strings.TrimPrefix(h.base, "http://")
	host, code, _ := strings.Cut(host, "/")

	resp, err := h.client.Get("http://" + host + "/wrongcode/api/info")
	require.NoError(t, err)
	_ = resp.Body.Close()
	assert.Equal(t, http.StatusNotFound, resp.StatusCode, "a wrong code sees nothing")

	req, err := http.NewRequest(http.MethodGet, "http://"+host+"/"+code+"/api/info", nil)
	require.NoError(t, err)
	req.Host = "evil.example:47475"
	resp, err = h.client.Do(req)
	require.NoError(t, err)
	_ = resp.Body.Close()
	assert.Equal(t, http.StatusNotFound, resp.StatusCode, "another Host name is refused")

	resp = h.do(t, http.MethodGet, "/api/info", nil)
	assert.Equal(t, http.StatusOK, resp.StatusCode, "the right code and host work")
	var info linkInfo
	require.NoError(t, json.NewDecoder(resp.Body).Decode(&info))
	assert.Equal(t, "shab", info.Name, "the page names this computer")
	assert.True(t, info.PINRequired, "the PIN is on by default")
	assert.False(t, info.Authorized)
}

func TestBirdDropLinkServesOnlyThePageAndAssets(t *testing.T) {
	h := newLinkHarness(t, false)
	resp := h.do(t, http.MethodGet, "/", nil)
	body, _ := io.ReadAll(resp.Body)
	assert.Equal(t, "<html>link</html>", string(body), "the page is served")

	resp = h.do(t, http.MethodGet, "/assets/link.js", nil)
	assert.Equal(t, http.StatusOK, resp.StatusCode, "assets are served")
	resp = h.do(t, http.MethodGet, "/assets/sub", nil)
	assert.Equal(t, http.StatusNotFound, resp.StatusCode, "folders are not listed")
	resp = h.do(t, http.MethodGet, "/assets/../link.html", nil)
	assert.NotEqual(t, http.StatusOK, resp.StatusCode, "paths cannot leave the assets folder")
}

func TestBirdDropLinkPIN(t *testing.T) {
	h := newLinkHarness(t, false)
	resp := h.postJSON(t, "/api/offers", map[string]any{"name": "a.txt", "size": 1, "kind": "file"})
	assert.Equal(t, http.StatusUnauthorized, resp.StatusCode, "uploads need the PIN first")

	for i := 0; i < birdDropLinkPINTries; i++ {
		resp = h.postJSON(t, "/api/pin", map[string]string{"pin": "wrong"})
		assert.Equal(t, http.StatusForbidden, resp.StatusCode)
	}
	pin := h.link.State(context.Background()).PIN
	resp = h.postJSON(t, "/api/pin", map[string]string{"pin": pin})
	assert.Equal(t, http.StatusLocked, resp.StatusCode, "after too many tries even the right PIN is refused")
	assert.True(t, h.link.State(context.Background()).PINLocked, "the dialog shows the lockout")

	st, err := h.link.NewPIN(context.Background())
	require.NoError(t, err)
	assert.False(t, st.PINLocked, "a new PIN lifts the lockout")
	resp = h.postJSON(t, "/api/pin", map[string]string{"pin": st.PIN})
	assert.Equal(t, http.StatusNoContent, resp.StatusCode)

	resp = h.do(t, http.MethodGet, "/api/info", nil)
	var info linkInfo
	require.NoError(t, json.NewDecoder(resp.Body).Decode(&info))
	assert.True(t, info.Authorized, "the session cookie authorizes the browser")
}

func TestBirdDropLinkUploadWaitsForAccept(t *testing.T) {
	h := newLinkHarness(t, false)
	h.noPIN(t)
	id := h.offer(t, "IMG_4821.HEIC", 5, "file")

	st := h.link.State(context.Background())
	require.Len(t, st.Offers, 1, "the upload waits in the list")
	assert.Equal(t, "nb-phone", st.Offers[0].From, "the sender is named after its peer")
	h.mu.Lock()
	assert.Len(t, h.announced, 1, "the app is told so it can open the pop-up")
	h.mu.Unlock()

	resp := h.do(t, http.MethodPut, "/api/offers/"+id, strings.NewReader("hello"))
	assert.Equal(t, http.StatusConflict, resp.StatusCode, "nothing uploads before accept")
	assert.Empty(t, h.files(t), "and nothing is written")

	require.NoError(t, h.link.Accept(context.Background(), id, h.dir))
	resp = h.do(t, http.MethodPut, "/api/offers/"+id, strings.NewReader("hello"))
	require.Equal(t, http.StatusNoContent, resp.StatusCode)

	data, err := os.ReadFile(filepath.Join(h.dir, "IMG_4821.HEIC"))
	require.NoError(t, err)
	assert.Equal(t, "hello", string(data), "the file arrives under its name")
	assert.Equal(t, []string{"IMG_4821.HEIC"}, h.files(t), "no temporary file is left")

	last := h.lastTransfer(t)
	assert.Equal(t, BirdDropDone, last.State)
	assert.Equal(t, filepath.Join(h.dir, "IMG_4821.HEIC"), last.SavedAs, "Finished can reveal the file")
	assert.Equal(t, "done", h.lastEvent(t, id), "the browser hears it is done")
}

func TestBirdDropLinkReject(t *testing.T) {
	h := newLinkHarness(t, false)
	h.noPIN(t)
	id := h.offer(t, "a.txt", 1, "file")
	require.NoError(t, h.link.Reject(context.Background(), id))
	assert.Equal(t, "rejected", h.lastEvent(t, id), "the browser hears the answer")
	resp := h.do(t, http.MethodPut, "/api/offers/"+id, strings.NewReader("x"))
	assert.Equal(t, http.StatusConflict, resp.StatusCode, "a rejected upload cannot be sent")
	assert.Empty(t, h.link.State(context.Background()).Offers)
}

func TestBirdDropLinkRefusesBadNames(t *testing.T) {
	h := newLinkHarness(t, false)
	h.noPIN(t)
	for _, name := range []string{"../evil", "a/b.txt", `a\b.txt`, "CON.txt", "x:y", "dot.", "", ".."} {
		resp := h.postJSON(t, "/api/offers", map[string]any{"name": name, "size": 1, "kind": "file"})
		assert.Equal(t, http.StatusBadRequest, resp.StatusCode, "name %q is refused", name)
	}
}

func TestBirdDropLinkSizeMustMatch(t *testing.T) {
	h := newLinkHarness(t, false)
	h.noPIN(t)
	for _, body := range []string{"abc", "abcdefgh"} {
		id := h.offer(t, "a.txt", 5, "file")
		require.NoError(t, h.link.Accept(context.Background(), id, h.dir))
		resp := h.do(t, http.MethodPut, "/api/offers/"+id, strings.NewReader(body))
		assert.Equal(t, http.StatusBadRequest, resp.StatusCode, "a %d-byte body for 5 announced bytes fails", len(body))
		assert.Equal(t, BirdDropFailed, h.lastTransfer(t).State)
	}
	assert.Empty(t, h.files(t), "failed uploads leave nothing behind")
}

func TestBirdDropLinkKeepsExistingFiles(t *testing.T) {
	h := newLinkHarness(t, false)
	h.noPIN(t)
	require.NoError(t, os.WriteFile(filepath.Join(h.dir, "a.txt"), []byte("old"), 0o600))
	_, err := h.link.SetAutoAccept(context.Background(), true, h.dir)
	require.NoError(t, err)

	id := h.offer(t, "a.txt", 3, "file")
	h.mu.Lock()
	assert.Empty(t, h.announced, "auto-accepted uploads do not ask")
	h.mu.Unlock()
	resp := h.do(t, http.MethodPut, "/api/offers/"+id, strings.NewReader("new"))
	require.Equal(t, http.StatusNoContent, resp.StatusCode)

	old, _ := os.ReadFile(filepath.Join(h.dir, "a.txt"))
	assert.Equal(t, "old", string(old), "the existing file is untouched")
	got, _ := os.ReadFile(filepath.Join(h.dir, "a (1).txt"))
	assert.Equal(t, "new", string(got), "the upload takes the next free name")
}

func TestBirdDropLinkText(t *testing.T) {
	h := newLinkHarness(t, false)
	h.noPIN(t)
	id := h.offer(t, "", 5, "text")
	require.NoError(t, h.link.Accept(context.Background(), id, ""))
	resp := h.do(t, http.MethodPut, "/api/offers/"+id, strings.NewReader("hello"))
	require.Equal(t, http.StatusNoContent, resp.StatusCode)

	h.desktop.mu.Lock()
	assert.Equal(t, []string{"hello"}, h.desktop.copied, "text goes to the clipboard")
	h.desktop.mu.Unlock()
	last := h.lastTransfer(t)
	assert.Equal(t, "hello", last.ClipboardText, "Finished can copy it again")
	assert.Equal(t, BirdDropKindClipboard, last.Kind)
	assert.Empty(t, h.files(t), "text writes no file")
}

func TestBirdDropLinkLimitsWaitingUploads(t *testing.T) {
	h := newLinkHarness(t, false)
	h.noPIN(t)
	for i := 0; i < birdDropLinkMaxOpen; i++ {
		h.offer(t, "a.txt", 1, "file")
	}
	resp := h.postJSON(t, "/api/offers", map[string]any{"name": "a.txt", "size": 1, "kind": "file"})
	assert.Equal(t, http.StatusTooManyRequests, resp.StatusCode, "a fourth waiting upload is refused")
}

func TestBirdDropLinkStopCancelsWaitingUploads(t *testing.T) {
	h := newLinkHarness(t, false)
	h.noPIN(t)
	waiting := h.offer(t, "a.txt", 1, "file")
	accepted := h.offer(t, "b.txt", 1, "file")
	require.NoError(t, h.link.Accept(context.Background(), accepted, h.dir))

	h.link.Stop()
	h.link.Stop()

	st := h.link.State(context.Background())
	assert.False(t, st.Running)
	assert.Empty(t, st.Offers, "nothing waits after stopping")
	last := h.lastTransfer(t)
	assert.Equal(t, BirdDropCanceled, last.State, "the accepted upload is reported canceled")
	_, err := h.client.Get(h.base + "/api/offers/" + waiting + "/events")
	assert.Error(t, err, "the server is gone")
}

func TestBirdDropLinkShareFile(t *testing.T) {
	h := newLinkHarness(t, true)
	h.noPIN(t)
	resp := h.do(t, http.MethodGet, "/api/share", nil)
	assert.Equal(t, http.StatusNotFound, resp.StatusCode, "nothing is shared yet")

	file := filepath.Join(t.TempDir(), "contract-final.pdf")
	require.NoError(t, os.WriteFile(file, []byte("%PDF"), 0o600))
	_, err := h.link.Share(context.Background(), file)
	require.NoError(t, err)

	resp = h.do(t, http.MethodGet, "/api/share", nil)
	require.Equal(t, http.StatusOK, resp.StatusCode)
	body, _ := io.ReadAll(resp.Body)
	assert.Equal(t, "%PDF", string(body))
	assert.Contains(t, resp.Header.Get("Content-Disposition"), "contract-final.pdf")
	assert.Equal(t, 1, h.link.State(context.Background()).Downloads, "the download is counted")

	resp = h.postJSON(t, "/api/offers", map[string]any{"name": "a.txt", "size": 1, "kind": "file"})
	assert.Equal(t, http.StatusConflict, resp.StatusCode, "a share link takes no uploads")
}

func TestBirdDropLinkShareFolderAsZip(t *testing.T) {
	h := newLinkHarness(t, true)
	h.noPIN(t)
	dir := filepath.Join(t.TempDir(), "photos")
	require.NoError(t, os.MkdirAll(filepath.Join(dir, "sub"), 0o700))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "a.jpg"), []byte("A"), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "sub", "b.jpg"), []byte("BB"), 0o600))
	_, err := h.link.Share(context.Background(), dir)
	require.NoError(t, err)

	resp := h.do(t, http.MethodGet, "/api/share", nil)
	require.Equal(t, http.StatusOK, resp.StatusCode)
	data, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	require.NoError(t, err)
	var names []string
	for _, f := range zr.File {
		names = append(names, f.Name)
	}
	assert.ElementsMatch(t, []string{"photos/a.jpg", "photos/sub/b.jpg"}, names, "the folder arrives as a zip")
}

func TestBirdDropLinkShareTextNeedsPIN(t *testing.T) {
	h := newLinkHarness(t, true)
	_, err := h.link.ShareText(context.Background(), "wifi password")
	require.NoError(t, err)

	resp := h.do(t, http.MethodGet, "/api/info", nil)
	var info linkInfo
	require.NoError(t, json.NewDecoder(resp.Body).Decode(&info))
	assert.Empty(t, info.ShareText, "shared text stays hidden until the PIN is entered")

	resp = h.postJSON(t, "/api/pin", map[string]string{"pin": h.link.State(context.Background()).PIN})
	require.Equal(t, http.StatusNoContent, resp.StatusCode)
	resp = h.do(t, http.MethodGet, "/api/info", nil)
	require.NoError(t, json.NewDecoder(resp.Body).Decode(&info))
	assert.Equal(t, "wifi password", info.ShareText)
}

func TestValidLinkName(t *testing.T) {
	for _, ok := range []string{"IMG_4821.HEIC", "report 2026.pdf", "naïve.txt", "two  spaces.txt", "COM10.txt"} {
		assert.NoError(t, validLinkName(ok), "%q is allowed", ok)
	}
	for _, bad := range []string{"", ".", "..", "a/b", `a\b`, "a:b", "nul", "Com1.log", "trail.", "trail ", "tab\tname", strings.Repeat("a", 256),
		".hidden", " lead", "invoice\u202Efdp.exe", "zero\u200Bwidth", "nb\u00A0space",
		"photo.jpg   .exe", "CONIN$", "conout$.txt", "COM\u00B9.txt", "LPT0", "Desktop.ini", "autorun.inf"} {
		assert.Error(t, validLinkName(bad), "%q is refused", bad)
	}
}
