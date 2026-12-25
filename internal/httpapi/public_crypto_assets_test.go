package httpapi

import (
	"bytes"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/wongyiuming/FrontierCloud-Gin/internal/config"
)

func TestPublicCryptoRootWorkerHasScopedContentSecurityPolicy(t *testing.T) {
	router, _, _, public := publicFixture(t, false)
	w := request(router, http.MethodGet, "/media-crypto-sw.js", "")
	if w.Code != http.StatusOK {
		t.Fatal("root worker response", w.Code, w.Body.String())
	}
	policy := w.Header().Get("Content-Security-Policy")
	want := "default-src 'none'; script-src 'self'; connect-src 'self' https:; object-src 'none'; base-uri 'none'; frame-src 'none'; frame-ancestors 'none'; form-action 'none'"
	if policy != want {
		t.Fatalf("worker CSP blocks required imports/fetches or relaxes other sources: %q", policy)
	}
	if strings.Contains(policy, "unsafe-") || w.Header().Get("Service-Worker-Allowed") != "/" || !strings.Contains(w.Header().Get("Cache-Control"), "no-store") {
		t.Fatal("root worker security/scope/cache contract", w.Header())
	}
	for _, target := range []string{
		"/api/v1/media/catalog/categories?media_type=music",
		public.assets["js/player.js"],
		public.assets["js/compiled/media-crypto-common.js"],
		public.assets["js/compiled/media-crypto-sw.js"],
	} {
		if target == "" {
			t.Fatal("missing public asset fixture")
		}
		w = request(router, http.MethodGet, target, "")
		if w.Code != http.StatusOK || w.Header().Get("Content-Security-Policy") != restrictiveCSP {
			t.Fatal("worker CSP leaked to ordinary API/asset", target, w.Code, w.Header())
		}
	}
	// ServeContent may emit a conditional response; the worker's policy must
	// remain present when the browser revalidates its registered script.
	w = request(router, http.MethodGet, "/media-crypto-sw.js", "")
	conditional := httptest.NewRequest(http.MethodGet, "/media-crypto-sw.js", nil)
	conditional.Header.Set("If-Modified-Since", w.Header().Get("Last-Modified"))
	revalidated := httptest.NewRecorder()
	router.ServeHTTP(revalidated, conditional)
	if revalidated.Code != http.StatusNotModified || revalidated.Header().Get("Content-Security-Policy") != want {
		t.Fatal("worker revalidation lost its policy", revalidated.Code, revalidated.Header())
	}
}

func TestPublicCryptoRoutesShipCompiledAssets(t *testing.T) {
	router, _, _, public := publicFixture(t, false)
	for _, name := range []string{"media-crypto-common.js", "media-crypto.js", "media-crypto-sw.js"} {
		for _, method := range []string{http.MethodGet, http.MethodHead} {
			if w := request(router, method, "/static/js/"+name, ""); w.Code != http.StatusNotFound {
				t.Fatalf("source module served: %s %s status=%d", method, name, w.Code)
			}
		}
		compiled, err := os.ReadFile(filepath.Join(public.settings.StaticRoot, "js", "compiled", name))
		if err != nil {
			t.Fatal(err)
		}
		w := request(router, http.MethodGet, public.assets["js/compiled/"+name], "")
		if w.Code != http.StatusOK || !bytes.Equal(w.Body.Bytes(), compiled) {
			t.Fatalf("compiled asset bytes changed: %s status=%d", name, w.Code)
		}
		if name == "media-crypto-sw.js" {
			w = request(router, http.MethodGet, "/media-crypto-sw.js", "")
			if w.Code != http.StatusOK || !bytes.Equal(w.Body.Bytes(), compiled) || w.Header().Get("Service-Worker-Allowed") != "/" || !strings.Contains(w.Header().Get("Cache-Control"), "no-store") {
				t.Fatal("root worker did not ship the compiled scoped script", w.Code, w.Header())
			}
		}
	}
	for _, target := range []string{"/api/v1/media", "/api/v1/media/music", "/api/v1/media/music/category?path=music/artist", "/api/v1/media/video/category?path=vido/director", "/api/v1/media/lyrics?track=music/artist/song.mp3"} {
		w := request(router, http.MethodGet, target, "")
		if w.Code != http.StatusOK {
			t.Fatalf("crypto page %s: status=%d", target, w.Code)
		}
		for _, name := range []string{"media-crypto-common.js", "media-crypto.js"} {
			if !strings.Contains(w.Body.String(), public.assets["js/compiled/"+name]) || strings.Contains(w.Body.String(), "/static/js/"+name) {
				t.Fatalf("page %s did not select compiled %s", target, name)
			}
		}
	}
}

func TestSharedLyricsRenderedAssetsAreVersionedAndOrdered(t *testing.T) {
	router, _, _, public := publicFixture(t, false)
	for _, asset := range []string{"css/lyrics-window.css", "js/lyrics-window.js"} {
		raw, err := os.ReadFile(filepath.Join(public.settings.StaticRoot, filepath.FromSlash(asset)))
		if err != nil {
			t.Fatal(err)
		}
		expected := assetURL(asset, raw)
		if public.assets[asset] != expected || !strings.Contains(expected, "?v=") {
			t.Fatal("shared lyric asset did not bind its current bytes", asset, public.assets[asset])
		}
		response := request(router, http.MethodGet, expected, "")
		if response.Code != http.StatusOK || !bytes.Equal(response.Body.Bytes(), raw) {
			t.Fatal("fingerprinted lyric URL did not serve original bytes", asset, response.Code)
		}
	}
	for _, page := range []struct {
		route, parent string
		lyrics        bool
	}{
		{"/api/v1/media/music/category?path=music/artist", "js/player.js", true},
		{"/karaoke/", "js/karaoke.js", true},
		{"/api/v1/media/video/category?path=vido/director", "js/player.js", false},
	} {
		response := request(router, http.MethodGet, page.route, "")
		if response.Code != http.StatusOK {
			t.Fatal(page.route, response.Code)
		}
		content := response.Body.String()
		if page.parent == "js/player.js" && strings.Contains(content, public.assets["js/music-metadata.js"]) {
			t.Fatal("player must not load the category artwork parser", page.route)
		}
		for _, asset := range []string{"css/lyrics-window.css", "js/lyrics-window.js"} {
			quoted := `"` + public.assets[asset] + `"`
			want := 0
			if page.lyrics {
				want = 1
			}
			if strings.Count(content, quoted) != want || strings.Contains(content, `"/static/`+asset+`"`) {
				t.Fatal("page retained a stale or duplicate shared lyric URL", page.route, asset)
			}
		}
		if page.lyrics && strings.Index(content, public.assets[page.parent]) >= strings.Index(content, public.assets["js/lyrics-window.js"]) {
			t.Fatal("shared lyric override loaded before its player", page.route)
		}
		if page.route == "/karaoke/" && (!strings.Contains(content, `src="`+public.assets["js/lyrics-window.js"]+`" defer`) || strings.Index(content, public.assets["js/lyrics-window.js"]) >= strings.Index(content, `"/static/js/karaoke-ui.js"`)) {
			t.Fatal("Karaoke lyric defer/order contract changed")
		}
		if page.route == "/karaoke/" {
			checksum := public.assets["js/upload-sha256.js"]
			if !strings.Contains(content, `src="`+checksum+`" defer`) || strings.Index(content, checksum) >= strings.Index(content, public.assets[page.parent]) {
				t.Fatal("Karaoke requires the fingerprinted checksum module before its uploader")
			}
		}
	}
	category := request(router, http.MethodGet, "/api/v1/media/music", "")
	if category.Code != http.StatusOK || !strings.Contains(category.Body.String(), public.assets["js/music-metadata.js"]) {
		t.Fatal("music category must retain its artwork parser", category.Code)
	}
}

func TestPublicStartupRequiresEachCompiledCryptoModule(t *testing.T) {
	required := []string{"js/player.js", "css/player.css", "js/lyrics.js", "css/lyrics.css", "js/media-browser.js", "js/network-observation.js", "js/player-directory-label.js", "js/audio-continuous-stream.js", "css/karaoke.css", "js/karaoke.js", "js/upload-sha256.js", "js/compiled/media-crypto-common.js", "js/compiled/media-crypto.js", "js/compiled/media-crypto-sw.js", "js/directory-globe.js", "js/music-metadata.js", "css/directory-globe.css", "js/business-navigation.js", "js/lyrics-window.js", "css/lyrics-window.css"}
	required = append(required, "js/player-voice.js")
	for _, missing := range required[10:] {
		t.Run(filepath.Base(missing), func(t *testing.T) {
			staticRoot := t.TempDir()
			for _, name := range required {
				if name == missing {
					continue
				}
				destination := filepath.Join(staticRoot, filepath.FromSlash(name))
				if err := os.MkdirAll(filepath.Dir(destination), 0755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(destination, []byte("fixture"), 0644); err != nil {
					t.Fatal(err)
				}
			}
			_, err := RegisterPublic(New(pass, pass), config.Config{StaticRoot: staticRoot}, nil)
			if !errors.Is(err, os.ErrNotExist) || !strings.Contains(filepath.ToSlash(err.Error()), missing) {
				t.Fatal("startup did not reject missing compiled module", missing, err)
			}
		})
	}
}
