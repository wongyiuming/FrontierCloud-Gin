package httpapi

import (
	"bytes"
	"errors"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/wongyiuming/FrontierCloud-Gin/internal/mediacrypto"
)

func TestMediaCryptoStartupRejectsWrongPremasterAndStorageLoadsNoKey(t *testing.T) {
	publicRouter, db, dir, public := publicFixture(t, false)
	keyPath := filepath.Join(dir, "media-keys", "media-premaster.key")
	key, err := os.ReadFile(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	wrong := append([]byte(nil), key...)
	wrong[0] ^= 1
	if err = os.WriteFile(keyPath, wrong, 0600); err != nil {
		t.Fatal(err)
	}
	if err = public.registerMediaCrypto(gin.New()); !errors.Is(err, mediacrypto.ErrPremaster) {
		t.Fatal("startup accepted wrong valid-size premaster", err)
	}
	if err = os.Remove(keyPath); err != nil {
		t.Fatal(err)
	}
	if err = public.registerMediaCrypto(gin.New()); err == nil {
		t.Fatal("durable key identity allowed key regeneration")
	}
	if err = os.WriteFile(keyPath, key, 0600); err != nil {
		t.Fatal(err)
	}
	if err = public.registerMediaCrypto(gin.New()); err != nil {
		t.Fatal("correct restored key rejected", err)
	}
	if _, err = db.Database().Exec("UPDATE node_identity SET role='Follower' WHERE singleton=1"); err != nil {
		t.Fatal(err)
	}
	public.media.ConfigureCluster(db.Nodes(), db.Pool(), nil)
	// The original Standalone manager and public routes remain in the running
	// process after promotion. Current durable role must override that snapshot.
	afterPromotion := &Admin{public: public}
	publicRouter.POST("/promoted-admin/session", afterPromotion.cryptoSession)
	publicRouter.POST("/promoted-admin/prepare", afterPromotion.cryptoPrepare)
	publicRouter.POST("/promoted-admin/key", afterPromotion.cryptoKey)
	for _, target := range []string{"/api/v1/media/crypto/session", "/api/v1/media/crypto/key", "/promoted-admin/session", "/promoted-admin/prepare", "/promoted-admin/key"} {
		w := httptest.NewRecorder()
		request := httptest.NewRequest("POST", target, bytes.NewBufferString(`{}`))
		request.RemoteAddr = "127.0.0.1:12345"
		request.Header.Set("Content-Type", "application/json")
		publicRouter.ServeHTTP(w, request)
		if w.Code != 409 || !strings.Contains(w.Header().Get("Cache-Control"), "no-store") {
			t.Fatal("promoted Follower retained key authorization", target, w.Code, w.Body.String())
		}
	}
	storage := &Public{settings: public.settings, media: public.media}
	storage.settings.DataRoot = t.TempDir()
	router := gin.New()
	if err = storage.registerMediaCrypto(router); err != nil {
		t.Fatal(err)
	}
	if storage.crypto != nil {
		t.Fatal("storage initialized master crypto manager")
	}
	if _, err = os.Stat(filepath.Join(storage.settings.DataRoot, "media-keys")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("storage generated premaster material", err)
	}
	a := &Admin{public: storage}
	router.POST("/admin/session", a.cryptoSession)
	w := httptest.NewRecorder()
	router.ServeHTTP(w, httptest.NewRequest("POST", "/admin/session", bytes.NewBufferString(`{}`)))
	if w.Code != 409 {
		t.Fatal("storage key API did not fail closed", w.Code)
	}
}

func TestCryptoCrossOriginRequestsAndWorkerPolicy(t *testing.T) {
	router, _, _, _ := publicFixture(t, false)
	r := httptest.NewRequest("POST", "http://example.com/api/v1/media/crypto/session", strings.NewReader(`{"public_key":"invalid"}`))
	r.RemoteAddr = "127.0.0.1:12345"
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Origin", "https://attacker.test")
	r.Header.Set("Sec-Fetch-Site", "cross-site")
	w := httptest.NewRecorder()
	router.ServeHTTP(w, r)
	if w.Code != 403 {
		t.Fatal("cross-origin handshake admitted", w.Code)
	}
	w = request(router, "GET", "/media-crypto-sw.js", "")
	if w.Code != 200 || w.Header().Get("Service-Worker-Allowed") != "/" || !strings.Contains(w.Header().Get("Cache-Control"), "no-store") {
		t.Fatal("worker route policy", w.Code, w.Header())
	}
}

func TestCryptoStartupRejectsWrongPremasterEvenWithoutMedia(t *testing.T) {
	_, _, dir, p := publicFixture(t, false)
	keyPath := filepath.Join(dir, "media-keys", "media-premaster.key")
	original, err := os.ReadFile(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.WriteFile(keyPath, original, 0600) })
	wrong := bytes.Repeat([]byte{0x71}, 32)
	if bytes.Equal(wrong, original) {
		wrong[0] ^= 1
	}
	if err = os.WriteFile(keyPath, wrong, 0600); err != nil {
		t.Fatal(err)
	}
	_, err = RegisterPublic(New(pass, pass), p.settings, p.media)
	if !errors.Is(err, mediacrypto.ErrPremaster) {
		t.Fatal("wrong premaster admitted at startup", err)
	}
	if err = os.Remove(keyPath); err != nil {
		t.Fatal(err)
	}
	_, err = RegisterPublic(New(pass, pass), p.settings, p.media)
	if err == nil {
		t.Fatal("registered premaster regenerated after loss")
	}
	if _, err = os.Stat(keyPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("missing premaster was replaced", err)
	}
}
