package api

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"github.com/gin-gonic/gin"
	"vk-ssl-auto-deploy-go/internal/config"
)

func TestConfigPartialSaveAndPasswordChange(t *testing.T) {
	c, err := config.Load(filepath.Join(t.TempDir(), "config.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Edit(func(v *config.Values) error { v.Key = "key-visible"; v.Port = 8443; return nil }); err != nil {
		t.Fatal(err)
	}
	server := &Server{config: c}
	router := gin.New()
	router.GET("/config", server.AuthMiddleware(), server.GetConfig)
	router.POST("/config", server.AuthMiddleware(), server.SaveConfig)
	request := func(method, password, body string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, "/config", bytes.NewBufferString(body))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("X-Password", password)
		w := httptest.NewRecorder()
		router.ServeHTTP(w, r)
		return w
	}
	if w := request("GET", "", ""); w.Code != http.StatusUnauthorized {
		t.Fatalf("missing auth: %d", w.Code)
	}
	if w := request("POST", "admin@123456", `{"password":"new-visible","port":6001}`); w.Code != 200 {
		t.Fatalf("%s", w.Body)
	}
	if c.GetKey() != "key-visible" || c.GetPort() != 8443 {
		t.Fatal("partial save reset fields")
	}
	if w := request("GET", "admin@123456", ""); w.Code != 401 {
		t.Fatal("old password still works")
	}
	w := request("GET", "new-visible", "")
	if w.Code != 200 || !bytes.Contains(w.Body.Bytes(), []byte("key-visible")) || !bytes.Contains(w.Body.Bytes(), []byte("new-visible")) {
		t.Fatalf("%s", w.Body)
	}
	if w := request("POST", "new-visible", `{"domains":7}`); w.Code == 200 {
		t.Fatal("invalid config accepted")
	}
	if c.GetPassword() != "new-visible" {
		t.Fatal("bad request changed password")
	}
}
