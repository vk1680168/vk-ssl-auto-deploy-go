package api

import (
	"encoding/json"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
	"vk-ssl-auto-deploy-go/internal/service"
)

func TestLegacyUpdateCheckAndExecute(t *testing.T) {
	gin.SetMode(gin.TestMode)
	for _, version := range []string{"2.6.0", "v2.9.9", "3.0.0-rc.1", "dev"} {
		s := &Server{updateSvc: service.NewUpdateService(version)}
		for _, execute := range []bool{false, true} {
			w := httptest.NewRecorder()
			c, _ := gin.CreateTestContext(w)
			c.Request = httptest.NewRequest("POST", "/", nil)
			if execute {
				s.ExecuteSystemUpdate(c)
			} else {
				s.CheckSystemUpdate(c)
			}
			var result struct {
				Code int                       `json:"code"`
				Data service.UpdateCheckResult `json:"data"`
			}
			if err := json.Unmarshal(w.Body.Bytes(), &result); err != nil {
				t.Fatal(err)
			}
			wantCode := 0
			if execute {
				wantCode = 4003
			}
			if w.Code != 200 || result.Code != wantCode || !result.Data.RequiresReinstall || result.Data.ReinstallMessage != s.updateSvc.ReinstallMessage() {
				t.Fatalf("version=%s execute=%v: %s", version, execute, w.Body.String())
			}
		}
	}
}
