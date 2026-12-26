package httpapi

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/wongyiuming/FrontierCloud-Gin/internal/store"
)

func TestSelectedPrepareCapacityErrorIsActionable(t *testing.T) {
	response := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(response)
	selectedRuntimeError(c, fmt.Errorf("private-path: %w", store.ErrStorageCapacity))
	var result struct{ Code, Detail string }
	if response.Code != http.StatusInsufficientStorage || json.Unmarshal(response.Body.Bytes(), &result) != nil || result.Code != "upload_capacity_unavailable" || !strings.Contains(result.Detail, "配额") || !strings.Contains(result.Detail, "预留") || strings.Contains(response.Body.String(), "private-path") {
		t.Fatalf("unsafe or unclear capacity error: %d %s", response.Code, response.Body.String())
	}
}

func TestSelectedPrepareLogNeverIncludesErrorDetails(t *testing.T) {
	var output bytes.Buffer
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(&output, nil)))
	t.Cleanup(func() { slog.SetDefault(previous) })
	logSelectedPrepareFailure(errors.New("private-path private-session private-token"))
	got := output.String()
	if strings.Contains(got, "private-") || !strings.Contains(got, `"stage":"other"`) || !strings.Contains(got, `"cause":"other"`) {
		t.Fatalf("unsafe or incomplete log: %s", got)
	}
}
