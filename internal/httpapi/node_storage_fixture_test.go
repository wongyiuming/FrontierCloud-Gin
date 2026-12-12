package httpapi

import (
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/wongyiuming/FrontierCloud-Gin/internal/config"
	"github.com/wongyiuming/FrontierCloud-Gin/internal/media"
	"github.com/wongyiuming/FrontierCloud-Gin/internal/network"
	"github.com/wongyiuming/FrontierCloud-Gin/internal/node"
	"github.com/wongyiuming/FrontierCloud-Gin/internal/protocol"
	"github.com/wongyiuming/FrontierCloud-Gin/internal/store"
)

// Old peer contract used only to seed the physical inventory and recovery fixtures.
func registerInventoryFixtureUploads(router *gin.Engine, settings config.Config, resolver *network.Resolver, control *node.Service, volume *media.Service) {
	router.POST("/internal/v1/storage-control/upload-absence", func(c *gin.Context) {
		if !nodeHTTPS(c, settings, resolver) {
			return
		}
		body, ok := nodeBody(c)
		if !ok {
			return
		}
		path := c.Request.URL.EscapedPath()
		if c.Request.URL.RawQuery != "" {
			path += "?" + c.Request.URL.RawQuery
		}
		relation, err := control.Authenticate(c.Request.Context(), c.Request.Header, c.Request.Method, path, body, false, false)
		if err != nil {
			if errors.Is(err, node.ErrAuthentication) {
				detail(c, 401, "Invalid relationship authentication")
			} else {
				internalError(c, err)
			}
			return
		}
		if err = control.RequireFollower(c.Request.Context(), relation); err != nil {
			if errors.Is(err, store.ErrNodeState) {
				detail(c, 403, "Only the active upstream may fence Follower uploads")
			} else {
				internalError(c, err)
			}
			return
		}
		var value struct {
			UploadID string `json:"upload_id"`
			ObjectID string `json:"object_id"`
			Path     string `json:"path"`
		}
		if controlJSON(body, &value) != nil {
			detail(c, 400, "Invalid storage absence request")
			return
		}
		receipt, err := volume.OwnedUploadAbsence(c.Request.Context(), relation.ID, value.UploadID, value.ObjectID, value.Path)
		if err != nil {
			if errors.Is(err, store.ErrNodeState) || errors.Is(err, os.ErrExist) {
				detail(c, 409, "Storage absence cannot be proven")
			} else {
				mediaAdminError(c, err)
			}
			return
		}
		c.JSON(200, receipt)
	})
	router.OPTIONS("/internal/v1/storage/:object", func(c *gin.Context) {
		if !nodeHTTPS(c, settings, resolver) {
			return
		}
		origins := c.Request.Header.Values("Origin")
		if len(origins) != 1 {
			detail(c, 403, "Unpaired storage origin")
			return
		}
		relation, err := control.FollowerOrigin(c.Request.Context(), origins[0])
		if err != nil {
			if errors.Is(err, node.ErrCapability) {
				detail(c, 403, "Unpaired storage origin")
			} else {
				internalError(c, err)
			}
			return
		}
		if !storageCORS(c, relation) {
			return
		}
		c.Status(200)
	})
	router.PUT("/internal/v1/storage/:object", func(c *gin.Context) {
		if !nodeHTTPS(c, settings, resolver) {
			return
		}
		token, ok := capabilityInput(c, "X-Storage-Capability")
		if !ok {
			detail(c, 401, "Storage capability invalid or expired")
			return
		}
		relation, value, err := control.VerifyOwnedStorage(c.Request.Context(), token, c.Param("object"), "upload")
		if err != nil {
			if errors.Is(err, node.ErrCapability) {
				detail(c, 401, "Storage capability invalid or expired")
			} else {
				internalError(c, err)
			}
			return
		}
		sizeValue, ok := value["size"].(json.Number)
		size, sizeErr := sizeValue.Int64()
		name, _ := value["path"].(string)
		object, err := media.ValidateStorageObject(c.Param("object"), name, size)
		if !ok || sizeErr != nil || err != nil {
			detail(c, 401, "Storage capability invalid or expired")
			return
		}
		object.Encryption, err = protocol.StorageEncryption(value)
		if err != nil {
			detail(c, 401, "Storage encryption capability invalid")
			return
		}
		if !storageCORS(c, relation) {
			return
		}
		controller := http.NewResponseController(c.Writer)
		defer controller.SetReadDeadline(time.Time{})
		inactivity := time.Duration(min(settings.AdminUploadInactivity, 315360000)) * time.Second
		if inactivity <= 0 {
			inactivity = 120 * time.Second
		}
		c.Request.Body = http.MaxBytesReader(c.Writer, &uploadReader{c.Request.Body, controller, inactivity}, size)
		expiryNumber, ok := value["e"].(json.Number)
		expiry, expiryErr := expiryNumber.Int64()
		if !ok || expiryErr != nil {
			detail(c, 401, "Storage capability invalid or expired")
			return
		}
		uploadID, _ := value["upload_id"].(string)
		receipt, err := volume.OwnedUploadCapability(c.Request.Context(), relation.ID, object, size, c.Request.Body, store.NodeAudit{Actor: relation.PeerID, RequestID: c.GetString("request_id"), TraceID: c.GetString("trace_id")}, uploadID, expiry)
		if err != nil {
			if errors.Is(err, store.ErrStorageCapacity) {
				detail(c, 507, "Follower storage is not writable or lacks capacity")
			} else if errors.Is(err, store.ErrNodeState) {
				detail(c, 409, "Storage reservation conflict")
			} else {
				uploadError(c, err)
			}
			return
		}
		c.JSON(200, receipt)
	})
}
