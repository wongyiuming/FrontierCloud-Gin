package httpapi

import "github.com/gin-gonic/gin"

func (a *Admin) storagePool(c *gin.Context) {
	if a.selectedUpload == nil || a.public.opaqueTree == nil {
		c.AbortWithStatusJSON(503, gin.H{"error": "encrypted storage unavailable"})
		return
	}
	ctx, cancel := selectedRuntimeContext(c)
	defer cancel()
	result, err := a.public.media.StoragePoolWithUploadReadiness(ctx, a.selectedUpload.ObserveUploadDestination)
	if err != nil {
		mediaAdminError(c, err)
		return
	}
	result["selected_upload"] = true
	c.JSON(200, result)
}
