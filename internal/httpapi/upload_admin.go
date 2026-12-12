package httpapi

import (
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/wongyiuming/FrontierCloud-Gin/internal/media"
)

type uploadReader struct {
	reader     io.ReadCloser
	control    *http.ResponseController
	inactivity time.Duration
}

func (r *uploadReader) Close() error { return r.reader.Close() }

func (r *uploadReader) Read(buffer []byte) (int, error) {
	if err := r.control.SetReadDeadline(time.Now().Add(r.inactivity)); err != nil && !errors.Is(err, http.ErrNotSupported) {
		return 0, err
	}
	return r.reader.Read(buffer)
}

func uploadError(c *gin.Context, err error) {
	var size *http.MaxBytesError
	var timeout net.Error
	switch {
	case errors.Is(err, media.ErrUploadSize), errors.As(err, &size):
		detail(c, 413, media.ErrUploadSize.Error())
	case errors.Is(err, os.ErrExist):
		detail(c, 409, "上传失败，目标位置已存在同名文件")
	case errors.Is(err, media.ErrSignature):
		detail(c, 400, err.Error())
	case errors.Is(err, media.ErrLayout):
		detail(c, 409, err.Error())
	case errors.Is(err, io.ErrUnexpectedEOF):
		detail(c, 400, "上传未完成")
	case errors.As(err, &timeout) && timeout.Timeout():
		detail(c, 408, "上传超过无活动超时")
	default:
		mediaAdminError(c, err)
	}
}
