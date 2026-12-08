//go:build windows

package agent

// Windows implementation of the remote support session actions: input
// injection (mouse/keyboard via SendInput) and the terminal line (a command
// line run with output captured). See help.go for the channel and security
// model.

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"image"
	"image/jpeg"
	"os/exec"
	"strings"
	"syscall"
	"time"

	"github.com/zigorminsk-debug/dashboard-client/internal/report"
	"github.com/zigorminsk-debug/dashboard-client/internal/winapi"
)

// injectInput applies one input event from the administrator.
func injectInput(ev report.InputEvent) {
	switch ev.Kind {
	case "move":
		_ = winapi.InjectMouse(ev.X, ev.Y, 0, false)
	case "down":
		_ = winapi.InjectMouse(ev.X, ev.Y, ev.Button, true)
	case "up":
		_ = winapi.InjectMouse(ev.X, ev.Y, ev.Button, false)
	case "click":
		_ = winapi.InjectMouseClick(ev.X, ev.Y)
	case "wheel":
		_ = winapi.InjectMouseWheel(ev.Wheel)
	case "key":
		_ = winapi.InjectKey(ev.Key)
	case "text":
		_ = winapi.InjectText(ev.Text)
	}
}

// runHelpCmd runs one terminal line the administrator typed and returns the
// (capped) output. The command runs through cmd.exe in the agent service's
// security context, not in the interactive screen worker. Every run is audit-logged on
// the server side; consent comes from the active «позвать администратора»
// call. The command line is length-capped; the output is truncated.
func runHelpCmd(line string) (string, bool) {
	line = strings.TrimSpace(line)
	if line == "" {
		return "", true
	}
	if len(line) > 2000 {
		line = line[:2000]
	}
	ctx, cancel := context.WithTimeout(context.Background(), helpTermTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, "cmd.exe", "/c", line)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: 0x08000000}
	out, err := cmd.CombinedOutput()
	if err != nil && len(out) == 0 {
		return "Ошибка: " + err.Error(), true
	}
	return formatHelpTermOutput(out), true
}

// captureHelpScreen takes a screenshot of the interactive desktop and returns
// it as a base64 JPEG plus the frame dimensions. On failure it returns the
// reason — the worker sends it to the service so the panel can name it
// («панель называет причину молчания»). It reuses captureScreen (GDI,
// all monitors); width is capped (helpScreenMaxW) to keep the payload small.
// Must be called from the user's session (the worker runs there), otherwise
// the screenshot is empty.
//
// 1.0.80: JPEG вместо PNG. PNG кадра рабочего стола 1600px — это 1,5–3 МБ,
// в base64 ещё больше: сервер молча отбрасывал всё, что не влезло в лимит
// (helpScreenMaxB64), и «экран» в панели оставался пустым навсегда. JPEG с
// лесенкой качества (как снимки заявок, assistJpeg) укладывается в лимит
// всегда, а панель и так трактует кадр как JPEG (data:image/jpeg).
func captureHelpScreen() (string, int, int, error) {
	img, err := captureScreen()
	if err != nil || img == nil {
		if err == nil {
			err = errors.New("пустой снимок экрана")
		}
		if time.Since(captureFailAt) > time.Minute {
			captureFailAt = time.Now()
			logf("Помощь: снять экран не удалось: %v", err)
		}
		return "", 0, 0, fmt.Errorf("снять экран не удалось: %w", err)
	}
	b := img.Bounds()
	w, h := b.Dx(), b.Dy()
	if w <= 0 || h <= 0 {
		return "", 0, 0, errors.New("снять экран не удалось: пустой размер экрана")
	}
	if w > helpScreenMaxW {
		ratio := float64(helpScreenMaxW) / float64(w)
		nh := int(float64(h)*ratio + 0.5)
		if nh < 1 {
			nh = 1
		}
		img = scaleRGBA(img, helpScreenMaxW, nh)
		w, h = helpScreenMaxW, nh
	}
	var last []byte
	for _, q := range []int{70, 50, 35} {
		var buf bytes.Buffer
		if err := jpeg.Encode(&buf, img, &jpeg.Options{Quality: q}); err != nil {
			return "", 0, 0, fmt.Errorf("сжать кадр не удалось: %w", err)
		}
		last = buf.Bytes()
		if len(last) <= helpFrameMaxJ {
			break
		}
	}
	return base64.StdEncoding.EncodeToString(last), w, h, nil
}

// helpFrameMaxJ: сырой JPEG кадра (до base64) должен гарантированно влезать в
// helpScreenMaxB64 сервера после удлинения base64 (×4/3): 550 КБ → ~735 КБ.
const helpFrameMaxJ = 550 << 10

// captureFailAt: last «снять экран не удалось» log entry (rate limit).
var captureFailAt time.Time

// scaleRGBA returns a nearest-neighbour downscale of img to dstW x dstH.
func scaleRGBA(src *image.RGBA, dstW, dstH int) *image.RGBA {
	dst := image.NewRGBA(image.Rect(0, 0, dstW, dstH))
	sb := src.Bounds()
	for y := 0; y < dstH; y++ {
		sy := sb.Min.Y + y*sb.Dy()/dstH
		for x := 0; x < dstW; x++ {
			sx := sb.Min.X + x*sb.Dx()/dstW
			// nearest pixel
			idx := src.PixOffset(sx-sb.Min.X, sy-sb.Min.Y)
			didx := dst.PixOffset(x, y)
			copy(dst.Pix[didx:didx+4], src.Pix[idx:idx+4])
		}
	}
	return dst
}
