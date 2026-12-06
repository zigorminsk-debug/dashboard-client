//go:build windows

package agent

// The remote support worker «NetMonitorAgent.exe help <sid>» (1.0.67): runs in
// the user's interactive session (the service launches it via WTSCreateProcess
// because GDI capture and SendInput only reach the user's desktop from there).
// It registers with the agent service over the local 127.0.0.1 assist endpoint,
// then loops: inject the queued inputs, capture the screen when asked and push
// the frame back, and stop when the session ends.

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"time"

	"github.com/zigorminsk-debug/dashboard-client/internal/report"
	"github.com/zigorminsk-debug/dashboard-client/internal/winapi"
)

// RunHelpWorker is the entry point of «NetMonitorAgent.exe help <sid>».
func RunHelpWorker(sid string, out io.Writer) error {
	port, err := assistFindService()
	if err != nil {
		return fmt.Errorf("служба агента не отвечает: %w", err)
	}
	base := fmt.Sprintf("http://127.0.0.1:%d", port)
	cl := &http.Client{Timeout: 3 * time.Second}

	reg := struct {
		Sid string `json:"sid"`
	}{sid}
	if err := assistPost(base+"/help/register", reg); err != nil {
		return fmt.Errorf("не удалось зарегистрировать воркер помощи: %w", err)
	}

	t := time.NewTicker(helpWorkerPoll)
	defer t.Stop()
	for {
		capture, inputs, stop, clipSet, clipGet := workerAsk(cl, base, sid)
		for _, ev := range inputs {
			injectInput(ev)
		}
		// clipboard set: place the admin's text on the machine's clipboard
		if clipSet != "" {
			_ = winapi.SetClipboardText(clipSet)
		}
		// clipboard get: read the machine's clipboard and send it back
		if clipGet {
			_ = workerPushClipboard(cl, base, sid, winapi.GetClipboardText())
		}
		if capture {
			if b64, w, h := captureHelpScreen(); b64 != "" {
				_ = workerPushFrame(cl, base, sid, b64, w, h)
			}
		}
		if stop {
			return nil
		}
		<-t.C
	}
}

// workerAsk polls the service for the next control message.
func workerAsk(cl *http.Client, base, sid string) (capture bool, inputs []report.InputEvent, stop bool, clipSet string, clipGet bool) {
	resp, err := cl.Get(base + "/help/poll?sid=" + sid)
	if err != nil {
		return false, nil, false, "", false
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode != 200 {
		return false, nil, false, "", false
	}
	var r struct {
		Capture bool                `json:"capture"`
		Inputs  []report.InputEvent `json:"inputs"`
		Stop    bool                `json:"stop"`
		ClipSet string              `json:"clipSet"`
		ClipGet bool                `json:"clipGet"`
	}
	if json.Unmarshal(b, &r) != nil {
		return false, nil, false, "", false
	}
	return r.Capture, r.Inputs, r.Stop, r.ClipSet, r.ClipGet
}

// workerPushFrame sends a captured frame to the service.
func workerPushFrame(cl *http.Client, base, sid, b64 string, w, h int) error {
	body, _ := json.Marshal(struct {
		Sid    string `json:"sid"`
		Screen string `json:"screen"`
		W      int    `json:"w"`
		H      int    `json:"h"`
	}{sid, b64, w, h})
	req, err := http.NewRequest("POST", base+"/help/frame", bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set(assistHeader, "1")
	resp, err := cl.Do(req)
	if err != nil {
		return err
	}
	resp.Body.Close()
	return nil
}

// workerPushClipboard sends the clipboard text back to the service.
func workerPushClipboard(cl *http.Client, base, sid, text string) error {
	body, _ := json.Marshal(struct {
		Sid  string `json:"sid"`
		Text string `json:"text"`
	}{sid, text})
	req, err := http.NewRequest("POST", base+"/help/clipboard", bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set(assistHeader, "1")
	resp, err := cl.Do(req)
	if err != nil {
		return err
	}
	resp.Body.Close()
	return nil
}
