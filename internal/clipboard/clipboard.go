// Package clipboard provides read/write access to the OS clipboard via
// exec'ing platform-native tools. No CGO required.
//
// Text:
//   - Linux  — xclip (falls back to wl-paste/wl-copy for Wayland)
//   - macOS  — pbpaste / pbcopy
//   - Windows — PowerShell Get-Clipboard / Set-Clipboard
//
// Images (PNG):
//   - Linux  — xclip -t image/png  (falls back to wl-paste -t image/png)
//   - macOS  — pngpaste (https://github.com/jcsalterego/pngpaste)
//   - Windows — PowerShell + System.Windows.Forms (base64 round-trip)
package clipboard

import (
	"bytes"
	"encoding/base64"
	"errors"
	"fmt"
	"os/exec"
	"runtime"
	"strings"
)

// ErrUnsupported is returned when no clipboard tool is found on the platform.
var ErrUnsupported = errors.New("no clipboard tool found; install xclip or wl-clipboard")

// ErrNoImage is returned when the clipboard contains no image data.
var ErrNoImage = errors.New("no image data in clipboard")

// ReadText returns the current clipboard text contents.
func ReadText() ([]byte, error) {
	switch runtime.GOOS {
	case "darwin":
		return run("pbpaste")
	case "windows":
		return run("powershell", "-NoProfile", "-NonInteractive", "-Command", "Get-Clipboard")
	case "linux":
		if data, err := run("xclip", "-selection", "clipboard", "-o"); err == nil {
			return data, nil
		}
		return run("wl-paste", "--no-newline")
	}
	return nil, ErrUnsupported
}

// WriteText sets the clipboard to the given text.
func WriteText(data []byte) error {
	switch runtime.GOOS {
	case "darwin":
		return pipe(data, "pbcopy")
	case "windows":
		return pipe(data, "powershell", "-NoProfile", "-NonInteractive", "-Command",
			"$input | Set-Clipboard")
	case "linux":
		if err := pipe(data, "xclip", "-selection", "clipboard"); err == nil {
			return nil
		}
		return pipe(data, "wl-copy")
	}
	return ErrUnsupported
}

// ReadImage returns raw PNG bytes from the clipboard, or ErrNoImage if the
// clipboard does not contain image data.
func ReadImage() ([]byte, error) {
	switch runtime.GOOS {
	case "darwin":
		// pngpaste writes PNG to stdout when given "-"
		data, err := run("pngpaste", "-")
		if err != nil {
			return nil, fmt.Errorf("%w (install pngpaste: brew install pngpaste)", ErrNoImage)
		}
		return data, nil
	case "linux":
		if data, err := run("xclip", "-selection", "clipboard", "-t", "image/png", "-o"); err == nil {
			return data, nil
		}
		if data, err := run("wl-paste", "-t", "image/png"); err == nil {
			return data, nil
		}
		return nil, ErrNoImage
	case "windows":
		// PowerShell: save clipboard image as base64-encoded PNG to stdout.
		const ps = `Add-Type -Assembly System.Windows.Forms,System.Drawing
$img = [System.Windows.Forms.Clipboard]::GetImage()
if (-not $img) { exit 1 }
$ms = New-Object System.IO.MemoryStream
$img.Save($ms, [System.Drawing.Imaging.ImageFormat]::Png)
[Convert]::ToBase64String($ms.ToArray())`
		b64, err := run("powershell", "-NoProfile", "-NonInteractive", "-Command", ps)
		if err != nil {
			return nil, ErrNoImage
		}
		b64 = bytes.TrimSpace(b64)
		if len(b64) == 0 {
			return nil, ErrNoImage
		}
		return base64.StdEncoding.DecodeString(string(b64))
	}
	return nil, ErrUnsupported
}

// WriteImage attempts to write PNG bytes to the clipboard. On platforms where
// this is not feasible the caller should fall back to saving a file.
func WriteImage(data []byte) error {
	switch runtime.GOOS {
	case "linux":
		if err := pipe(data, "xclip", "-selection", "clipboard", "-t", "image/png"); err == nil {
			return nil
		}
		return pipe(data, "wl-copy", "--type", "image/png")
	case "darwin":
		// macOS: use osascript to set clipboard from a base64-encoded PNG file.
		// Simpler to tell the caller to save a file.
		return errors.New("image clipboard write not supported on macOS; use --out to save a file")
	case "windows":
		const ps = `param([string]$b64)
Add-Type -Assembly System.Windows.Forms,System.Drawing
$bytes = [Convert]::FromBase64String($b64)
$ms = New-Object System.IO.MemoryStream(,$bytes)
$img = [System.Drawing.Image]::FromStream($ms)
[System.Windows.Forms.Clipboard]::SetImage($img)`
		b64 := base64.StdEncoding.EncodeToString(data)
		return runNoOut("powershell", "-NoProfile", "-NonInteractive", "-Command", ps, "-b64", b64)
	}
	return ErrUnsupported
}

// run executes a command and returns combined stdout.
func run(name string, args ...string) ([]byte, error) {
	cmd := exec.Command(name, args...)
	var out bytes.Buffer
	var errBuf bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &errBuf
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(errBuf.String())
		if msg == "" {
			msg = err.Error()
		}
		return nil, fmt.Errorf("%s: %s", name, msg)
	}
	return out.Bytes(), nil
}

// pipe writes data to stdin of the command.
func pipe(data []byte, name string, args ...string) error {
	cmd := exec.Command(name, args...)
	cmd.Stdin = bytes.NewReader(data)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s: %s", name, strings.TrimSpace(string(out)))
	}
	return nil
}

// runNoOut executes a command ignoring stdout.
func runNoOut(name string, args ...string) error {
	_, err := run(name, args...)
	return err
}
