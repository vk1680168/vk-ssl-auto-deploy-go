package cli

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"strings"

	"golang.org/x/term"
)

func terminalLogColorsEnabled(out io.Writer) bool {
	if os.Getenv("NO_COLOR") != "" || os.Getenv("TERM") == "dumb" {
		return false
	}
	file, ok := out.(*os.File)
	return ok && term.IsTerminal(int(file.Fd()))
}

func colorLogLine(line string) string {
	// 只识别日志级别，不将正文里提到的 [ERROR] 等标记当成级别。
	start := strings.IndexByte(line, '[')
	if start < 0 {
		return line
	}
	color := ""
	switch {
	case strings.HasPrefix(line[start:], "[SUCCESS]"):
		color = "\x1b[32m"
	case strings.HasPrefix(line[start:], "[ERROR]"):
		color = "\x1b[31m"
	default:
		return line
	}
	return color + line + "\x1b[0m"
}

func (a *app) printLog(stamp, level, message string) {
	line := fmt.Sprintf("[%s] %s", strings.ToUpper(level), message)
	if stamp != "" {
		line = stamp + " " + line
	}
	if terminalLogColorsEnabled(a.errOut) {
		line = colorLogLine(line)
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	fmt.Fprintln(a.errOut, line)
}

// journalctl 的输出可能将一行拆成多次 Write，凑齐整行后再判断日志级别。
// 只用于终端上的日志子进程，不缓冲菜单提示或进度条。
type terminalLogWriter struct {
	out     io.Writer
	pending []byte
}

func (w *terminalLogWriter) Write(p []byte) (int, error) {
	w.pending = append(w.pending, p...)
	for {
		end := bytes.IndexByte(w.pending, '\n')
		if end < 0 {
			break
		}
		if _, err := fmt.Fprintln(w.out, colorLogLine(string(w.pending[:end]))); err != nil {
			return 0, err
		}
		w.pending = w.pending[end+1:]
	}
	return len(p), nil
}

func (w *terminalLogWriter) Flush() error {
	if len(w.pending) == 0 {
		return nil
	}
	_, err := io.WriteString(w.out, colorLogLine(string(w.pending)))
	w.pending = nil
	return err
}
