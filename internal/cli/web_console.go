package cli

import (
	"context"
	"fmt"
	"os"

	"golang.org/x/term"

	"vk-ssl-auto-deploy-go/internal/service"
)

func (a *app) webConsole(ctx context.Context) error {
	a.log("INFO", "正在获取 Web 控制台信息并检查服务器防火墙...")
	var info service.WebConsoleInfo
	if err := a.api(ctx, "POST", "/admin/api/system/web-console", nil, &info); err != nil {
		return err
	}
	fmt.Fprintln(a.out, "\nWeb 端控制台")
	if info.URL != "" {
		address := info.URL
		if file, ok := a.out.(*os.File); ok && term.IsTerminal(int(file.Fd())) && os.Getenv("TERM") != "dumb" {
			label := address
			if terminalLogColorsEnabled(a.out) {
				label = "\x1b[4;36m" + label + "\x1b[0m"
			}
			// OSC 8 定义真正的终端超链接，显示文本仍保留完整 URL。
			address = "\x1b]8;;" + address + "\x1b\\" + label + "\x1b]8;;\x1b\\"
		}
		// URL 独占一行，兼容依赖纯文本地址识别链接的终端。
		fmt.Fprintf(a.out, "访问地址：\n%s\n", address)
		fmt.Fprintln(a.out, "按住 Ctrl 并单击地址打开（需终端支持链接）。")
	}
	fmt.Fprintf(a.out, "管理口令：%s\n\n", info.Password)
	for _, message := range info.FirewallMessages {
		a.log("SUCCESS", "%s", message)
	}
	fmt.Fprintln(a.out, info.SecurityGroupHint)
	if info.Error != "" {
		return fmt.Errorf("%s", info.Error)
	}
	return nil
}
