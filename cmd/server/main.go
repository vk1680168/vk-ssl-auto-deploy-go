package main

import (
	"flag"
	"fmt"
	"log"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"syscall"

	"vk-ssl-auto-deploy-go/internal/api"
	"vk-ssl-auto-deploy-go/internal/cli"
	"vk-ssl-auto-deploy-go/internal/config"
	"vk-ssl-auto-deploy-go/internal/service"
	"vk-ssl-auto-deploy-go/web"
)

var (
	Version   = "dev"
	BuildTime = "unknown"
)

func main() {
	if len(os.Args) > 1 && os.Args[1] == "cli" {
		os.Exit(cli.Run(os.Args[2:], Version))
	}
	// 命令行参数
	port := flag.Int("port", 16001, "服务端口")
	host := flag.String("host", "0.0.0.0", "监听地址")
	configFile := flag.String("config", "", "配置文件路径")
	showVersion := flag.Bool("version", false, "显示版本信息")
	flag.Parse()

	// 显示版本信息
	if *showVersion {
		fmt.Printf("vk-ssl-auto-deploy-go %s (built at %s)\n", Version, BuildTime)
		return
	}

	// 打印启动信息
	log.Println("════════════════════════════════════════════════════════════")
	log.Println("  vk-ssl-auto-deploy-go - SSL证书自动部署工具")
	log.Printf("  版本: %s", Version)
	log.Println("════════════════════════════════════════════════════════════")

	// 确定配置文件路径
	cfgPath := *configFile
	if cfgPath == "" {
		// 优先使用可执行文件所在目录
		exePath, err := os.Executable()
		if err == nil {
			cfgPath = filepath.Join(filepath.Dir(exePath), "config.json")
		} else {
			cfgPath = "config.json"
		}
	}

	log.Printf("[配置] 配置文件路径: %s", cfgPath)

	// 加载配置
	cfg, err := config.Load(cfgPath)
	if err != nil {
		log.Fatalf("[错误] 加载配置失败: %v", err)
	}

	// 初始化服务
	certService := service.NewCertService(cfg)
	if err := certService.CertOperations().Reconcile(); err != nil {
		log.Fatalf("[错误] 核对证书操作记录失败: %v", err)
	}
	scheduler := service.NewScheduler(certService)

	// 启动定时任务
	scheduler.Start()

	// 创建HTTP服务器
	server := api.NewServer(cfg, certService, scheduler, web.WebFS, Version)
	localHost := *host
	if localHost == "0.0.0.0" || localHost == "" {
		localHost = "127.0.0.1"
	}
	if localHost == "::" {
		localHost = "::1"
	}
	server.SetHealthAddr("http://" + net.JoinHostPort(localHost, strconv.Itoa(*port)))
	server.SetListenAddr(net.JoinHostPort(*host, strconv.Itoa(*port)))
	router := server.SetupRouter()

	// 打印启动信息
	addr := net.JoinHostPort(*host, strconv.Itoa(*port))
	log.Println("────────────────────────────────────────────────────────────")
	log.Printf("  管理后台地址: http://%s/admin", addr)
	log.Printf("  管理后台口令: %s", cfg.GetPassword())
	log.Printf("  证书接收接口: http://%s/api/cert/callback", addr)
	log.Println("────────────────────────────────────────────────────────────")

	// 优雅关闭
	quit := make(chan os.Signal, 1)
	signal.Notify(quit, syscall.SIGINT, syscall.SIGTERM)

	go func() {
		<-quit
		log.Println("\n[关闭] 正在停止服务...")
		scheduler.Stop()
		log.Println("[关闭] 服务已停止")
		os.Exit(0)
	}()

	// 启动HTTP服务
	log.Printf("[启动] HTTP服务启动于 %s", addr)
	if err := router.Run(addr); err != nil {
		log.Fatalf("[错误] 服务启动失败: %v", err)
	}
}
