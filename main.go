package main

import (
	"bytes"
	"crypto/tls"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"strings"
	"time"

	"golang.org/x/net/http2"
)

var proxyTransport *http.Transport

func init() {
	proxyTransport = &http.Transport{
		TLSClientConfig: &tls.Config{
			InsecureSkipVerify: false,
		},
		MaxIdleConns:          200,
		MaxIdleConnsPerHost:   100,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   30 * time.Second,
		ExpectContinueTimeout: 5 * time.Second,
		ResponseHeaderTimeout: 60 * time.Second,
	}
	// 启用 HTTP/2
	if err := http2.ConfigureTransport(proxyTransport); err != nil {
		log.Fatalf("Error configuring HTTP/2: %v", err)
	}
}

func main() {
	port := os.Getenv("PORT")
	if port == "" {
		port = "8080"
	}

	server := &http.Server{
		Addr:    ":" + port,
		Handler: http.HandlerFunc(proxyHandler),
	}

	log.Printf("Proxy server listening on port %s", port)
	log.Fatal(server.ListenAndServe())
}

func proxyHandler(w http.ResponseWriter, r *http.Request) {
	printRequest(r)

	// 处理 CONNECT 方法（用于 HTTPS 隧道）
	if r.Method == http.MethodConnect {
		handleTunneling(w, r)
		return
	}

	// 标准代理模式：请求 URL 是完整的绝对路径
	if r.URL.IsAbs() {
		handleHTTPProxy(w, r)
		return
	}

	// 自定义模式：使用 X-Target-URL 或 ?target= 参数
	handleCustomProxy(w, r)
}

func printRequest(r *http.Request) {
	fmt.Println("\n========== Incoming Request ==========")
	fmt.Printf("Method: %s\n", r.Method)
	fmt.Printf("URL: %s\n", r.URL.String())
	fmt.Printf("Host: %s\n", r.Host)
	fmt.Printf("Protocol: %s\n", r.Proto)

	fmt.Println("\n--- Headers ---")
	for name, values := range r.Header {
		for _, value := range values {
			fmt.Printf("%s: %s\n", name, value)
		}
	}

	// 只读取和打印非 CONNECT 请求的 body
	if r.Method != http.MethodConnect && r.Body != nil {
		body, err := io.ReadAll(r.Body)
		if err == nil {
			r.Body.Close()
			r.Body = io.NopCloser(bytes.NewBuffer(body))
			if len(body) > 0 {
				fmt.Println("\n--- Body ---")
				fmt.Println(string(body))
			}
		}
	}
	fmt.Println("=====================================\n")
}

func handleTunneling(w http.ResponseWriter, r *http.Request) {
	fmt.Printf("Establishing CONNECT tunnel to %s\n", r.Host)

	// 连接到目标服务器
	destConn, err := net.DialTimeout("tcp", r.Host, 10*time.Second)
	if err != nil {
		http.Error(w, err.Error(), http.StatusServiceUnavailable)
		return
	}
	defer destConn.Close()

	// 劫持客户端连接
	hijacker, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "Hijacking not supported", http.StatusInternalServerError)
		return
	}

	clientConn, _, err := hijacker.Hijack()
	if err != nil {
		http.Error(w, err.Error(), http.StatusServiceUnavailable)
		return
	}
	defer clientConn.Close()

	// 发送 200 Connection Established
	clientConn.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n"))

	// 双向转发
	go transfer(destConn, clientConn)
	transfer(clientConn, destConn)
}

func transfer(destination io.WriteCloser, source io.ReadCloser) {
	defer destination.Close()
	defer source.Close()
	io.Copy(destination, source)
}

func handleHTTPProxy(w http.ResponseWriter, r *http.Request) {
	// 移除代理相关的 hop-by-hop 头
	r.RequestURI = ""
	delHopHeaders(r.Header)

	// 发起请求
	resp, err := proxyTransport.RoundTrip(r)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()

	// 复制响应头
	copyHeader(w.Header(), resp.Header)
	w.WriteHeader(resp.StatusCode)

	// 复制响应体
	io.Copy(w, resp.Body)
}

func handleCustomProxy(w http.ResponseWriter, r *http.Request) {
	// 获取目标 URL
	targetURL := r.Header.Get("X-Target-URL")
	if targetURL == "" {
		targetURL = r.URL.Query().Get("target")
	}

	if targetURL == "" {
		http.Error(w, "Missing target URL. Use X-Target-URL header or ?target= query parameter", http.StatusBadRequest)
		return
	}

	// 解析目标 URL
	target, err := url.Parse(targetURL)
	if err != nil {
		http.Error(w, "Invalid target URL: "+err.Error(), http.StatusBadRequest)
		return
	}

	// 创建反向代理
	proxy := httputil.NewSingleHostReverseProxy(target)
	proxy.Transport = proxyTransport

	// 修改请求
	originalDirector := proxy.Director
	proxy.Director = func(req *http.Request) {
		originalDirector(req)
		req.Host = target.Host
		req.URL.Scheme = target.Scheme
		req.URL.Host = target.Host

		if target.Path != "" {
			req.URL.Path = singleJoiningSlash(target.Path, req.URL.Path)
		}

		req.Header.Del("X-Target-URL")
	}

	proxy.ServeHTTP(w, r)
}

func copyHeader(dst, src http.Header) {
	for k, vv := range src {
		for _, v := range vv {
			dst.Add(k, v)
		}
	}
}

func delHopHeaders(header http.Header) {
	// 删除逐跳传输的头
	hopHeaders := []string{
		"Connection",
		"Proxy-Connection",
		"Keep-Alive",
		"Proxy-Authenticate",
		"Proxy-Authorization",
		"Te",
		"Trailer",
		"Transfer-Encoding",
		"Upgrade",
	}
	for _, h := range hopHeaders {
		header.Del(h)
	}
}

func singleJoiningSlash(a, b string) string {
	aslash := strings.HasSuffix(a, "/")
	bslash := strings.HasPrefix(b, "/")
	switch {
	case aslash && bslash:
		return a + b[1:]
	case !aslash && !bslash:
		return a + "/" + b
	}
	return a + b
}
