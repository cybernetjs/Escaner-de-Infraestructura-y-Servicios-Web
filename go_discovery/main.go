package main

import (
    "bufio"
    "encoding/json"
    "flag"
    "fmt"
    "math/rand"
    "net/http"
    "net/url"
    "os"
    "strings"
    "sync"
    "time"
)

type RouteResult struct {
    Path       string `json:"path"`
    StatusCode int    `json:"status_code"`
    Category   string `json:"category"`
}

type Output struct {
    BaseURL           string       `json:"base_url"`
    DiscoveredRoutes  []RouteResult `json:"discovered_routes"`
    AdminPanels       []RouteResult `json:"admin_panels"`
    SensitiveRoutes   []RouteResult `json:"sensitive_routes"`
    HiddenDirectories []RouteResult `json:"hidden_directories"`
    AntiBlocking      map[string]any `json:"anti_blocking"`
}

var userAgents = []string{
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36",
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/123.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_4) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.4 Safari/605.1.15",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:125.0) Gecko/20100101 Firefox/125.0",
}

func randomUserAgent() string {
    return userAgents[rand.Intn(len(userAgents))]
}

func loadProxies() []string {
    file := strings.TrimSpace(os.Getenv("SCANNER_PROXIES_FILE"))
    if file == "" {
        return []string{}
    }
    f, err := os.Open(file)
    if err != nil {
        return []string{}
    }
    defer f.Close()

    proxies := []string{}
    scanner := bufio.NewScanner(f)
    for scanner.Scan() {
        line := strings.TrimSpace(scanner.Text())
        if line != "" && !strings.HasPrefix(line, "#") {
            proxies = append(proxies, line)
        }
    }
    return proxies
}

func clientForProxy(proxyRaw string) *http.Client {
    tr := &http.Transport{}
    if proxyRaw != "" {
        if p, err := url.Parse(proxyRaw); err == nil {
            tr.Proxy = http.ProxyURL(p)
        }
    }
    return &http.Client{Timeout: 6 * time.Second, Transport: tr}
}

func categorize(path string) string {
    p := strings.ToLower(path)
    if strings.Contains(p, "admin") || strings.Contains(p, "dashboard") || strings.Contains(p, "cpanel") {
        return "admin_panel"
    }
    if strings.Contains(p, "login") || strings.Contains(p, "config") || strings.Contains(p, "backup") || strings.Contains(p, "internal") {
        return "sensitive"
    }
    return "general"
}

func main() {
    rand.Seed(time.Now().UnixNano())

    base := flag.String("base", "", "Base URL, ejemplo: https://example.com")
    wordlist := flag.String("wordlist", "", "Ruta al wordlist")
    output := flag.String("output", "go_discovery.json", "Archivo JSON de salida")
    workers := flag.Int("workers", 20, "Concurrencia")
    flag.Parse()

    if *base == "" || *wordlist == "" {
        fmt.Println("Uso: go run main.go -base https://example.com -wordlist ../orchestrator/wordlists/common.txt -output out.json")
        os.Exit(1)
    }

    file, err := os.Open(*wordlist)
    if err != nil {
        fmt.Println("Error abriendo wordlist:", err)
        os.Exit(1)
    }
    defer file.Close()

    var paths []string
    scanner := bufio.NewScanner(file)
    for scanner.Scan() {
        line := strings.TrimSpace(scanner.Text())
        if line == "" || strings.HasPrefix(line, "#") {
            continue
        }
        if !strings.HasPrefix(line, "/") {
            line = "/" + line
        }
        paths = append(paths, line)
    }

    proxies := loadProxies()
    in := make(chan string)
    out := make(chan RouteResult)

    var wg sync.WaitGroup
    for i := 0; i < *workers; i++ {
        wg.Add(1)
        go func() {
            defer wg.Done()
            for p := range in {
                url := strings.TrimRight(*base, "/") + p
                attempts := append([]string{""}, proxies...)
                rand.Shuffle(len(attempts), func(i, j int) { attempts[i], attempts[j] = attempts[j], attempts[i] })

                for _, proxyRaw := range attempts {
                    req, _ := http.NewRequest("GET", url, nil)
                    req.Header.Set("User-Agent", randomUserAgent())
                    client := clientForProxy(proxyRaw)
                    resp, err := client.Do(req)
                    if err != nil {
                        continue
                    }
                    _ = resp.Body.Close()
                    if resp.StatusCode == 403 || resp.StatusCode == 429 {
                        continue
                    }
                    if resp.StatusCode < 400 {
                        out <- RouteResult{Path: p, StatusCode: resp.StatusCode, Category: categorize(p)}
                    }
                    break
                }
            }
        }()
    }

    go func() {
        for _, p := range paths {
            in <- p
        }
        close(in)
        wg.Wait()
        close(out)
    }()

    result := Output{
        BaseURL: *base,
        AntiBlocking: map[string]any{
            "user_agent_rotation":   true,
            "user_agents_pool_size": len(userAgents),
            "proxy_rotation":        len(proxies) > 0,
            "proxies_pool_size":     len(proxies),
        },
    }
    for r := range out {
        result.DiscoveredRoutes = append(result.DiscoveredRoutes, r)
        switch r.Category {
        case "admin_panel":
            result.AdminPanels = append(result.AdminPanels, r)
        case "sensitive":
            result.SensitiveRoutes = append(result.SensitiveRoutes, r)
        }
        if strings.Count(r.Path, "/") <= 2 {
            result.HiddenDirectories = append(result.HiddenDirectories, r)
        }
    }

    data, err := json.MarshalIndent(result, "", "  ")
    if err != nil {
        fmt.Println("Error serializando JSON:", err)
        os.Exit(1)
    }
    if err := os.WriteFile(*output, data, 0644); err != nil {
        fmt.Println("Error escribiendo salida:", err)
        os.Exit(1)
    }
    fmt.Println("Go discovery completado:", *output)
}
