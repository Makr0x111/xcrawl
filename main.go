// xcrawl - fast crawler with authentication support and focused output modes.
// Build: go mod init xcrawl && go build -ldflags "-s -w" -o xcrawl .
package main

import (
	"bufio"
	"crypto/tls"
	"encoding/json"
	"flag"
	"fmt"
	"html"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"path"
	"regexp"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// ───────────────────────── types ─────────────────────────

type headerList []string

func (h *headerList) String() string     { return strings.Join(*h, ";") }
func (h *headerList) Set(v string) error { *h = append(*h, v); return nil }

type Config struct {
	Depth, Conc, RL, MaxVariants int
	MaxBody                      int64
	Timeout                      time.Duration
	Mode, Cookie, Scope, UA      string
	LoginURL, LoginData, LoginOK string
	LoginJSON, Diff, KnownFiles  bool
	JSONL, Verbose, Quiet        bool
	ShowAll, NoDedupe            bool
	Fuzz                         string
	Headers                      headerList
	ExcludeRe                    *regexp.Regexp
}

type Result struct {
	URL      string   `json:"url"`
	Method   string   `json:"method,omitempty"`
	Status   int      `json:"status,omitempty"`
	Kind     string   `json:"kind"`
	Source   string   `json:"source,omitempty"`
	Params   []string `json:"params,omitempty"`
	API      bool     `json:"api,omitempty"`
	AuthOnly bool     `json:"auth_only,omitempty"`
	CT       string   `json:"content_type,omitempty"`
}

type Task struct {
	URL    string
	Depth  int
	Source string
}

// unbounded BFS queue with completion detection
type Queue struct {
	mu      sync.Mutex
	cond    *sync.Cond
	items   []Task
	head    int
	pending int
	done    bool
}

func newQueue() *Queue { q := &Queue{}; q.cond = sync.NewCond(&q.mu); return q }
func (q *Queue) Push(t Task) {
	q.mu.Lock()
	q.items = append(q.items, t)
	q.pending++
	q.mu.Unlock()
	q.cond.Signal()
}
func (q *Queue) Pop() (Task, bool) {
	q.mu.Lock()
	defer q.mu.Unlock()
	for q.head >= len(q.items) && !q.done {
		q.cond.Wait()
	}
	if q.head >= len(q.items) {
		return Task{}, false
	}
	t := q.items[q.head]
	q.head++
	if q.head > 4096 && q.head*2 > len(q.items) {
		q.items = append([]Task(nil), q.items[q.head:]...)
		q.head = 0
	}
	return t, true
}
func (q *Queue) Done() {
	q.mu.Lock()
	q.pending--
	if q.pending == 0 {
		q.done = true
		q.cond.Broadcast()
	}
	q.mu.Unlock()
}

type Crawler struct {
	cfg          *Config
	client, anon *http.Client
	q            *Queue
	visited      sync.Map
	variants     sync.Map // crawl-trap guard
	seenOut      sync.Map
	roots        []string
	modes        map[string]bool
	limiter      <-chan time.Time
	token        atomic.Value
	out          *bufio.Writer
	outMu        sync.Mutex
	reqs, found  int64
	loginFinal   string
}

// ───────────────────────── regexes ─────────────────────────

var (
	reAttr     = regexp.MustCompile(`(?i)\b(?:href|src|action|formaction|data-src|data-url|data-href|poster)\s*=\s*(?:"([^"<>]+)"|'([^'<>]+)'|([^\s"'<>=]+))`)
	reMeta     = regexp.MustCompile(`(?i)<meta[^>]+content\s*=\s*["'][^"']*url=([^"']+)["']`)
	reForm     = regexp.MustCompile(`(?is)<form\b([^>]*)>(.*?)</form>`)
	reField    = regexp.MustCompile(`(?is)<(?:input|textarea|select|button)\b[^>]*?\bname\s*=\s*(?:"([^"]+)"|'([^']+)'|([^\s>"']+))`)
	reHidden   = regexp.MustCompile(`(?is)<input\b[^>]*\btype\s*=\s*["']?hidden["']?[^>]*>`)
	attrRe     = map[string]*regexp.Regexp{}
	reJSPath   = regexp.MustCompile("[\"'`](/[A-Za-z0-9_\\-./~%{}:]+(?:\\?[A-Za-z0-9_\\-.=&%{}:]*)?)[\"'`]")
	reJSAbs    = regexp.MustCompile(`https?://[^\s"'<>\\]+`)
	reJSCall   = regexp.MustCompile("(?i)(?:fetch|axios(?:\\.\\w+)?|\\$\\.(?:get|post|ajax)|\\.open)\\(\\s*(?:[\"'][A-Z]+[\"']\\s*,\\s*)?[\"'`]([^\"'`]+)[\"'`]")
	reParamQ   = regexp.MustCompile(`[?&;]([A-Za-z_][A-Za-z0-9_\-\[\]]{0,40})=`)
	reParamGet = regexp.MustCompile(`(?:searchParams|params|query|URLSearchParams\([^)]*\))\.(?:get|has|getAll)\(\s*["']([^"']+)["']|getParameter\(\s*["']([^"']+)["']`)
	reLoc      = regexp.MustCompile(`(?i)<loc>\s*([^<\s]+)\s*</loc>`)
	reRobots   = regexp.MustCompile(`(?im)^\s*(?:allow|disallow|sitemap)\s*:\s*(\S+)`)
	reAPI      = regexp.MustCompile(`(?i)(^api[.\-]|/(api|rest|graphql|gql|v[0-9]+|ajax|rpc|jsonrpc|odata|trpc|wp-json|_next/data|swagger|openapi|actuator|graphiql)(/|$|\.)|\.json$)`)
)

var staticExt = map[string]bool{}

// getAttr reads an HTML attribute value (quoted or unquoted) from a tag string.
func getAttr(tag, name string) (string, bool) {
	re := attrRe[name]
	m := re.FindStringSubmatch(tag)
	if m == nil {
		return "", false
	}
	return html.UnescapeString(m[1] + m[2] + m[3]), true
}

func init() {
	for _, n := range []string{"name", "value", "action", "method"} {
		attrRe[n] = regexp.MustCompile(`(?i)(?:^|[\s"'])` + n + `\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>"']+))`)
	}
	for _, e := range strings.Fields(".png .jpg .jpeg .gif .svg .ico .webp .bmp .css .woff .woff2 .ttf .eot .otf .mp4 .mp3 .avi .mov .webm .zip .gz .tar .rar .7z .pdf .doc .docx .xls .xlsx .ppt .pptx .exe .dmg .iso .apk") {
		staticExt[e] = true
	}
}

// ───────────────────────── helpers ─────────────────────────

func rootDomain(h string) string {
	p := strings.Split(h, ".")
	if len(p) <= 2 {
		return h
	}
	sl := p[len(p)-2]
	if len(p[len(p)-1]) == 2 && (sl == "co" || sl == "com" || sl == "org" || sl == "net" || sl == "gov" || sl == "edu" || sl == "ac") && len(p) >= 3 {
		return strings.Join(p[len(p)-3:], ".")
	}
	return strings.Join(p[len(p)-2:], ".")
}

func resolve(base *url.URL, raw string) (*url.URL, bool) {
	raw = strings.TrimSpace(html.UnescapeString(raw))
	if raw == "" || raw[0] == '#' {
		return nil, false
	}
	l := strings.ToLower(raw)
	for _, p := range []string{"javascript:", "mailto:", "tel:", "data:", "blob:", "about:", "sms:"} {
		if strings.HasPrefix(l, p) {
			return nil, false
		}
	}
	u, err := base.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") {
		return nil, false
	}
	u.Fragment = ""
	return u, true
}

func queryKeys(u *url.URL) []string {
	if u.RawQuery == "" {
		return nil
	}
	var ks []string
	for k := range u.Query() {
		ks = append(ks, k)
	}
	sort.Strings(ks)
	return ks
}

func uniq(in []string) []string {
	m := map[string]struct{}{}
	var out []string
	for _, s := range in {
		if _, ok := m[s]; !ok && s != "" {
			m[s] = struct{}{}
			out = append(out, s)
		}
	}
	sort.Strings(out)
	return out
}

func fuzzURL(raw string, params []string, word string) string {
	if len(params) == 0 {
		return raw
	}
	var kv []string
	for _, p := range params {
		kv = append(kv, p+"="+word)
	}
	sep := "?"
	if strings.Contains(raw, "?") {
		sep = "&"
	}
	return raw + sep + strings.Join(kv, "&")
}

func isStatic(p string) bool { return staticExt[path.Ext(strings.ToLower(p))] }
func isAPI(u *url.URL) bool  { return reAPI.MatchString(strings.ToLower(u.Host + u.Path)) }

func classify(ct, p string) string {
	lp := strings.ToLower(p)
	switch {
	case strings.Contains(ct, "javascript") || strings.HasSuffix(lp, ".js") || strings.HasSuffix(lp, ".mjs"):
		return "js"
	case strings.Contains(ct, "json"):
		return "json"
	case strings.Contains(ct, "xml"):
		return "xml"
	case strings.Contains(ct, "html") || ct == "":
		return "html"
	case strings.HasPrefix(ct, "text/"):
		return "text"
	}
	return "other"
}

func okCandidate(s string) bool {
	if len(s) < 2 || strings.ContainsAny(s, " \t\n") {
		return false
	}
	for _, c := range s {
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') {
			return true
		}
	}
	return false
}

func findToken(v any) string {
	switch t := v.(type) {
	case map[string]any:
		for _, k := range []string{"access_token", "accessToken", "token", "jwt", "id_token", "idToken"} {
			if s, ok := t[k].(string); ok && s != "" {
				return s
			}
		}
		for _, x := range t {
			if s := findToken(x); s != "" {
				return s
			}
		}
	case []any:
		for _, x := range t {
			if s := findToken(x); s != "" {
				return s
			}
		}
	}
	return ""
}

func (cr *Crawler) logf(f string, a ...any) {
	if !cr.cfg.Quiet {
		fmt.Fprintf(os.Stderr, f+"\n", a...)
	}
}

// ───────────────────────── http ─────────────────────────

func (cr *Crawler) decorate(req *http.Request, authed bool) {
	req.Header.Set("User-Agent", cr.cfg.UA)
	req.Header.Set("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,application/json;q=0.8,*/*;q=0.7")
	if !authed {
		return
	}
	for _, h := range cr.cfg.Headers {
		if i := strings.Index(h, ":"); i > 0 {
			req.Header.Set(strings.TrimSpace(h[:i]), strings.TrimSpace(h[i+1:]))
		}
	}
	if cr.cfg.Cookie != "" {
		req.Header.Set("Cookie", cr.cfg.Cookie)
	}
	if t, _ := cr.token.Load().(string); t != "" && req.Header.Get("Authorization") == "" {
		req.Header.Set("Authorization", "Bearer "+t)
	}
}

func (cr *Crawler) login() error {
	c := cr.cfg
	data := c.LoginData
	ctype := "application/x-www-form-urlencoded"
	if c.LoginJSON {
		ctype = "application/json"
	} else if req, err := http.NewRequest("GET", c.LoginURL, nil); err == nil {
		cr.decorate(req, true)
		if resp, err := cr.client.Do(req); err == nil { // fetch login page: session cookie + CSRF hidden fields
			b, _ := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
			resp.Body.Close()
			vals, _ := url.ParseQuery(data)
			for _, tag := range reHidden.FindAllString(string(b), -1) {
				n, ok := getAttr(tag, "name")
				if !ok || n == "" {
					continue
				}
				if _, ex := vals[n]; ex {
					continue
				}
				v, _ := getAttr(tag, "value")
				vals.Set(n, v)
			}
			data = vals.Encode()
		}
	}
	req, err := http.NewRequest("POST", c.LoginURL, strings.NewReader(data))
	if err != nil {
		return err
	}
	cr.decorate(req, true)
	req.Header.Set("Content-Type", ctype)
	req.Header.Set("Referer", c.LoginURL)
	resp, err := cr.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	var j any
	if json.Unmarshal(b, &j) == nil {
		if t := findToken(j); t != "" {
			cr.token.Store(t)
		}
	}
	lu, _ := url.Parse(c.LoginURL)
	cr.loginFinal = resp.Request.URL.String()
	tok, _ := cr.token.Load().(string)
	cr.logf("[login] status=%d cookies=%d token=%v final=%s", resp.StatusCode, len(cr.client.Jar.Cookies(lu)), tok != "", resp.Request.URL)
	if c.LoginOK != "" && !strings.Contains(string(b), c.LoginOK) && !strings.Contains(resp.Request.URL.String(), c.LoginOK) {
		return fmt.Errorf("login success marker %q not found", c.LoginOK)
	}
	return nil
}

// ───────────────────────── crawl ─────────────────────────

func (cr *Crawler) inScope(u *url.URL) bool {
	h := strings.ToLower(u.Hostname())
	for _, r := range cr.roots {
		if h == r || (cr.cfg.Scope != "fqdn" && strings.HasSuffix(h, "."+r)) {
			return true
		}
	}
	return false
}

func (cr *Crawler) enqueue(u *url.URL, depth int, src string) {
	if !cr.inScope(u) {
		return
	}
	s := u.String()
	if cr.cfg.ExcludeRe != nil && cr.cfg.ExcludeRe.MatchString(s) {
		return
	}
	if _, loaded := cr.visited.LoadOrStore(s, true); loaded {
		return
	}
	if isStatic(u.Path) {
		if cr.modes["all"] {
			cr.emit(Result{URL: s, Kind: "static", Source: src})
		}
		return
	}
	if ks := queryKeys(u); len(ks) > 0 && cr.cfg.MaxVariants > 0 { // crawl-trap guard
		key := u.Host + u.Path + "?" + strings.Join(ks, ",")
		v, _ := cr.variants.LoadOrStore(key, new(int32))
		if atomic.AddInt32(v.(*int32), 1) > int32(cr.cfg.MaxVariants) {
			return
		}
	}
	cr.q.Push(Task{s, depth, src})
}

func (cr *Crawler) process(t Task) {
	if cr.limiter != nil {
		<-cr.limiter
	}
	u, err := url.Parse(t.URL)
	if err != nil {
		return
	}
	req, err := http.NewRequest("GET", t.URL, nil)
	if err != nil {
		return
	}
	cr.decorate(req, true)
	atomic.AddInt64(&cr.reqs, 1)
	resp, err := cr.client.Do(req)
	if err != nil {
		return
	}
	defer resp.Body.Close()
	final := resp.Request.URL
	if !cr.inScope(final) {
		return
	}
	if final.String() != t.URL {
		cr.visited.LoadOrStore(final.String(), true)
	}
	ct := strings.ToLower(resp.Header.Get("Content-Type"))
	kind := classify(ct, final.Path)
	body := ""
	if kind != "other" {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, cr.cfg.MaxBody))
		body = string(b)
	} else {
		io.CopyN(io.Discard, resp.Body, 32<<10)
	}

	res := Result{URL: t.URL, Method: "GET", Status: resp.StatusCode, Kind: kind, Source: t.Source, CT: ct, Params: queryKeys(u)}
	res.API = isAPI(u) || kind == "json"

	// auth diff: same URL without cookies/tokens
	if cr.cfg.Diff && resp.StatusCode < 400 {
		if areq, err := http.NewRequest("GET", t.URL, nil); err == nil {
			cr.decorate(areq, false)
			if ar, err := cr.anon.Do(areq); err == nil {
				io.CopyN(io.Discard, ar.Body, 32<<10)
				ar.Body.Close()
				if ar.StatusCode != resp.StatusCode || ar.Request.URL.Path != final.Path {
					res.AuthOnly = true
				}
			}
		}
	}
	cr.emit(res)
	if body == "" {
		return
	}

	childDepth := t.Depth + 1
	if kind == "js" {
		childDepth = t.Depth // JS files don't consume depth
	}
	canGo := childDepth <= cr.cfg.Depth
	found := func(raw string, fromCode bool) {
		nu, ok := resolve(final, raw)
		if !ok || !cr.inScope(nu) {
			return
		}
		if fromCode && isAPI(nu) {
			cr.emit(Result{URL: nu.String(), Kind: "js-endpoint", Source: t.URL, API: true, Params: queryKeys(nu)})
		}
		if canGo {
			cr.enqueue(nu, childDepth, t.URL)
		}
	}

	switch kind {
	case "xml":
		for _, m := range reLoc.FindAllStringSubmatch(body, -1) {
			found(m[1], false)
		}
		return
	case "text":
		for _, m := range reRobots.FindAllStringSubmatch(body, -1) {
			if !strings.ContainsAny(m[1], "*$") {
				found(m[1], false)
			}
		}
		return
	}

	if kind == "html" {
		for _, m := range reAttr.FindAllStringSubmatch(body, -1) {
			found(m[1]+m[2]+m[3], false)
		}
		for _, m := range reMeta.FindAllStringSubmatch(body, -1) {
			found(m[1], false)
		}
		for _, m := range reForm.FindAllStringSubmatch(body, -1) {
			action, method := final.String(), "GET"
			if a, ok := getAttr(" "+m[1], "action"); ok && a != "" {
				action = a
			}
			if mm, ok := getAttr(" "+m[1], "method"); ok && mm != "" {
				method = strings.ToUpper(mm)
			}
			au, ok := resolve(final, action)
			if !ok || !cr.inScope(au) {
				continue
			}
			var names []string
			for _, f := range reField.FindAllStringSubmatch(m[2], -1) {
				names = append(names, f[1]+f[2]+f[3])
			}
			au.RawQuery = ""
			cr.emit(Result{URL: au.String(), Method: method, Kind: "form", Source: t.URL, Params: uniq(names), API: isAPI(au)})
			if method == "GET" {
				found(action, false)
			}
		}
	}

	// endpoints & params hidden in JS / inline scripts / JSON
	for _, m := range reJSCall.FindAllStringSubmatch(body, -1) {
		found(m[1], true)
	}
	for _, m := range reJSPath.FindAllStringSubmatch(body, -1) {
		if okCandidate(m[1]) {
			found(m[1], true)
		}
	}
	for _, m := range reJSAbs.FindAllString(body, -1) {
		found(strings.TrimRight(m, ".,;)"), true)
	}

	if kind == "js" || kind == "html" {
		set := []string{}
		for _, m := range reParamQ.FindAllStringSubmatch(body, -1) {
			set = append(set, m[1])
		}
		for _, m := range reParamGet.FindAllStringSubmatch(body, -1) {
			set = append(set, m[1]+m[2])
		}
		if kind == "html" {
			for _, m := range reField.FindAllStringSubmatch(body, -1) {
				set = append(set, m[1]+m[2]+m[3])
			}
		}
		names := uniq(set)
		if len(names) > 0 {
			target, k := *final, "param"
			target.RawQuery = ""
			if kind == "js" { // JS params are site-wide hints, not tied to the .js file
				target.Path, k = "/", "js-param"
			}
			if target.Path == "" {
				target.Path = "/"
			}
			cr.emit(Result{URL: target.String(), Kind: k, Source: t.URL, Params: names})
		}
	}
}

// ───────────────────────── output ─────────────────────────

func (cr *Crawler) want(r *Result) bool {
	m := cr.modes
	switch {
	case m["all"]:
		return true
	case (m["params"] || m["names"]) && len(r.Params) > 0:
		return true
	case m["api"] && r.API:
		return true
	case m["js"] && r.Kind == "js":
		return true
	case m["forms"] && r.Kind == "form":
		return true
	case m["auth"] && r.AuthOnly:
		return true
	}
	return false
}

func (cr *Crawler) format(r Result) string {
	if cr.cfg.JSONL {
		b, _ := json.Marshal(r)
		return string(b)
	}
	u := r.URL
	switch {
	case r.Kind == "param" || r.Kind == "js-param":
		u = fuzzURL(r.URL, r.Params, cr.cfg.Fuzz)
	case r.Kind == "form" && len(r.Params) > 0:
		if r.Method == "GET" {
			u = fuzzURL(r.URL, r.Params, cr.cfg.Fuzz)
		} else {
			u = fmt.Sprintf("%s [%s: %s]", r.URL, r.Method, strings.Join(r.Params, ","))
		}
	}
	if cr.cfg.Verbose {
		tag := ""
		if r.AuthOnly {
			tag = " [auth-only]"
		}
		return fmt.Sprintf("[%d] [%s] %s%s", r.Status, r.Kind, u, tag)
	}
	return u
}

func (cr *Crawler) write(s string) {
	cr.outMu.Lock()
	cr.out.WriteString(s)
	cr.out.WriteByte('\n')
	cr.outMu.Unlock()
}

func (cr *Crawler) emit(r Result) {
	if !cr.want(&r) {
		return
	}
	if !cr.cfg.ShowAll && r.Status == 404 {
		return
	}
	if cr.modes["names"] {
		for _, p := range r.Params {
			if _, d := cr.seenOut.LoadOrStore("N|"+p, true); !d {
				cr.write(p)
			}
		}
		return
	}
	if !cr.modes["all"] && len(r.Params) > 0 && !cr.cfg.NoDedupe {
		pu, _ := url.Parse(r.URL)
		key := "P|" + r.Method + "|" + pu.Host + pu.Path + "?" + strings.Join(r.Params, ",")
		if _, d := cr.seenOut.LoadOrStore(key, true); d {
			return
		}
	}
	line := cr.format(r)
	if _, d := cr.seenOut.LoadOrStore("L|"+line, true); d {
		return
	}
	atomic.AddInt64(&cr.found, 1)
	cr.write(line)
}

// ───────────────────────── main ─────────────────────────

func main() {
	c := &Config{}
	var target, list, exclude, outFile, proxy string
	var insecure bool
	var maxMB int
	flag.StringVar(&target, "u", "", "target URL(s), comma separated")
	flag.StringVar(&list, "l", "", "file with target URLs")
	flag.IntVar(&c.Depth, "d", 3, "max crawl depth")
	flag.IntVar(&c.Conc, "c", 50, "concurrent workers")
	flag.IntVar(&c.RL, "rl", 0, "max requests per second (0 = unlimited)")
	flag.DurationVar(&c.Timeout, "timeout", 10*time.Second, "request timeout")
	flag.StringVar(&c.Mode, "m", "all", "output mode(s), comma separated: all,params,api,js,forms,names,auth")
	flag.Var(&c.Headers, "H", "custom header 'Key: Value' (repeatable)")
	flag.StringVar(&c.Cookie, "cookie", "", "cookie string, e.g. 'sid=abc; role=user'")
	flag.StringVar(&c.LoginURL, "login-url", "", "login endpoint (POST)")
	flag.StringVar(&c.LoginData, "login-data", "", "login body: 'user=a&pass=b' or raw JSON with -login-json")
	flag.BoolVar(&c.LoginJSON, "login-json", false, "send login body as JSON")
	flag.StringVar(&c.LoginOK, "login-ok", "", "text expected in login response/final URL on success")
	flag.BoolVar(&c.Diff, "diff", false, "compare with unauthenticated request, flag auth-only pages (2x requests)")
	flag.BoolVar(&c.KnownFiles, "kf", false, "also fetch robots.txt and sitemap.xml")
	flag.StringVar(&c.Scope, "fs", "rdn", "scope: rdn (domain + subdomains) | fqdn (exact host)")
	flag.StringVar(&exclude, "exclude", `(?i)(log-?out|sign-?out|logoff|/delete|/remove|/destroy|unsubscribe)`, "regex of URLs to never request")
	flag.BoolVar(&c.JSONL, "jsonl", false, "JSON lines output")
	flag.StringVar(&outFile, "o", "", "output file")
	flag.BoolVar(&insecure, "k", true, "skip TLS verification")
	flag.StringVar(&proxy, "proxy", "", "HTTP proxy URL")
	flag.StringVar(&c.UA, "ua", "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/124.0 Safari/537.36", "User-Agent")
	flag.BoolVar(&c.Verbose, "v", false, "verbose lines: [status] [kind] url")
	flag.BoolVar(&c.Quiet, "q", false, "no stderr logs")
	flag.StringVar(&c.Fuzz, "fuzz", "FUZZ", "placeholder value for discovered params")
	flag.BoolVar(&c.ShowAll, "show-404", false, "print 404 results too")
	flag.BoolVar(&c.NoDedupe, "no-dedupe", false, "don't dedupe URLs by param names")
	flag.IntVar(&c.MaxVariants, "pv", 3, "max crawled variants per path+param-names (crawl-trap guard, 0 = off)")
	flag.IntVar(&maxMB, "max-body", 5, "max body size to parse (MB)")
	flag.Parse()
	c.MaxBody = int64(maxMB) << 20
	if exclude != "" {
		c.ExcludeRe = regexp.MustCompile(exclude)
	}

	var targets []string
	for _, t := range strings.Split(target, ",") {
		if t = strings.TrimSpace(t); t != "" {
			targets = append(targets, t)
		}
	}
	if list != "" {
		f, err := os.Open(list)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		sc := bufio.NewScanner(f)
		for sc.Scan() {
			if t := strings.TrimSpace(sc.Text()); t != "" {
				targets = append(targets, t)
			}
		}
		f.Close()
	}
	if fi, _ := os.Stdin.Stat(); len(targets) == 0 && fi.Mode()&os.ModeCharDevice == 0 {
		sc := bufio.NewScanner(os.Stdin)
		for sc.Scan() {
			if t := strings.TrimSpace(sc.Text()); t != "" {
				targets = append(targets, t)
			}
		}
	}
	if len(targets) == 0 {
		flag.Usage()
		os.Exit(1)
	}

	tr := &http.Transport{
		DialContext:         (&net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
		MaxIdleConns:        2000,
		MaxIdleConnsPerHost: c.Conc,
		IdleConnTimeout:     60 * time.Second,
		TLSHandshakeTimeout: 10 * time.Second,
		TLSClientConfig:     &tls.Config{InsecureSkipVerify: insecure},
		ForceAttemptHTTP2:   true,
	}
	if proxy != "" {
		if pu, err := url.Parse(proxy); err == nil {
			tr.Proxy = http.ProxyURL(pu)
		}
	}
	jar, _ := cookiejar.New(nil)
	redir := func(req *http.Request, via []*http.Request) error {
		if len(via) >= 10 {
			return http.ErrUseLastResponse
		}
		return nil
	}
	cr := &Crawler{
		cfg:    c,
		client: &http.Client{Transport: tr, Jar: jar, Timeout: c.Timeout, CheckRedirect: redir},
		anon:   &http.Client{Transport: tr, Timeout: c.Timeout, CheckRedirect: redir},
		q:      newQueue(),
		modes:  map[string]bool{},
	}
	for _, m := range strings.Split(c.Mode, ",") {
		cr.modes[strings.TrimSpace(strings.ToLower(m))] = true
	}
	if c.RL > 0 {
		cr.limiter = time.Tick(time.Second / time.Duration(c.RL))
	}
	var w io.Writer = os.Stdout
	if outFile != "" {
		f, err := os.Create(outFile)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		defer f.Close()
		w = f
	}
	cr.out = bufio.NewWriterSize(w, 64<<10)
	go func() {
		for range time.Tick(200 * time.Millisecond) {
			cr.outMu.Lock()
			cr.out.Flush()
			cr.outMu.Unlock()
		}
	}()

	// scope roots
	var parsed []*url.URL
	for _, t := range targets {
		if !strings.Contains(t, "://") {
			t = "https://" + t
		}
		u, err := url.Parse(t)
		if err != nil || u.Host == "" {
			continue
		}
		parsed = append(parsed, u)
		h := strings.ToLower(u.Hostname())
		if c.Scope != "fqdn" {
			h = rootDomain(h)
		}
		cr.roots = append(cr.roots, h)
	}

	// authentication
	if c.LoginURL != "" {
		if err := cr.login(); err != nil {
			cr.logf("[login] FAILED: %v", err)
		}
	}

	start := time.Now()
	if cr.loginFinal != "" { // page we land on after login = authenticated seed
		if lu, err := url.Parse(cr.loginFinal); err == nil && lu.Path != "" && lu.Path != "/" {
			cr.enqueue(lu, 0, "post-login")
		}
	}
	for _, u := range parsed {
		cr.enqueue(u, 0, "seed")
		if c.KnownFiles {
			for _, p := range []string{"/robots.txt", "/sitemap.xml"} {
				if ku, ok := resolve(u, p); ok {
					cr.enqueue(ku, 0, "known-file")
				}
			}
		}
	}
	if cr.q.pending == 0 {
		return
	}

	var wg sync.WaitGroup
	for i := 0; i < c.Conc; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				t, ok := cr.q.Pop()
				if !ok {
					return
				}
				func() {
					defer func() { recover() }()
					cr.process(t)
				}()
				cr.q.Done()
			}
		}()
	}
	wg.Wait()
	cr.outMu.Lock()
	cr.out.Flush()
	cr.outMu.Unlock()
	cr.logf("[done] requests=%d results=%d time=%s", atomic.LoadInt64(&cr.reqs), atomic.LoadInt64(&cr.found), time.Since(start).Round(time.Millisecond))
}
