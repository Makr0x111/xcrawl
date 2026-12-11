# xcrawl

**xcrawl** is a concurrent web crawler written in Go. It is designed for
authorized web application reconnaissance and attack-surface discovery.

It crawls pages within a configured scope and extracts useful
information for security testing, including URLs, query parameters, HTML
forms, JavaScript files, and API-like endpoints. It supports
authenticated crawling, configurable concurrency, request-rate limiting,
proxying, and several output modes.

> **Important:** xcrawl is a discovery tool, not a vulnerability
> scanner. It does not prove that an endpoint is vulnerable to SQL
> injection, XSS, IDOR, SSRF, or other security issues. Use the
> collected results as input for manual testing and authorized security
> tools.

## Contents

-   [Features](#features)
-   [Requirements](#requirements)
-   [Installation](#installation)
-   [Quick start](#quick-start)
-   [Command-line options](#command-line-options)
-   [Output modes](#output-modes)
-   [Authenticated crawling](#authenticated-crawling)
-   [Scope and crawl behavior](#scope-and-crawl-behavior)
-   [Examples](#examples)
-   [Output files](#output-files)
-   [Limitations](#limitations)
-   [Troubleshooting](#troubleshooting)
-   [Responsible use](#responsible-use)

## Features

-   Concurrent crawling using a configurable worker pool.
-   Breadth-first crawling up to a configurable depth.
-   URL and parameter discovery.
-   HTML form discovery, including form methods and fields.
-   JavaScript file discovery and regex-based extraction of endpoint and
    parameter-like strings.
-   API endpoint discovery, including common API path patterns and
    references found in JavaScript.
-   Authenticated crawling using a login endpoint, cookies, or custom
    headers.
-   Optional comparison against unauthenticated responses to identify
    potentially authentication-only pages.
-   Crawl-trap protection by limiting URL variants for the same path and
    parameter-name set.
-   Domain-scope control: registered-domain scope or exact-host scope.
-   Optional `robots.txt` and `sitemap.xml` fetching.
-   Request-rate limiting, custom User-Agent, proxy support, and
    configurable timeout.
-   Plain-text and JSON Lines output.

## Requirements

-   Go installed and available in your `PATH`.
-   Network access to the authorized target.
-   Permission to crawl the target application.

Check your Go installation:

``` bash
go version
```

## Installation

Clone the repository:

``` bash
git clone https://github.com/Makr0x111/xcrawl.git
cd xcrawl
```

Build the binary:

``` bash
go build -ldflags="-s -w" -o xcrawl .
```

On Linux or macOS, run:

``` bash
./xcrawl -h
```

On Windows, build with:

``` cmd
go build -ldflags="-s -w" -o xcrawl.exe .
```

Then display the help:

``` cmd
xcrawl.exe -h
```

## Quick start

Run a basic crawl against an authorized target:

``` bash
./xcrawl -u https://example.com
```

Limit the crawl depth and concurrency:

``` bash
./xcrawl -u https://example.com -d 2 -c 10
```

Show verbose request results:

``` bash
./xcrawl -u https://example.com -d 2 -c 10 -v
```

Save results to a file:

``` bash
./xcrawl -u https://example.com -d 3 -o results.txt
```

Collect selected discovery results:

``` bash
./xcrawl -u https://example.com -m params,api,js,forms
```

Use only these examples with systems you own or are explicitly
authorized to test. Replace `example.com` with your in-scope target.

## Command-line options

The following options are exposed by `xcrawl -h`.

  ---------------------------------------------------------------------------
  Option                                     Default Description
  --------------------- ---------------------------- ------------------------
  `-u`                                           --- Target URL or
                                                     comma-separated target
                                                     URLs.

  `-l`                                           --- Read target URLs from a
                                                     file.

  `-d`                                           `3` Maximum crawl depth.

  `-c`                                          `50` Number of concurrent
                                                     workers.

  `-m`                                         `all` Output mode(s),
                                                     comma-separated. See
                                                     [Output
                                                     modes](#output-modes).

  `-o`                                           --- Write output to a file.

  `-jsonl`                                   `false` Emit JSON Lines output.

  `-v`                                       `false` Print verbose lines
                                                     containing status,
                                                     result kind, and URL.

  `-q`                                       `false` Suppress stderr logs.

  `-H`                                           --- Add a custom HTTP
                                                     header. Can be repeated.

  `-cookie`                                      --- Set a Cookie header
                                                     value.

  `-ua`                     built-in browser-like UA Set the User-Agent
                                                     header.

  `-proxy`                                       --- Use an HTTP proxy URL.

  `-timeout`                                   `10s` Request timeout.

  `-rl`                                          `0` Maximum requests per
                                                     second; `0` means
                                                     unlimited.

  `-max-body`                                 `5` MB Maximum response-body
                                                     size parsed by the
                                                     crawler.

  `-fs`                                        `rdn` Scope: `rdn` for the
                                                     registered domain and
                                                     its subdomains, or
                                                     `fqdn` for the exact
                                                     host.

  `-fuzz`                                     `FUZZ` Placeholder used for
                                                     discovered parameter
                                                     values in output.

  `-pv`                                          `3` Maximum crawled variants
                                                     per path and
                                                     parameter-name set; `0`
                                                     disables this guard.

  `-no-dedupe`                               `false` Disable URL
                                                     deduplication by
                                                     parameter names.

  `-exclude`                 built-in safety pattern Regex matching URLs that
                                                     should not be requested.

  `-show-404`                                `false` Include 404 responses in
                                                     output.

  `-kf`                                      `false` Also fetch `robots.txt`
                                                     and `sitemap.xml`.

  `-diff`                                    `false` Compare with an
                                                     unauthenticated request;
                                                     this can double the
                                                     number of requests.

  `-login-url`                                   --- Login endpoint to which
                                                     the login request is
                                                     sent using POST.

  `-login-data`                                  --- Login body as form data
                                                     or raw JSON when
                                                     `-login-json` is
                                                     enabled.

  `-login-json`                              `false` Send login data as JSON.

  `-login-ok`                                    --- Text expected in the
                                                     login response or final
                                                     URL to help identify
                                                     successful login.

  `-k`                                        `true` Skip TLS certificate
                                                     verification.
  ---------------------------------------------------------------------------

### Important option notes

**TLS verification (`-k`):** The help output indicates that certificate
verification is skipped by default. This weakens HTTPS certificate
validation and can expose the connection to interception. Prefer
enabling certificate verification if the implementation provides a
supported way to do so. Do not assume that HTTPS is fully verified while
this option is enabled.

**Request rate (`-rl`):** Use a conservative rate on production-like
systems. A high worker count does not mean the target should receive
unlimited traffic.

**Exclusion regex (`-exclude`):** The default pattern excludes URLs
containing logout/signout/logoff and destructive-looking paths such as
`/delete`, `/remove`, and `/destroy`, as well as unsubscribe URLs.
Review any custom pattern carefully. Do not remove these protections
unless you understand the consequences and have explicit authorization.

## Output modes

The `-m` option accepts one mode or a comma-separated combination.

  -----------------------------------------------------------------------
  Mode                                What it reports
  ----------------------------------- -----------------------------------
  `all`                               All supported discovery results.
                                      This is the default.

  `params`                            URLs containing parameters,
                                      discovered forms, and
                                      parameter-like values found in
                                      JavaScript. Discovered parameter
                                      values use the configured
                                      placeholder, normally `FUZZ`.

  `names`                             Unique parameter names, useful when
                                      building a parameter wordlist.

  `api`                               API-like endpoints, including
                                      common API paths, JSON-related
                                      endpoints, GraphQL references, and
                                      endpoints found in JavaScript.

  `js`                                JavaScript file URLs.

  `forms`                             Discovered HTML forms, including
                                      their methods and fields.

  `auth`                              Pages identified as potentially
                                      available only after
                                      authentication. Use with `-diff`.
  -----------------------------------------------------------------------

Examples:

``` bash
# Parameter-related results
./xcrawl -u https://example.com -m params

# Unique parameter names
./xcrawl -u https://example.com -m names

# API endpoint discovery
./xcrawl -u https://example.com -m api

# JavaScript files
./xcrawl -u https://example.com -m js

# Forms
./xcrawl -u https://example.com -m forms

# Combine multiple modes
./xcrawl -u https://example.com -m params,api,js,forms
```

### Understanding `FUZZ`

For example, a discovered URL such as:

``` text
https://example.com/products?id=42
```

may be represented in parameter output as:

``` text
https://example.com/products?id=FUZZ
```

`FUZZ` is only a placeholder. It does not mean that xcrawl automatically
sends fuzzing payloads or tests the parameter for vulnerabilities.
Change the placeholder with `-fuzz` if needed:

``` bash
./xcrawl -u https://example.com -m params -fuzz INJECT_HERE
```

## Authenticated crawling

Some applications expose useful pages only after login. xcrawl supports
several authentication approaches.

### 1. Form-based login

Provide the login endpoint and URL-encoded form body:

``` bash
./xcrawl \
  -u https://example.com \
  -login-url https://example.com/login \
  -login-data 'username=testuser&password=testpass' \
  -d 3 \
  -m all
```

Use the parameter names expected by the application's login form. If the
login flow requires additional fields, include them in the body where
appropriate.

### 2. JSON login

For a JSON-based login endpoint, add `-login-json` and provide a JSON
body:

``` bash
./xcrawl \
  -u https://example.com \
  -login-url https://example.com/api/login \
  -login-json \
  -login-data '{"username":"testuser","password":"testpass"}' \
  -d 3
```

The implementation is described as detecting a JWT in the login response
and using it as a Bearer token. Verify this behavior against the target
application's actual authentication response; token formats and response
structures vary.

### 3. Existing cookie

If you already have an authorized session cookie:

``` bash
./xcrawl \
  -u https://example.com \
  -cookie 'sessionid=YOUR_SESSION_VALUE' \
  -d 3
```

### 4. Custom headers

Use `-H` to add headers. Repeat the option to provide more than one:

``` bash
./xcrawl \
  -u https://example.com \
  -H 'Authorization: Bearer YOUR_TOKEN' \
  -H 'X-Custom-Header: value' \
  -d 3
```

You can combine cookies and custom headers when the application requires
them.

### 5. Check login success

Use `-login-ok` to provide text expected in the login response or final
URL:

``` bash
./xcrawl \
  -u https://example.com \
  -login-url https://example.com/login \
  -login-data 'username=testuser&password=testpass' \
  -login-ok 'Welcome'
```

Choose a success marker that is reliably present only after successful
authentication. A weak marker can lead to incorrect conclusions.

### 6. Find potentially authenticated-only pages

Use `-diff` to compare authenticated crawling with an unauthenticated
request:

``` bash
./xcrawl \
  -u https://example.com \
  -login-url https://example.com/login \
  -login-data 'username=testuser&password=testpass' \
  -m auth \
  -diff \
  -v
```

The comparison may flag pages as `[auth-only]` when the authenticated
and unauthenticated responses differ according to the crawler's
comparison logic.

**Request impact:** `-diff` makes additional unauthenticated requests
and can approximately double request volume. Use a lower concurrency or
request rate when necessary.

## Scope and crawl behavior

### Registered-domain scope vs exact-host scope

By default, `-fs rdn` allows the registered domain and its subdomains.
For example, a crawl starting at `app.example.com` may include other
hosts under `example.com`, subject to the crawler's scope logic.

Use exact-host scope when you want to stay on the original hostname:

``` bash
./xcrawl -u https://app.example.com -fs fqdn
```

Use `-fs rdn` only when all included subdomains are in scope and
authorized.

### Crawl depth

`-d` controls how deeply the crawler follows discovered links:

``` bash
# Shallow crawl
./xcrawl -u https://example.com -d 1

# Deeper crawl
./xcrawl -u https://example.com -d 4
```

A greater depth can discover more pages, but it can also increase
request volume and crawl duration.

### Crawl-trap protection

Some applications generate many URLs that differ only by parameter
values:

``` text
/products?id=1
/products?id=2
/products?id=3
```

The `-pv` option limits how many variants are crawled for a given path
and parameter-name set:

``` bash
./xcrawl -u https://example.com -pv 3
```

Set `-pv 0` to disable this protection. Disabling it can cause very
large crawls on parameter-heavy applications.

### Robots and sitemap files

Use `-kf` to also fetch `robots.txt` and `sitemap.xml`:

``` bash
./xcrawl -u https://example.com -kf
```

These files can reveal additional paths, but their contents should not
be treated as proof that a path is accessible or in scope.

## Examples

### Crawl several starting URLs

``` bash
./xcrawl -u 'https://example.com,https://docs.example.com' -d 2
```

Only include hosts that are explicitly in scope.

### Read targets from a file

Create `targets.txt`:

``` text
https://example.com
https://app.example.com
```

Run:

``` bash
./xcrawl -l targets.txt -d 2 -c 10
```

### Limit request rate

``` bash
./xcrawl -u https://example.com -c 10 -rl 5
```

This configures up to 10 workers and a maximum request rate of 5
requests per second, according to the tool's rate-limiting
implementation.

### Use a proxy

``` bash
./xcrawl -u https://example.com -proxy http://127.0.0.1:8080
```

For example, this can route traffic through a local intercepting proxy
for authorized inspection.

### Use a custom User-Agent

``` bash
./xcrawl -u https://example.com -ua 'AuthorizedSecurityAssessment/1.0'
```

### Exclude additional paths

``` bash
./xcrawl \
  -u https://example.com \
  -exclude '(?i)(logout|signout|admin/delete|dangerous-action)'
```

The supplied regular expression replaces or configures the exclusion
pattern according to the implementation. Test custom expressions
carefully before running a large crawl.

### Include 404 responses

``` bash
./xcrawl -u https://example.com -show-404 -v
```

### Increase the response-body parsing limit

``` bash
./xcrawl -u https://example.com -max-body 10
```

The value is in megabytes.

### Quiet mode

``` bash
./xcrawl -u https://example.com -q -o results.txt
```

### JSON Lines output

``` bash
./xcrawl -u https://example.com -jsonl -o results.jsonl
```

JSON Lines writes one JSON record per line, which is convenient for
processing with scripts and command-line tools. The exact record fields
depend on the implementation.

## Output files

Use `-o` to save results:

``` bash
./xcrawl -u https://example.com -m all -o xcrawl-results.txt
```

For JSON Lines:

``` bash
./xcrawl -u https://example.com -m all -jsonl -o xcrawl-results.jsonl
```

Keep raw crawl output with the assessment notes. Before testing
discovered endpoints, normalize and review the results, remove
out-of-scope URLs, and avoid treating every discovered URL as safe to
request.

## Limitations

-   **No JavaScript execution:** JavaScript analysis is regex-based. The
    crawler does not execute application JavaScript or reproduce a real
    browser environment. Routes created only at runtime by a single-page
    application may be missed.
-   **No headless browser:** Browser-rendered content, client-side
    navigation, and interactions that require a browser may not be
    discovered.
-   **Forms are discovery results:** Forms are identified and reported;
    form submission is not part of the described crawling workflow.
-   **Not a vulnerability scanner:** Discovery of a parameter or
    endpoint does not establish that it is vulnerable.
-   **Authentication varies by application:** Complex login flows
    involving MFA, CAPTCHA, JavaScript challenges, or unusual token
    exchange may require a manually obtained cookie or custom headers.
-   **Heuristic API detection:** API identification is based on patterns
    and extracted references. It may produce false positives and miss
    unusual endpoint naming schemes.
-   **Scope is important:** Registered-domain scope can include
    subdomains you did not intend to test. Use exact-host scope or an
    appropriate exclusion rule when needed.
-   **Response-size limit:** Content larger than the configured parsing
    limit may not be fully analyzed.
-   **TLS verification:** The displayed help reports that certificate
    verification is skipped by default. Treat this as a security
    trade-off and review the implementation/configuration before using
    xcrawl with sensitive credentials.

## Troubleshooting

### `go: command not found`

Install Go and ensure its installation directory is available in your
`PATH`:

``` bash
go version
```

### No results are found

-   Confirm the target is reachable.
-   Check that the starting URL includes the correct scheme (`http://`
    or `https://`).
-   Increase `-d` carefully.
-   Try `-v` to inspect status and discovered result kinds.
-   Check whether the target requires authentication.
-   Confirm that the target and any discovered subdomains are in scope.

### Authenticated pages are missing

-   Verify the login endpoint and request body.
-   Confirm the field names and content type expected by the
    application.
-   Try an authorized session cookie with `-cookie`.
-   Add required headers with `-H`.
-   Use a reliable `-login-ok` marker.
-   Remember that complex browser-based login flows may not be
    supported.

### Crawl takes too long

-   Reduce `-d`.
-   Reduce `-c` if the server is slow or rate-limiting requests.
-   Set a suitable `-rl`.
-   Use a narrower scope such as `-fs fqdn`.
-   Keep crawl-trap protection enabled with a sensible `-pv` value.

### Git reports line-ending warnings on Windows

Warnings about LF and CRLF line endings are generally informational.
They do not necessarily indicate a problem with the Go source code.
Consider adding a `.gitattributes` file if you want consistent line
endings across platforms.

## Responsible use

xcrawl is intended for authorized security testing, asset discovery, and
application reconnaissance.

-   Only crawl systems you own or have explicit permission to assess.
-   Confirm the authorized scope before using `-fs rdn` or multiple
    targets.
-   Use conservative concurrency and request-rate settings.
-   Avoid destructive actions and preserve the default exclusion of
    logout and destructive-looking paths.
-   Protect session cookies, credentials, and output files as sensitive
    assessment data.
-   Do not publish tokens, cookies, private endpoints, or customer data
    in issues or repository examples.
-   Follow the target organization's rules of engagement and applicable
    laws.

## License

Add your chosen license here before distributing the project. Until a
license is included, do not assume that others have permission to reuse,
modify, or redistribute the code.
