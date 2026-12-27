# Google Dorks Cheat Sheet

Google dorks are ordinary Google searches that use search operators to narrow results. In web testing and site operations, they help answer a scoped question: what has a search engine already indexed for a domain you own or are authorized to assess?

> Use these queries only against sites you own or are explicitly authorized to review. Search results can expose documents, staging hosts, and other content that was never meant to be public. Do not use operator searches to hunt for credentials, private data, or systems outside your scope.

## Contents

- [How operators work](#how-operators-work)
- [Core operators](#core-operators)
- [Combining queries](#combining-queries)
- [Authorized review workflow](#authorized-review-workflow)
- [Useful scoped queries](#useful-scoped-queries)
- [What search results can and cannot prove](#what-search-results-can-and-cannot-prove)
- [Other search engines](#other-search-engines)
- [Reducing unwanted indexing](#reducing-unwanted-indexing)
- [Common mistakes](#common-mistakes)
- [Resources](#resources)

## How operators work

A Google dork is a query plus one or more operators. Operators refine the result set. They do not scan the target server, and they do not prove that a page is currently reachable.

Rules that matter:

- Do not put a space after the colon: `site:example.com` works, `site: example.com` does not.
- Quote exact phrases: `"annual report"`.
- Scope every assessment query with `site:` or an equivalent domain limit.
- Treat results as leads. Open the URL, record the date, and confirm whether the content is still published.

Google documents `site:` and `filetype:` for site owners. Other operators such as `intitle:` and `inurl:` are widely used, but Google can change undocumented behavior without notice.

## Core operators

| Operator | Purpose | Example |
|----------|---------|---------|
| `"phrase"` | Exact phrase match | `"security contact"` |
| `-term` | Exclude a term | `jaguar -car` |
| `OR` | Match either term | `report OR summary` |
| `site:` | Limit to a domain, host, or URL prefix | `site:example.com` |
| `filetype:` | Limit to a file type | `filetype:pdf` |
| `intitle:` | Term must appear in the page title | `intitle:login` |
| `allintitle:` | All following terms must appear in the title | `allintitle: employee handbook` |
| `inurl:` | Term must appear in the URL | `inurl:docs` |
| `allinurl:` | All following terms must appear in the URL | `allinurl: api docs` |
| `intext:` | Term must appear in page text | `intext:"privacy policy"` |
| `before:` | Indexed content last updated before a date | `before:2025/01/01` |
| `after:` | Indexed content last updated after a date | `after:2026/01/01` |

Date operators accept a year or a `YYYY/MM/DD` date. Combine `after:` and `before:` for a range.

```text
site:example.com after:2025/01/01 before:2026/01/01
```

## Combining queries

Keep the domain scope in every query used for an assessment.

```text
site:example.com filetype:pdf
site:example.com intitle:"user guide"
site:docs.example.com inurl:api
site:example.com "internal use only" filetype:pdf
site:example.com -www
```

Useful combinations for a site owner or authorized tester:

| Goal | Query pattern |
|------|----------------|
| See what Google is serving for a domain | `site:example.com` |
| Check one host | `site:app.example.com` |
| Check a path prefix | `site:https://example.com/docs` |
| Find indexed PDFs | `site:example.com filetype:pdf` |
| Find indexed office documents | `site:example.com filetype:docx` |
| Find a known title | `site:example.com intitle:"reset password"` |
| Find a known path fragment | `site:example.com inurl:staging` |
| Exclude the public marketing host | `site:example.com -site:www.example.com` |

`site:` results are not a complete inventory. Google says the operator does not necessarily return every indexed URL, and large sites should not expect a full list. Search Console URL Inspection is more reliable for a specific URL.

## Authorized review workflow

1. Confirm the domains, subdomains, and brands that are in scope.
2. Record the query, date, and search engine.
3. Start with `site:` for each in-scope host.
4. Review titles, snippets, and file types for content that should not be public.
5. Open interesting URLs and confirm whether they still resolve.
6. Check whether the same content is also indexed on a staging, CDN, or document host.
7. Report the URL, the query that found it, and the exposure. Do not download or reuse sensitive files beyond what the engagement allows.
8. Recommend removal, authentication, `noindex`, or Search Console cleanup as appropriate.

Search-engine review is passive reconnaissance. It does not replace crawling, authenticated testing, or Search Console data for properties you own.

## Useful scoped queries

These examples are for reviewing a domain you control or are authorized to assess. Replace `example.com` with the in-scope domain.

### Indexed surface

```text
site:example.com
site:www.example.com
site:api.example.com
site:staging.example.com
site:dev.example.com
```

Unexpected hosts in results can mean a forgotten staging site, an old microsite, or a third-party service using your brand.

### Documents and downloads

```text
site:example.com filetype:pdf
site:example.com filetype:xlsx
site:example.com filetype:docx
site:example.com filetype:csv
site:example.com filetype:txt
```

Review document titles and snippets for drafts, customer lists, network diagrams, or other material that should not be public.

### Titles, paths, and leftover content

```text
site:example.com intitle:"index of"
site:example.com inurl:backup
site:example.com inurl:old
site:example.com inurl:test
site:example.com "lorem ipsum"
site:example.com "under construction"
```

Directory listings, backup paths, and placeholder pages are useful findings when they appear on an in-scope host. Confirm them in a browser before reporting.

### Login and support pages

```text
site:example.com intitle:login
site:example.com inurl:signin
site:example.com intitle:"admin"
```

Finding a login page is not itself a vulnerability. Use the result to inventory authentication entry points for later testing.

### Time-bounded review

```text
site:example.com after:2026/01/01
site:example.com filetype:pdf after:2025/06/01
```

Date filters help check whether recently published files were indexed.

## What search results can and cannot prove

| Observation | What it means | What it does not mean |
|-------------|---------------|------------------------|
| A URL appears in Google | Google indexed or is serving that URL | The page is currently public, or the finding is exploitable |
| A URL does not appear | Google did not return it for that query | The page does not exist |
| A snippet shows sensitive text | Google stored that text at crawl time | The live page still contains it |
| `site:` returns few URLs | The query was limited or incomplete | The site has only those pages |
| A PDF is indexed | The file was crawlable at some point | The file is linked from the homepage |

Always verify live status, authentication, and content. Cached snippets can lag behind the current site.

## Other search engines

The same idea works on other engines, with different operators and coverage.

| Engine | Domain limit | Notes |
|--------|--------------|-------|
| Google | `site:example.com` | Broad coverage; incomplete inventories |
| Bing | `site:example.com` | Useful second opinion |
| DuckDuckGo | `site:example.com` | Syntax is similar for basic scoping |

Do not automate high-volume queries against a search engine in violation of its terms. For properties you own, Search Console and server logs are better sources of truth.

## Reducing unwanted indexing

If a review finds content that should not be public:

1. Remove the file or require authentication.
2. Return `404` or `410` for content that is gone.
3. Use `noindex` when the page must remain reachable but should not appear in search results.
4. Do not rely on `robots.txt` alone to hide sensitive URLs. A disallowed URL can still be indexed if other pages link to it, and the path remains visible in `robots.txt`.
5. Use Google Search Console Removals for a temporary block on a property you own, then make the removal permanent.
6. Recheck with `site:` and URL Inspection after Google recrawls.

Sensitive data should not be published and then hidden with `noindex`. Remove or protect the content.

## Common mistakes

| Mistake | Better approach |
|---------|-----------------|
| Searching without `site:` | Always scope assessment queries to in-scope domains |
| Treating `site:` as a full crawl | Combine search review with crawling and Search Console |
| Reporting a snippet without opening the URL | Confirm the live page and capture evidence allowed by the engagement |
| Using `robots.txt` to conceal secrets | Remove or authenticate the content |
| Collecting files from out-of-scope domains | Stop and stay inside the written scope |
| Assuming undocumented operators always work | Prefer documented operators and verify results |

## Resources

- [Google Search Help: Refine Google searches](https://support.google.com/websearch/answer/2466433)
- [Google Search Central: Debugging with search operators](https://developers.google.com/search/docs/monitor-debug/search-operators)
- [Google Search Central: `site:` operator](https://developers.google.com/search/docs/monitor-debug/search-operators/all-search-site)
- [Google Search Console Removals tool](https://support.google.com/webmasters/answer/9689846)
- [OWASP WSTG: Search engine discovery reconnaissance](https://owasp.org/www-project-web-security-testing-guide/v42/4-Web_Application_Security_Testing/01-Information_Gathering/01-Conduct_Search_Engine_Discovery_Reconnaissance_for_Information_Leakage)
- [Web testing techniques cheat sheet](./techniques.md)
