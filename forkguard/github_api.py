# SPDX-License-Identifier: GPL-3.0-or-later
"""Minimal GitHub REST client: ETag caching via Store, pagination, rate-limit backoff, repo download."""
from __future__ import annotations

import base64
import errno
import hashlib
import http.client
import json
import os
import re
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile
import zlib
from pathlib import Path
from typing import IO, Any

from .compliance import LICENSE_FILE
from .fingerprint import LANG_BY_EXT, SKIP_DIRS
from .store import Store

API = "https://api.github.com"
MAX_BACKOFF = 900
SOCKET_TIMEOUT = 15  # seconds for connect and for each read
ZIP_MIN_BLOBS = 10  # up to this many uncached files, single blob requests beat fetching the whole archive
CODE_SEARCH_INTERVAL = 6.5  # authenticated /search/code allows 10 requests/minute


class Pacer:
    """Minimum spacing between requests. Holds its lock while sleeping, so concurrent callers queue."""

    def __init__(self, interval: float):
        self.interval, self.last, self.lock = interval, None, threading.Lock()

    def wait(self, now, sleep) -> None:
        with self.lock:
            t = now()
            if self.last is not None and (d := self.last + self.interval - t) > 0:
                sleep(d)
                t += d
            self.last = t


# Shared by every client in the process: dashboard jobs run concurrently but share one rate limit.
CODE_SEARCH_PACER = Pacer(CODE_SEARCH_INTERVAL)


class GitHubError(Exception):
    def __init__(self, status: int, message: str):
        # status 0: no HTTP answer (network error or our own download limit)
        super().__init__(f"GitHub API {status}: {message[:200]}" if status else message[:200])
        self.status = status


def parse_link(header: str | None) -> dict[str, str]:
    return {rel: url for url, rel in re.findall(r'<([^>]+)>;\s*rel="(\w+)"', header or "")}


def git_sha(data: bytes) -> str:
    return hashlib.sha1(b"blob %d\0" % len(data) + data, usedforsecurity=False).hexdigest()


def safe_relpath(path: str) -> str | None:
    """Tree paths come from untrusted repos: refuse traversal, absolute and drive paths."""
    if not path or "\\" in path or ":" in path or path.startswith("/"):
        return None
    if any(p in ("", ".", "..") for p in path.split("/")):
        return None
    return path


class GitHub:
    def __init__(self, store: Store, token: str | None = None, base: str = API,
                 opener=urllib.request.urlopen, sleep=time.sleep, now=time.time, max_retries: int = 5,
                 code_search_pacer: Pacer | None = None):
        self.store, self.base = store, base.rstrip("/")
        self.token = token if token is not None else os.environ.get("GITHUB_TOKEN")
        self.opener, self.sleep, self.now, self.max_retries = opener, sleep, now, max_retries
        self.deadline = float("inf")  # time.monotonic() value set by download()
        self.code_search_pacer = code_search_pacer or CODE_SEARCH_PACER

    # --- transport ---
    def _url(self, path: str, params: dict | None = None) -> str:
        url = path if path.startswith("http") else self.base + path
        if params:
            url += ("&" if "?" in url else "?") + urllib.parse.urlencode(params)
        return url

    def _backoff(self, status: int, headers, body: str, attempt: int) -> float | None:
        """Seconds to wait before retrying, or None if the error is final."""
        if headers.get("retry-after"):
            return float(headers["retry-after"])
        if status in (403, 429) and headers.get("x-ratelimit-remaining") == "0":
            return max(0.0, float(headers.get("x-ratelimit-reset", 0)) - self.now()) + 1
        if status == 429 or (status == 403 and re.search(r"secondary rate limit|abuse", body, re.I)):
            return min(60 * 2 ** attempt, MAX_BACKOFF)
        if status >= 500:
            return min(2 ** attempt, 30)
        return None

    def _read(self, r: IO[bytes]) -> bytes:
        # read1 returns after one recv, so a trickling body can't outlast the deadline
        chunks = []
        while chunk := r.read1(1 << 16):
            chunks.append(chunk)
            if time.monotonic() > self.deadline:
                raise GitHubError(0, "response still incomplete at the download deadline")
        if getattr(r, "length", 0):  # unlike read(), read1() does not report a body cut short
            raise http.client.IncompleteRead(b"", r.length)
        return b"".join(chunks)

    def request(self, url: str, etag: str | None = None, read=None) -> tuple[int, dict, Any]:
        """GET with retries. Returns (status, lowercased headers, read(response)); status 304 means cache is fresh."""
        hdrs = {"Accept": "application/vnd.github+json", "User-Agent": "gh-forkguard",
                "X-GitHub-Api-Version": "2022-11-28"}
        if etag:
            hdrs["If-None-Match"] = etag
        paced = urllib.parse.urlsplit(url).path.endswith("/search/code")
        for attempt in range(self.max_retries + 1):
            if paced:  # every attempt counts against the limit, retries included
                self.code_search_pacer.wait(self.now, self.sleep)
            req = urllib.request.Request(url, headers=hdrs)
            if self.token:
                # urllib resends normal headers to redirect targets: keep the token off other hosts
                put = req.add_unredirected_header if "/zipball/" in url else req.add_header
                put("Authorization", f"Bearer {self.token}")
            try:
                with self.opener(req, timeout=SOCKET_TIMEOUT) as r:
                    return r.status, {k.lower(): v for k, v in r.headers.items()}, (read or self._read)(r)
            except urllib.error.HTTPError as e:
                try:
                    h = {k.lower(): v for k, v in (e.headers or {}).items()}
                    body = "" if e.code == 304 else e.read().decode("utf-8", "replace")
                finally:
                    e.close()
                if e.code == 304:
                    return 304, h, b""
                wait = self._backoff(e.code, h, body, attempt)
                if wait is None or attempt == self.max_retries:
                    raise GitHubError(e.code, body) from None
                if time.monotonic() + wait > self.deadline:
                    raise GitHubError(e.code, f"rate limited for {wait:.0f}s, past the download deadline") from None
                self.sleep(wait)
            except (OSError, http.client.HTTPException) as e:  # timeouts, resets, DNS, truncated bodies
                raise GitHubError(0, f"network error: {e or type(e).__name__}") from e
        raise AssertionError("unreachable")

    def get_page(self, path: str, **params) -> tuple[Any, dict[str, str]]:
        """Cached GET of one page: (json, link rels). The Link header is cached with the body."""
        url = self._url(path, params)
        cached = self.store.get_http(url)
        status, headers, body = self.request(url, cached["etag"] if cached else None)
        if status == 304 and cached:
            env = json.loads(cached["body"])
        else:
            env = {"data": json.loads(body or b"null"), "link": headers.get("link")}
            if headers.get("etag"):
                self.store.put_http(url, headers["etag"], json.dumps(env), headers.get("last-modified"))
        return env["data"], parse_link(env["link"])

    def get(self, path: str, **params) -> Any:
        return self.get_page(path, **params)[0]

    def paginate(self, path: str, max_pages: int = 10, **params):
        """Yield items across pages; search responses ({items: [...]}) are unwrapped."""
        url: str | None = self._url(path, {"per_page": 100, **params})
        for _ in range(max_pages):
            if not url:
                return
            data, links = self.get_page(url)
            yield from data["items"] if isinstance(data, dict) else data
            url = links.get("next")

    # --- endpoints ---
    def repo(self, full: str) -> dict:
        meta = self.get(f"/repos/{full}")
        self.store.put_repo(full, meta)
        return meta

    def forks(self, full: str, max_pages: int = 10) -> list[dict]:
        return list(self.paginate(f"/repos/{full}/forks", max_pages, sort="oldest"))

    def history(self, full: str) -> tuple[set[str], set[str]]:
        """Newest page of commits plus the oldest page (via rel=last), giving root-commit tree SHAs."""
        try:
            items, links = self.get_page(f"/repos/{full}/commits", per_page=100)
            if "last" in links:
                items = items + self.get(links["last"])
        except GitHubError as e:
            if e.status == 409:  # empty repository
                return set(), set()
            raise
        return {c["sha"] for c in items}, {c["commit"]["tree"]["sha"] for c in items if not c["parents"]}

    def commit(self, full: str, sha: str) -> dict:
        return self.get(f"/repos/{full}/commits/{sha}")

    def tree(self, full: str, ref: str) -> dict:
        return self.get(f"/repos/{full}/git/trees/{urllib.parse.quote(ref, safe='')}", recursive=1)

    def blob(self, full: str, sha: str) -> bytes:
        """Blobs are content-addressed, so they are cached by SHA alone and shared across forks."""
        key = f"blob:{sha}"
        if cached := self.store.get_http(key):
            return base64.b64decode(cached["body"])
        _, _, body = self.request(self._url(f"/repos/{full}/git/blobs/{sha}"))
        content = json.loads(body)["content"]
        self.store.put_http(key, sha, content.replace("\n", ""))
        return base64.b64decode(content)

    def search_code(self, query: str, max_pages: int = 1) -> list[dict]:
        return list(self.paginate("/search/code", max_pages, q=query))

    def search_repos(self, query: str, max_pages: int = 1) -> list[dict]:
        return list(self.paginate("/search/repositories", max_pages, q=query))

    def _cache_zipball(self, full: str, ref: str, wanted: dict[str, str], max_bytes: int, max_total: int) -> None:
        """Fill the blob cache for wanted {path: blob sha} from one archive request.

        Best effort: whatever the archive can't supply (too big, broken, export-ignored) is left to blob().
        Archive names are only looked up, never used as output paths."""
        def save(r: IO[bytes]) -> bool:
            n = 0
            while chunk := r.read1(1 << 16):
                n += len(chunk)
                if n > max_total or time.monotonic() > self.deadline:
                    return False
                f.write(chunk)
            return True

        with tempfile.TemporaryFile() as f:
            try:
                if not self.request(self._url(f"/repos/{full}/zipball/{urllib.parse.quote(ref)}"), read=save)[2]:
                    return
                with zipfile.ZipFile(f) as z:
                    for info in z.infolist():
                        sha = wanted.get(info.filename.partition("/")[2])  # drop the owner-repo-sha/ prefix
                        if sha is None:
                            continue
                        with z.open(info) as m:
                            data = m.read(max_bytes + 1)
                        # .gitattributes eol=crlf rewrites line endings in archives, so try the LF form too
                        for d in (data, data.replace(b"\r\n", b"\n")):
                            if git_sha(d) == sha:
                                self.store.put_http(f"blob:{sha}", sha, base64.b64encode(d).decode())
                                break
            except (GitHubError, OSError, EOFError, zipfile.BadZipFile, zlib.error, NotImplementedError, RuntimeError):
                return

    def download(self, full: str, dest: str | Path, max_files: int = 3000, max_bytes: int = 512 << 10,
                 max_total: int = 48 << 20, max_seconds: float = float("inf")) -> Path:
        """Write the default branch's files (skipping vendored dirs and large blobs) under dest.

        License and source files come first, so a repo full of data files spends its budget on those.
        The tree picks the files; their content comes from the blob cache, one zipball, or single blobs.
        Raises GitHubError once max_seconds have passed; blobs fetched so far stay cached for the next run."""
        self.deadline = time.monotonic() + max_seconds
        try:
            return self._download(full, Path(dest), max_files, max_bytes, max_total)
        finally:
            self.deadline = float("inf")

    def _download(self, full: str, dest: Path, max_files: int, max_bytes: int, max_total: int) -> Path:
        meta = self.repo(full)
        ref = meta.get("default_branch") or "HEAD"
        tree = self.tree(full, ref)
        dest.mkdir(parents=True, exist_ok=True)
        total = 0

        def priority(e: dict) -> int:
            path = str(e.get("path", ""))
            return 0 if LICENSE_FILE.match(path) else 1 if Path(path).suffix.lower() in LANG_BY_EXT else 2

        files: dict[str, str] = {}
        for e in sorted(tree.get("tree", []), key=priority):
            rel = safe_relpath(e.get("path", ""))
            if (e.get("type") != "blob" or rel is None or e.get("size", 0) > max_bytes
                    or SKIP_DIRS.intersection(rel.split("/"))):
                continue
            total += e.get("size", 0)
            if total > max_total:
                break  # shortcut: remaining (non-source) files are skipped, raise max_total for full coverage
            files[rel] = e["sha"]
            if len(files) >= max_files:
                break  # shortcut: huge repos are sampled by tree order, raise max_files for full coverage
        missing = {rel: sha for rel, sha in files.items() if not self.store.get_http(f"blob:{sha}")}
        if len(missing) > ZIP_MIN_BLOBS:
            self._cache_zipball(meta.get("full_name") or full, ref, missing, max_bytes, max_total)
        for i, (rel, sha) in enumerate(files.items()):
            if time.monotonic() > self.deadline:
                raise GitHubError(0, f"download hit its time limit with {i} of {len(files)} files")
            data = self.blob(full, sha)
            p = dest / rel
            try:
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_bytes(data)
            except OSError as e:  # a name this OS can't hold, e.g. PLUGINS next to plugins/ on Windows
                if e.errno == errno.ENOSPC:
                    raise
        return dest
