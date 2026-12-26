const DESKTOP_TOKEN_HEADER = "X-NoSignal-Desktop-Token";

let cachedDesktopToken: string | null = null;
let tokenInitialized = false;

function readAndScrubDesktopToken(): string | null {
  if (tokenInitialized) return cachedDesktopToken;
  tokenInitialized = true;
  if (typeof window === "undefined") return null;
  try {
    const params = new URLSearchParams(window.location.search);
    const raw = params.get("desktop_token");
    if (raw && raw.trim().length >= 32) {
      cachedDesktopToken = raw.trim();
      params.delete("desktop_token");
      const remaining = params.toString();
      const cleanUrl = `${window.location.pathname}${remaining ? `?${remaining}` : ""}${window.location.hash || ""}`;
      window.history.replaceState(null, "", cleanUrl);
    }
  } catch {
    // non-fatal
  }
  return cachedDesktopToken;
}

// Capture and scrub immediately at module load before any subresource or fetch fires.
readAndScrubDesktopToken();

export function getDesktopEmbedToken(): string | null {
  return readAndScrubDesktopToken();
}

export function isEmbeddedInDesktopApp(): boolean {
  if (typeof window === "undefined") return false;
  return window.parent !== window && Boolean(readAndScrubDesktopToken());
}

/**
 * In Tauri v2 desktop shells (WKWebView / WebView2 / WebKitGTK), `<a target="_blank">` inside
 * an embedded iframe can be silently dropped. When running inside the Desktop app iframe, notify
 * the parent shell via `postMessage` so it routes viewer links to an in-app tab or opens native
 * windows/docs cleanly. In a standalone browser, returns false so normal `target="_blank"` runs.
 */
export function openInDesktopOrBlank(
  event: { preventDefault: () => void },
  url: string,
  title?: string
): boolean {
  if (!isEmbeddedInDesktopApp()) return false;
  event.preventDefault();
  try {
    window.parent.postMessage(
      {
        type: "nosignal:open-url",
        url,
        title: title || "",
      },
      "*"
    );
  } catch {
    // non-fatal
  }
  return true;
}

export function withDesktopTokenHeaders(
  headers?: HeadersInit
): Record<string, string> {
  const out: Record<string, string> = {};
  if (headers) {
    if (headers instanceof Headers) {
      headers.forEach((v, k) => {
        out[k] = v;
      });
    } else if (Array.isArray(headers)) {
      for (const [k, v] of headers) {
        out[k] = v;
      }
    } else {
      Object.assign(out, headers);
    }
  }
  const tok = readAndScrubDesktopToken();
  if (tok) {
    out[DESKTOP_TOKEN_HEADER] = tok;
  }
  return out;
}
