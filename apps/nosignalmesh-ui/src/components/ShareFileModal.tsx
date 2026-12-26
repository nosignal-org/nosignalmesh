import { useEffect, useMemo, useState, type FormEvent } from "react";
import { Alert, AlertDescription } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { IconAlert, IconCheck, IconCopy, IconDownload, IconLink, IconShare } from "@/components/icons";
import { openInDesktopOrBlank } from "@/lib/desktopToken";
import { formatBytes } from "@/lib/utils";
import type { InventoryArchive } from "@/types";

interface ShareFileModalProps {
  archive: InventoryArchive | null;
  endpointId: string;
  apiFetch: (url: string, options?: RequestInit) => Promise<Response>;
  onClose: () => void;
  onMetadataSaved: () => void;
}

function sanitizeShareSvg(raw: string): string {
  try {
    const parsed = new DOMParser().parseFromString(raw, "image/svg+xml");
    const root = parsed.documentElement;
    if (!root || root.tagName.toLowerCase() !== "svg") return "";
    root.setAttribute("role", "img");
    root.setAttribute("aria-label", "Offline file share QR code");
    root.querySelectorAll("script, foreignObject").forEach((el) => el.remove());
    return new XMLSerializer().serializeToString(root);
  } catch {
    return "";
  }
}

export function ShareFileModal({
  archive,
  endpointId,
  apiFetch,
  onClose,
  onMetadataSaved,
}: ShareFileModalProps) {
  const [ticketUri, setTicketUri] = useState("");
  const [qrSvg, setQrSvg] = useState("");
  const [qrMeta, setQrMeta] = useState("");
  const [qrErr, setQrErr] = useState("");
  const [dropUrl, setDropUrl] = useState("");
  const [dropBusy, setDropBusy] = useState(false);
  const [dropErr, setDropErr] = useState("");
  const [catalogJson, setCatalogJson] = useState("");
  const [copiedKey, setCopiedKey] = useState<string | null>(null);

  // Collapsible metadata editor
  const [metaTitle, setMetaTitle] = useState("");
  const [metaDesc, setMetaDesc] = useState("");
  const [metaCategory, setMetaCategory] = useState("");
  const [metaTags, setMetaTags] = useState("");
  const [metaLicense, setMetaLicense] = useState("");
  const [metaAuthor, setMetaAuthor] = useState("");
  const [metaVisibility, setMetaVisibility] = useState<"link_only" | "catalog">("link_only");
  const [metaSaving, setMetaSaving] = useState(false);
  const [metaFeedback, setMetaFeedback] = useState<{ text: string; tone: "ok" | "err" } | null>(null);

  useEffect(() => {
    if (!archive) return;
    let active = true;
    setTicketUri(archive.ticket || "");
    setQrSvg("");
    setQrMeta("Generating offline QR…");
    setQrErr("");
    setDropUrl("");
    setDropErr("");
    setCopiedKey(null);
    setMetaFeedback(null);
    setMetaTitle(archive.title || archive.filename);
    setMetaDesc(archive.description || "");
    setMetaCategory(archive.category || archive.file_kind || "");
    setMetaTags((archive.tags || []).join(", "));
    setMetaLicense(archive.license || "");
    setMetaAuthor(archive.author || "");
    setMetaVisibility(archive.visibility === "catalog" ? "catalog" : "link_only");

    (async () => {
      const enc = encodeURIComponent(archive.filename);
      const [qrRes, inspRes, bsRes] = await Promise.allSettled([
        apiFetch(`/api/mesh/files/${enc}/qr?mode=blob&format=json&size=220`),
        apiFetch(`/api/mesh/files/${enc}/inspect`),
        apiFetch("/sidecar/bootstrap"),
      ]);
      if (!active) return;

      let resolvedUri = archive.ticket || "";
      if (qrRes.status === "fulfilled" && qrRes.value.ok) {
        const data = await qrRes.value.json().catch(() => null);
        if (data?.uri) {
          resolvedUri = String(data.uri);
          setTicketUri(resolvedUri);
        }
        if (data?.svg) {
          const clean = sanitizeShareSvg(String(data.svg));
          if (clean) setQrSvg(clean);
        }
        const ver = data?.qr_version ? `QR v${data.qr_version}` : "QR";
        const bytes = data?.bytes != null ? `${data.bytes} B` : "";
        setQrMeta([ver, bytes].filter(Boolean).join(" · "));
      } else {
        setQrErr("QR unavailable until file is indexed.");
        setQrMeta("Pending");
      }

      if (inspRes.status === "fulfilled" && inspRes.value.ok) {
        const info = await inspRes.value.json().catch(() => null);
        if (info?.ticket && !resolvedUri) {
          resolvedUri = String(info.ticket);
          setTicketUri(resolvedUri);
        }
        const m = info?.metadata || info;
        if (m) {
          if (m.title) setMetaTitle(String(m.title));
          if (m.description) setMetaDesc(String(m.description));
          if (m.category) setMetaCategory(String(m.category));
          if (Array.isArray(m.tags)) setMetaTags(m.tags.join(", "));
          if (m.license) setMetaLicense(String(m.license));
          if (m.author) setMetaAuthor(String(m.author));
          if (m.visibility === "catalog" || m.visibility === "link_only") {
            setMetaVisibility(m.visibility);
          }
        }
      }

      // Build signed catalog entry snippet
      let entryObj: Record<string, unknown> | null = null;
      if (bsRes.status === "fulfilled" && bsRes.value.ok) {
        const bs = await bsRes.value.json().catch(() => null);
        const found = Array.isArray(bs?.entries)
          ? bs.entries.find((e: { filename?: string }) => e.filename === archive.filename)
          : null;
        if (found) {
          entryObj = {
            schema: bs.schema || "openmapzim.bootstrap.v1",
            signer_endpoint_id: bs.signer_endpoint_id || endpointId || undefined,
            signature_alg: bs.signature_alg || "ed25519",
            signature: bs.signature || undefined,
            entry: found,
          };
        }
      }
      if (!entryObj) {
        entryObj = {
          filename: archive.filename,
          blake3_root: archive.blake3_root || "",
          size_bytes: archive.size_bytes || 0,
          endpoint_id: endpointId || "",
          ticket: resolvedUri,
          title: archive.title || archive.filename,
          mime_type: archive.mime_type || "application/octet-stream",
          visibility: archive.visibility || "link_only",
        };
      }
      setCatalogJson(JSON.stringify(entryObj, null, 2));
    })();

    return () => {
      active = false;
    };
  }, [archive, apiFetch, endpointId]);

  const fallbackFormat = useMemo(() => {
    if (!archive) return "any";
    const lower = archive.filename.toLowerCase();
    if (lower.endsWith(".zim")) return "zim";
    if (lower.endsWith(".mbtiles")) return "mbtiles";
    if (lower.endsWith(".gpx")) return "gpx";
    if (lower.endsWith(".kml")) return "kml";
    return "any";
  }, [archive]);

  if (!archive) return null;

  async function handleCopy(key: string, text: string) {
    if (!text || !navigator.clipboard) return;
    try {
      await navigator.clipboard.writeText(text);
      setCopiedKey(key);
      setTimeout(() => setCopiedKey((cur) => (cur === key ? null : cur)), 1400);
    } catch {
      // clipboard denied
    }
  }

  function handleDownloadSvg() {
    if (!qrSvg || !archive) return;
    const blob = new Blob([qrSvg], { type: "image/svg+xml;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `${archive.filename.replace(/[^a-zA-Z0-9._-]+/g, "-")}.qr.svg`;
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }

  async function handleCreateDropLink() {
    if (!archive) return;
    setDropBusy(true);
    setDropErr("");
    try {
      const resp = await apiFetch("/api/mesh/manifests", {
        method: "POST",
        body: JSON.stringify({
          schema: "nosignalmaps.mission-manifest.v1",
          manifest_version: 1,
          mission_name: metaTitle.trim() || archive.title || archive.filename,
          created_at: new Date().toISOString(),
          share_scope: "manifest_only",
          aoi: { mode: "full_pack" },
          packs: [
            {
              filename: archive.filename,
              layer: archive.file_kind || "other",
              format: fallbackFormat,
              blake3_root: archive.blake3_root || "",
              size_bytes: archive.size_bytes || 0,
            },
          ],
        }),
      });
      const data = await resp.json().catch(() => ({}));
      if (!resp.ok) {
        setDropErr(String(data.error || `Could not create /drop link (HTTP ${resp.status})`));
        return;
      }
      const root = data.manifest_root || data.root || "";
      const relPath = data.drop_url || (root ? `/drop/${root}` : "");
      if (relPath) {
        const full = relPath.startsWith("http")
          ? relPath
          : `${window.location.origin}${relPath.startsWith("/") ? relPath : `/${relPath}`}`;
        setDropUrl(full);
      } else {
        setDropErr("Manifest published, but no /drop URL returned.");
      }
    } catch {
      setDropErr("Network error creating captive /drop link.");
    } finally {
      setDropBusy(false);
    }
  }

  async function handleSaveMetadata(e: FormEvent) {
    e.preventDefault();
    if (!archive) return;
    setMetaSaving(true);
    setMetaFeedback(null);
    const tags = metaTags
      .split(",")
      .map((s) => s.trim())
      .filter(Boolean)
      .slice(0, 12);
    try {
      const resp = await apiFetch(
        `/api/mesh/files/${encodeURIComponent(archive.filename)}/metadata`,
        {
          method: "PUT",
          body: JSON.stringify({
            title: metaTitle.trim() || undefined,
            description: metaDesc.trim() || undefined,
            category: metaCategory.trim() || undefined,
            tags,
            license: metaLicense.trim() || undefined,
            author: metaAuthor.trim() || undefined,
            visibility: metaVisibility,
          }),
        }
      );
      const data = await resp.json().catch(() => ({}));
      if (!resp.ok) {
        setMetaFeedback({
          text: String(data.error || `Save failed (HTTP ${resp.status})`),
          tone: "err",
        });
      } else {
        setMetaFeedback({ text: "Metadata saved (nosignalmesh.item-meta.v1).", tone: "ok" });
        onMetadataSaved();
      }
    } catch {
      setMetaFeedback({ text: "Network error saving metadata.", tone: "err" });
    } finally {
      setMetaSaving(false);
    }
  }

  return (
    <div
      id="share-file-modal"
      data-testid="share-file-modal"
      className="fixed inset-0 z-50 bg-black/75 flex items-center justify-center p-4 overflow-y-auto"
      role="dialog"
      aria-modal="true"
      aria-labelledby="share-modal-title"
      onClick={(e) => {
        if (e.target === e.currentTarget) onClose();
      }}
    >
      <div className="w-full max-w-[680px] rounded-[10px] border border-border-strong bg-card shadow-2xl overflow-hidden my-auto">
        <div className="flex items-center justify-between gap-3 px-4 py-3 border-b border-border">
          <div className="min-w-0">
            <h2 id="share-modal-title" className="m-0 text-[15px] font-semibold flex items-center gap-2">
              <IconShare className="size-4 text-primary shrink-0" />
              <span className="truncate">Share {archive.filename}</span>
            </h2>
            <div className="flex items-center gap-1.5 mt-1 flex-wrap text-[11.5px] text-muted-foreground">
              <Badge variant="secondary" size="xs">{archive.file_kind || "other"}</Badge>
              <span className="font-mono">{archive.mime_type || "application/octet-stream"}</span>
              <span>·</span>
              <span className="num">{formatBytes(archive.size_bytes)}</span>
              <span>·</span>
              <Badge variant={metaVisibility === "catalog" ? "success-light" : "outline"} size="xs">
                {metaVisibility === "catalog" ? "Catalog Listed" : "Link Only"}
              </Badge>
            </div>
          </div>
          <Button size="xs" variant="ghost" onClick={onClose} aria-label="Close share dialog">
            Close
          </Button>
        </div>

        <div className="p-4 flex flex-col gap-4 max-h-[80vh] overflow-y-auto">
          {/* 1 + 2: Zero-IP Ticket & Offline QR SVG */}
          <div className="grid grid-cols-1 sm:grid-cols-[204px_minmax(0,1fr)] gap-4 items-start">
            <div className="flex flex-col items-center gap-2">
              <div
                id="share-qr-svg-box"
                className="w-[200px] h-[200px] p-2.5 rounded-[8px] bg-white flex items-center justify-center"
              >
                {qrSvg ? (
                  <div
                    className="w-full h-full [&>svg]:w-full [&>svg]:h-full [&>svg]:block"
                    dangerouslySetInnerHTML={{ __html: qrSvg }}
                  />
                ) : (
                  <span className="text-[12px] text-[#334155] text-center">
                    {qrErr || "Generating QR…"}
                  </span>
                )}
              </div>
              <div className="flex items-center gap-2 w-full">
                <Button
                  size="xs"
                  variant="outline"
                  className="flex-1"
                  disabled={!qrSvg}
                  onClick={handleDownloadSvg}
                >
                  <IconDownload /> Download SVG
                </Button>
              </div>
              {qrMeta ? (
                <span className="text-[11px] font-mono text-muted-foreground">{qrMeta}</span>
              ) : null}
            </div>

            <div className="flex flex-col gap-3 min-w-0">
              <div>
                <div className="flex items-center justify-between gap-2 mb-1">
                  <span className="text-[12px] font-semibold text-foreground">
                    1. Zero-IP Mesh Blob Ticket
                  </span>
                  <Button
                    id="share-copy-ticket-btn"
                    size="xs"
                    variant="default"
                    disabled={!ticketUri}
                    onClick={() => handleCopy("ticket", ticketUri)}
                  >
                    {copiedKey === "ticket" ? <IconCheck /> : <IconCopy />}
                    {copiedKey === "ticket" ? "Copied" : "Copy Ticket"}
                  </Button>
                </div>
                <textarea
                  readOnly
                  rows={3}
                  value={ticketUri || "Pending BLAKE3 index…"}
                  aria-label="Zero-IP mesh blob ticket"
                  className="w-full rounded-[6px] border border-border bg-input p-2 font-mono text-[11px] text-prose resize-none"
                />
              </div>

              {/* 3. Optional Captive /drop Link */}
              <div className="p-2.5 rounded-[8px] border border-border bg-elevated/50 flex flex-col gap-2">
                <div className="flex items-center justify-between gap-2 flex-wrap">
                  <span className="text-[12px] font-semibold text-foreground inline-flex items-center gap-1.5">
                    <IconLink className="size-3.5 text-primary" />
                    2. Captive LAN /drop Link
                  </span>
                  <Button
                    id="share-create-drop-btn"
                    size="xs"
                    variant="secondary"
                    disabled={dropBusy || !archive.blake3_root}
                    onClick={handleCreateDropLink}
                  >
                    {dropBusy ? "Publishing…" : dropUrl ? "Regenerate /drop" : "Create /drop Link"}
                  </Button>
                </div>
                {dropErr ? <div className="text-[11.5px] text-destructive">{dropErr}</div> : null}
                {dropUrl ? (
                  <div className="flex items-center gap-2">
                    <a
                      href={dropUrl}
                      target="_blank"
                      rel="noopener noreferrer"
                      onClick={(e) => openInDesktopOrBlank(e, dropUrl, "NoSignalDrop Mission Share")}
                      className="text-[11.5px] font-mono text-primary truncate flex-1 hover:underline"
                    >
                      {dropUrl}
                    </a>
                    <Button
                      size="xs"
                      variant="outline"
                      onClick={() => handleCopy("drop", dropUrl)}
                    >
                      {copiedKey === "drop" ? "Copied" : "Copy Link"}
                    </Button>
                  </div>
                ) : (
                  <span className="text-[11.5px] text-muted-foreground">
                    Publishes an offline mission manifest (format: <code>{fallbackFormat}</code>) so nearby browsers can download directly over Wi-Fi.
                  </span>
                )}
              </div>
            </div>
          </div>

          {/* 4. Copyable Signed Catalog Entry JSON */}
          <details className="rounded-[8px] border border-border bg-elevated/40 px-3 py-2">
            <summary className="cursor-pointer text-[12px] font-semibold text-foreground flex items-center justify-between gap-2">
              <span>3. Signed Catalog Entry JSON</span>
              <span className="text-[11px] font-normal text-muted-foreground">
                Paste into a fleet or community catalog
              </span>
            </summary>
            <div className="mt-2 flex flex-col gap-2">
              <pre className="m-0 p-2 rounded-[6px] border border-border bg-input font-mono text-[10.5px] text-prose overflow-x-auto max-h-[140px]">
                {catalogJson}
              </pre>
              <div className="flex justify-end">
                <Button
                  id="share-copy-catalog-btn"
                  size="xs"
                  variant="outline"
                  disabled={!catalogJson}
                  onClick={() => handleCopy("catalog", catalogJson)}
                >
                  {copiedKey === "catalog" ? <IconCheck /> : <IconCopy />}
                  {copiedKey === "catalog" ? "Copied JSON" : "Copy Catalog JSON"}
                </Button>
              </div>
            </div>
          </details>

          {/* 5. Collapsible Metadata Sidecar Editor */}
          <details className="rounded-[8px] border border-border bg-elevated/40 px-3 py-2">
            <summary className="cursor-pointer text-[12px] font-semibold text-foreground">
              4. Describe File (Title, Tags, License, Visibility)
            </summary>
            <form onSubmit={handleSaveMetadata} className="mt-3 flex flex-col gap-2.5 text-[12px]">
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5">
                <label className="flex flex-col gap-1 text-muted-foreground">
                  Title
                  <input
                    type="text"
                    value={metaTitle}
                    onChange={(e) => setMetaTitle(e.target.value)}
                    className="h-8 rounded-[6px] border border-border bg-input px-2.5 text-[12px] text-foreground"
                  />
                </label>
                <label className="flex flex-col gap-1 text-muted-foreground">
                  Visibility
                  <select
                    value={metaVisibility}
                    onChange={(e) =>
                      setMetaVisibility(e.target.value === "catalog" ? "catalog" : "link_only")
                    }
                    className="h-8 rounded-[6px] border border-border bg-input px-2.5 text-[12px] text-foreground"
                  >
                    <option value="link_only">Link Only (private ticket/QR)</option>
                    <option value="catalog">Catalog (opt-in listing)</option>
                  </select>
                </label>
                <label className="flex flex-col gap-1 text-muted-foreground">
                  Category
                  <input
                    type="text"
                    value={metaCategory}
                    onChange={(e) => setMetaCategory(e.target.value)}
                    placeholder="document, model, media, geodata…"
                    className="h-8 rounded-[6px] border border-border bg-input px-2.5 text-[12px] text-foreground"
                  />
                </label>
                <label className="flex flex-col gap-1 text-muted-foreground">
                  Tags (comma-separated, max 12)
                  <input
                    type="text"
                    value={metaTags}
                    onChange={(e) => setMetaTags(e.target.value)}
                    placeholder="medical, field-guide, offline"
                    className="h-8 rounded-[6px] border border-border bg-input px-2.5 text-[12px] text-foreground"
                  />
                </label>
                <label className="flex flex-col gap-1 text-muted-foreground">
                  Author
                  <input
                    type="text"
                    value={metaAuthor}
                    onChange={(e) => setMetaAuthor(e.target.value)}
                    className="h-8 rounded-[6px] border border-border bg-input px-2.5 text-[12px] text-foreground"
                  />
                </label>
                <label className="flex flex-col gap-1 text-muted-foreground">
                  License
                  <input
                    type="text"
                    value={metaLicense}
                    onChange={(e) => setMetaLicense(e.target.value)}
                    placeholder="CC-BY-SA-4.0, MIT, Public Domain…"
                    className="h-8 rounded-[6px] border border-border bg-input px-2.5 text-[12px] text-foreground"
                  />
                </label>
              </div>
              <label className="flex flex-col gap-1 text-muted-foreground">
                Description
                <textarea
                  rows={2}
                  value={metaDesc}
                  onChange={(e) => setMetaDesc(e.target.value)}
                  className="rounded-[6px] border border-border bg-input p-2 text-[12px] text-foreground"
                />
              </label>
              {metaFeedback ? (
                <Alert variant={metaFeedback.tone === "err" ? "destructive" : "success"}>
                  <IconAlert />
                  <AlertDescription>{metaFeedback.text}</AlertDescription>
                </Alert>
              ) : null}
              <div className="flex justify-end">
                <Button type="submit" size="xs" variant="default" disabled={metaSaving}>
                  {metaSaving ? "Saving…" : "Save Metadata"}
                </Button>
              </div>
            </form>
          </details>
        </div>
      </div>
    </div>
  );
}
