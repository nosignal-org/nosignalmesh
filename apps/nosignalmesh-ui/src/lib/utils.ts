import { clsx, type ClassValue } from "clsx";
import { twMerge } from "tailwind-merge";

export function cn(...inputs: ClassValue[]): string {
  return twMerge(clsx(inputs));
}

export function formatBytes(bytes: number | undefined | null): string {
  const n = Number(bytes);
  if (!Number.isFinite(n) || n <= 0) return "0 B";
  const units = ["B", "KB", "MB", "GB", "TB", "PB"];
  const exp = Math.min(Math.floor(Math.log(n) / Math.log(1024)), units.length - 1);
  const val = n / Math.pow(1024, exp);
  const digits = exp === 0 ? 0 : val >= 100 ? 0 : val >= 10 ? 1 : 2;
  return `${val.toFixed(digits)} ${units[exp]}`;
}

export function formatGb(bytes: number | undefined | null, digits = 1): string {
  const n = Number(bytes);
  if (!Number.isFinite(n) || n <= 0) return "0 GB";
  return `${(n / (1024 * 1024 * 1024)).toFixed(digits)} GB`;
}

export function formatSpeed(kibPerSec: number | undefined | null): string {
  const n = Number(kibPerSec);
  if (!Number.isFinite(n) || n <= 0) return "0 KiB/s";
  if (n >= 1024) return `${(n / 1024).toFixed(2)} MiB/s`;
  return `${n.toFixed(1)} KiB/s`;
}

export function formatEta(bytes: number, mbps = 100): string {
  if (!bytes || bytes <= 0 || mbps <= 0) return "—";
  const secs = Math.round((bytes * 8) / (mbps * 1_000_000));
  if (secs < 60) return `~${secs}s`;
  const mins = Math.round(secs / 60);
  if (mins < 60) return `~${mins}m`;
  const hrs = secs / 3600;
  return `~${hrs.toFixed(1)}h`;
}

export function formatUptime(secs: number | undefined | null): string {
  const s = Math.max(0, Math.floor(Number(secs) || 0));
  const d = Math.floor(s / 86400);
  const h = Math.floor((s % 86400) / 3600);
  const m = Math.floor((s % 3600) / 60);
  const r = s % 60;
  if (d > 0) return `${d}d ${h}h ${m}m`;
  if (h > 0) return `${h}h ${m}m`;
  if (m > 0) return `${m}m ${r}s`;
  return `${r}s`;
}

export function formatShortTime(iso: string | undefined | null): string {
  if (!iso) return "—";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return String(iso);
  return d.toLocaleString(undefined, {
    month: "short",
    day: "numeric",
    hour: "2-digit",
    minute: "2-digit",
  });
}

export function truncateId(id: string | undefined | null): string {
  const s = String(id || "").trim();
  if (s.length <= 16) return s || "—";
  return `${s.slice(0, 8)}…${s.slice(-6)}`;
}
