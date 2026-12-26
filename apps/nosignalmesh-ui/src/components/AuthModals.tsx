import { useEffect, useRef, useState, type FormEvent } from "react";
import { Alert, AlertDescription } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import { IconAlert, IconKey, IconLock } from "@/components/icons";
import { withDesktopTokenHeaders } from "@/lib/desktopToken";

interface LoginModalProps {
  open: boolean;
  onSuccess: (password: string, mustChange: boolean) => void;
}

export function LoginModal({ open, onSuccess }: LoginModalProps) {
  const [username, setUsername] = useState("admin");
  const [password, setPassword] = useState("");
  const [error, setError] = useState("");
  const [submitting, setSubmitting] = useState(false);
  const passwordInputRef = useRef<HTMLInputElement | null>(null);

  useEffect(() => {
    if (open) {
      setError("");
      try {
        if (window.self === window.top) {
          passwordInputRef.current?.focus();
        }
      } catch {
        // Cross-origin iframe: avoid Permissions Policy focus-without-user-activation errors.
      }
    }
  }, [open]);

  if (!open) return null;

  async function handleSubmit(e: FormEvent) {
    e.preventDefault();
    setError("");
    setSubmitting(true);
    try {
      const resp = await fetch("/api/mesh/auth/login", {
        method: "POST",
        credentials: "same-origin",
        headers: withDesktopTokenHeaders({ "Content-Type": "application/json" }),
        body: JSON.stringify({ username: username.trim(), password }),
      });
      const data = await resp.json().catch(() => ({}));
      if (!resp.ok) {
        setError(data.error || `Sign in failed (HTTP ${resp.status}).`);
        return;
      }
      const pw = password;
      setPassword("");
      onSuccess(pw, Boolean(data.must_change_password));
    } catch {
      setError("Network error while signing in.");
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <div
      className="fixed inset-0 z-50 bg-black/75 flex items-center justify-center p-4"
      role="dialog"
      aria-modal="true"
      aria-labelledby="login-modal-title"
    >
      <div className="w-full max-w-[420px] rounded-[10px] border border-border-strong bg-card shadow-2xl overflow-hidden">
        <div className="flex items-center gap-2 px-4 py-3.5 border-b border-border">
          <IconLock className="size-4 text-primary" />
          <h2 id="login-modal-title" className="m-0 text-[15px] font-semibold">
            Administrator Sign In
          </h2>
        </div>
        <form onSubmit={handleSubmit}>
          <div className="p-4 flex flex-col gap-3.5">
            <p className="m-0 text-[13px] text-prose">
              This node is bound beyond localhost. Sign in to manage downloads, storage caps, and seeding.
            </p>
            {error ? (
              <Alert variant="destructive">
                <IconAlert />
                <AlertDescription>{error}</AlertDescription>
              </Alert>
            ) : null}
            <label className="flex flex-col gap-1.5 text-[12px] font-medium text-muted-foreground">
              Username
              <input
                type="text"
                className="h-9 rounded-[6px] border border-border bg-input px-3 text-[13px] text-foreground focus:outline-none focus:border-primary"
                autoComplete="username"
                value={username}
                onChange={(e) => setUsername(e.target.value)}
                required
              />
            </label>
            <label className="flex flex-col gap-1.5 text-[12px] font-medium text-muted-foreground">
              Password
              <input
                ref={passwordInputRef}
                type="password"
                className="h-9 rounded-[6px] border border-border bg-input px-3 text-[13px] text-foreground focus:outline-none focus:border-primary"
                autoComplete="current-password"
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                required
              />
            </label>
          </div>
          <div className="px-4 py-3 border-t border-border bg-background/60 flex justify-end">
            <Button type="submit" variant="default" disabled={submitting}>
              {submitting ? "Signing in…" : "Sign In"}
            </Button>
          </div>
        </form>
      </div>
    </div>
  );
}

interface PasswordModalProps {
  open: boolean;
  forced: boolean;
  prefillCurrent: string;
  onClose: () => void;
  onSuccess: () => void;
}

export function PasswordModal({
  open,
  forced,
  prefillCurrent,
  onClose,
  onSuccess,
}: PasswordModalProps) {
  const [currentPassword, setCurrentPassword] = useState(prefillCurrent);
  const [newPassword, setNewPassword] = useState("");
  const [confirmPassword, setConfirmPassword] = useState("");
  const [error, setError] = useState("");
  const [submitting, setSubmitting] = useState(false);

  useEffect(() => {
    if (open) {
      setCurrentPassword(prefillCurrent);
      setNewPassword("");
      setConfirmPassword("");
      setError("");
    }
  }, [open, prefillCurrent]);

  if (!open) return null;

  async function handleSubmit(e: FormEvent) {
    e.preventDefault();
    setError("");
    if (newPassword !== confirmPassword) {
      setError("New password and confirmation do not match.");
      return;
    }
    if (newPassword.length < 8) {
      setError("New password must be at least 8 characters.");
      return;
    }
    setSubmitting(true);
    try {
      const resp = await fetch("/api/mesh/auth/change-password", {
        method: "POST",
        credentials: "same-origin",
        headers: withDesktopTokenHeaders({ "Content-Type": "application/json" }),
        body: JSON.stringify({
          current_password: currentPassword,
          new_password: newPassword,
        }),
      });
      const data = await resp.json().catch(() => ({}));
      if (!resp.ok) {
        setError(data.error || `Password update failed (HTTP ${resp.status}).`);
        return;
      }
      onSuccess();
    } catch {
      setError("Network error while updating password.");
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <div
      className="fixed inset-0 z-50 bg-black/75 flex items-center justify-center p-4"
      role="dialog"
      aria-modal="true"
      aria-labelledby="pw-modal-title"
    >
      <div className="w-full max-w-[420px] rounded-[10px] border border-border-strong bg-card shadow-2xl overflow-hidden">
        <div className="flex items-center justify-between gap-2 px-4 py-3.5 border-b border-border">
          <h2 id="pw-modal-title" className="m-0 text-[15px] font-semibold flex items-center gap-2">
            <IconKey className="size-4 text-primary" />
            Rotate Administrator Password
          </h2>
          {!forced ? (
            <Button size="xs" variant="ghost" onClick={onClose}>
              Close
            </Button>
          ) : null}
        </div>
        <form onSubmit={handleSubmit}>
          <div className="p-4 flex flex-col gap-3">
            <p className="m-0 text-[13px] text-prose">
              {forced
                ? "First-boot security requirement: replace the initial password before continuing."
                : "Update the administrator password used for LAN and WAN access."}
            </p>
            {error ? (
              <Alert variant="destructive">
                <IconAlert />
                <AlertDescription>{error}</AlertDescription>
              </Alert>
            ) : null}
            <label className="flex flex-col gap-1.5 text-[12px] font-medium text-muted-foreground">
              Current Password
              <input
                type="password"
                className="h-9 rounded-[6px] border border-border bg-input px-3 text-[13px] text-foreground focus:outline-none focus:border-primary"
                autoComplete="current-password"
                value={currentPassword}
                onChange={(e) => setCurrentPassword(e.target.value)}
                required
              />
            </label>
            <label className="flex flex-col gap-1.5 text-[12px] font-medium text-muted-foreground">
              New Password
              <input
                type="password"
                minLength={8}
                className="h-9 rounded-[6px] border border-border bg-input px-3 text-[13px] text-foreground focus:outline-none focus:border-primary"
                autoComplete="new-password"
                value={newPassword}
                onChange={(e) => setNewPassword(e.target.value)}
                required
              />
            </label>
            <label className="flex flex-col gap-1.5 text-[12px] font-medium text-muted-foreground">
              Confirm New Password
              <input
                type="password"
                minLength={8}
                className="h-9 rounded-[6px] border border-border bg-input px-3 text-[13px] text-foreground focus:outline-none focus:border-primary"
                autoComplete="new-password"
                value={confirmPassword}
                onChange={(e) => setConfirmPassword(e.target.value)}
                required
              />
            </label>
          </div>
          <div className="px-4 py-3 border-t border-border bg-background/60 flex justify-end gap-2">
            {!forced ? (
              <Button size="sm" variant="outline" onClick={onClose}>
                Cancel
              </Button>
            ) : null}
            <Button type="submit" variant="default" size="sm" disabled={submitting}>
              {submitting ? "Updating…" : "Update Password"}
            </Button>
          </div>
        </form>
      </div>
    </div>
  );
}
