import { BadgeCheck, FileSignature, ShieldAlert, ShieldQuestion } from "lucide-react";
import type { ImageSignature, SignatureState } from "../api";
import { dateTime } from "../lib/format";
import { cx } from "./ui";

const states: Record<SignatureState, { label: string; hint: string; className: string; icon: typeof BadgeCheck }> = {
  verified: {
    label: "Signed",
    hint: "The signature is right. Open the image to see who signed it.",
    className: "text-emerald-700 dark:text-emerald-400",
    icon: BadgeCheck,
  },
  unchecked: {
    label: "Signed, not verified",
    hint: "There is a signature, but DeaconGuard can't check who made it.",
    className: "text-slate-600 dark:text-slate-300",
    icon: ShieldQuestion,
  },
  invalid: {
    label: "Wrong signature",
    hint: "There is a signature, and it isn't right for this image.",
    className: "text-red-700 dark:text-red-400",
    icon: ShieldAlert,
  },
  unsigned: {
    label: "Not signed",
    hint: "The registry has no signature beside this image.",
    className: "text-slate-500 dark:text-slate-400",
    icon: FileSignature,
  },
  unknown: {
    label: "Signature unknown",
    hint: "The image's signatures couldn't be read.",
    className: "text-slate-500 dark:text-slate-400",
    icon: ShieldQuestion,
  },
};

/** Whether an image is signed, in a word; nothing for scans before 1.43.0. */
export function SignatureBadge({ state }: { state?: SignatureState }) {
  if (!state || !states[state]) return null;
  const { label, hint, className, icon: Icon } = states[state];
  return (
    <span className={cx("inline-flex items-center gap-1 text-xs whitespace-nowrap", className)} title={hint}>
      <Icon className="size-3.5 shrink-0" aria-hidden /> {label}
    </span>
  );
}

const issuers: Record<string, string> = {
  "https://token.actions.githubusercontent.com": "GitHub Actions",
  "https://github.com/login/oauth": "GitHub",
  "https://accounts.google.com": "Google",
  "https://gitlab.com": "GitLab",
  "https://login.microsoftonline.com": "Microsoft",
};

/** Who signed the image, or why that isn't known. */
export function SignatureDetail({ signature }: { signature?: ImageSignature }) {
  if (!signature) return null;
  const verified = (signature.signatures ?? []).filter((item) => item.state === "verified");
  return (
    <div>
      <h4 className="flex items-center gap-1.5 text-sm font-semibold">
        <FileSignature className="size-4 text-slate-400" aria-hidden /> Signature
      </h4>
      <div className="mt-1">
        <SignatureBadge state={signature.state} />
      </div>
      {verified.length === 0 ? (
        <p className="mt-1 text-sm text-slate-500 dark:text-slate-400">{signature.detail}</p>
      ) : (
        <>
          <ul className="mt-1 space-y-1.5">
            {verified.map((item, index) => (
              <li key={index} className="text-sm">
                <span className="font-mono text-xs break-all">{item.signer}</span>
                <div className="text-xs text-slate-500 dark:text-slate-400">
                  {[
                    item.kind === "provenance" && "Signed statement of how it was built",
                    item.issuer && `Signed in with ${issuers[item.issuer] ?? item.issuer}`,
                    item.signed_at && dateTime(item.signed_at),
                  ]
                    .filter(Boolean)
                    .join(" · ")}
                </div>
              </li>
            ))}
          </ul>
          <p className="mt-2 text-xs text-slate-500 dark:text-slate-400">
            Anyone can sign an image, so check that this is the publisher you expect.
          </p>
        </>
      )}
    </div>
  );
}
