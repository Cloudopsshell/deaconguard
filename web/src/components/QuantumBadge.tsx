import type { CryptoInventory, QuantumScore } from "../api";
import { cx } from "./ui";

const styles: Record<Exclude<QuantumScore["state"], "nothing">, { label: string; className: string }> = {
  ready: { label: "Quantum-ready", className: "bg-emerald-50 text-emerald-700 ring-emerald-600/20 dark:bg-emerald-500/10 dark:text-emerald-300 dark:ring-emerald-400/30" },
  partly: { label: "Partly quantum-ready", className: "bg-amber-50 text-amber-800 ring-amber-600/20 dark:bg-amber-500/15 dark:text-amber-300 dark:ring-amber-400/30" },
  not_ready: { label: "Not quantum-ready", className: "bg-red-50 text-red-700 ring-red-600/20 dark:bg-red-500/10 dark:text-red-300 dark:ring-red-400/30" },
};

/** What a score counts, in words, for a tooltip or a line beside the badge. */
export function quantumWords(score: QuantumScore): string {
  const exchanges = `${score.ready} of ${score.total} key ${score.total === 1 ? "exchange" : "exchanges"} post-quantum (${score.percent}%)`;
  const later = score.keys + score.certificates;
  return later > 0 ? `${exchanges}; ${later} ${later === 1 ? "key or certificate" : "keys and certificates"} to replace later` : exchanges;
}

/** A machine's or cluster's quantum readiness as a badge. With onlyProblems, nothing when it is ready. */
export function QuantumBadge({ score, onlyProblems, className }: { score?: QuantumScore | null; onlyProblems?: boolean; className?: string }) {
  if (!score || score.state === "nothing" || !styles[score.state]) return null;
  if (onlyProblems && score.state === "ready") return null;
  const style = styles[score.state];
  return (
    <span title={quantumWords(score)} className={cx("inline-flex whitespace-nowrap rounded-full px-2 py-0.5 text-xs font-medium ring-1 ring-inset", style.className, className)}>
      {style.label}
    </span>
  );
}

/** The score of one quantum readiness result, worked out as the server does, for scans the server saved before 1.39.0. */
export function scoreOf(crypto: CryptoInventory): QuantumScore {
  let ready = 0;
  let total = 0;
  if (crypto.ssh_server && (crypto.ssh_kex ?? []).length > 0) {
    total++;
    if ((crypto.ssh_post_quantum ?? []).length > 0) ready++;
  }
  if (crypto.openssl) {
    total++;
    if (crypto.openssl_ml_kem) ready++;
  }
  const state = total === 0 ? "nothing" : ready === total ? "ready" : ready === 0 ? "not_ready" : "partly";
  return {
    ready,
    total,
    keys: (crypto.host_keys ?? []).length,
    certificates: (crypto.certificates ?? []).length,
    state,
    percent: total === 0 ? 0 : Math.floor((ready * 100) / total),
  };
}

/** Machines' scores added up, such as a cluster's nodes; undefined when none has one. */
export function combinedScore(scores: (QuantumScore | undefined | null)[]): QuantumScore | undefined {
  const known = scores.filter((score): score is QuantumScore => !!score);
  if (known.length === 0) return undefined;
  const sum = known.reduce((a, b) => ({ ...a, ready: a.ready + b.ready, total: a.total + b.total, keys: a.keys + b.keys, certificates: a.certificates + b.certificates }));
  const state = sum.total === 0 ? "nothing" : sum.ready === sum.total ? "ready" : sum.ready === 0 ? "not_ready" : "partly";
  return { ...sum, state, percent: sum.total === 0 ? 0 : Math.floor((sum.ready * 100) / sum.total) };
}
