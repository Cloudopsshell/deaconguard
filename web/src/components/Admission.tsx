import { useQuery } from "@tanstack/react-query";
import { ShieldAlert, ShieldCheck, ShieldOff } from "lucide-react";
import { useMemo, useState } from "react";
import { api, type AdmissionDecision, type AdmissionDetail } from "../api";
import { dateTime, timeAgo } from "../lib/format";
import { Card, CardHeader, EmptyState, ErrorMessage, Loading, Table, Td, Th, cx } from "./ui";

const admissionDocs = "https://docs.deaconguard.io/usage/kubernetes#check-deploys-as-they-happen";

const outcomeStyle: Record<AdmissionDecision["outcome"], { label: string; pill: string }> = {
  denied: { label: "Blocked", pill: "bg-red-50 text-red-700 ring-red-600/20 dark:bg-red-500/15 dark:text-red-300 dark:ring-red-400/30" },
  warned: { label: "Warned", pill: "bg-amber-50 text-amber-800 ring-amber-600/20 dark:bg-amber-500/15 dark:text-amber-200 dark:ring-amber-400/30" },
};

/** What the cluster's admission webhook warned about or refused, newest first. */
export function AdmissionTab({ hostId }: { hostId: string }) {
  const { data, error, isPending } = useQuery({ queryKey: ["admission", hostId], queryFn: () => api.admission(hostId), refetchInterval: 30_000 });
  if (isPending) return <Loading />;
  if (error) return <ErrorMessage error={error} />;
  return <AdmissionView detail={data} />;
}

function AdmissionView({ detail }: { detail: AdmissionDetail }) {
  const [filter, setFilter] = useState<"all" | "denied" | "warned">("all");
  const shown = useMemo(() => detail.decisions.filter((d) => filter === "all" || d.outcome === filter), [detail.decisions, filter]);
  if (!detail.reported) {
    return (
      <Card>
        <EmptyState
          icon={<ShieldOff className="size-5" />}
          title="Admission is off"
          description="Kubernetes doesn't ask DeaconGuard about deploys in this cluster. Set cluster.admission.mode to warn or block in the Helm chart to check each workload and image as it is applied (cluster agent 1.47.0 or later)."
          action={
            <a className="text-sm font-medium text-indigo-600 hover:underline dark:text-indigo-400" href={admissionDocs} target="_blank" rel="noreferrer">
              How admission works
            </a>
          }
        />
      </Card>
    );
  }
  const { status } = detail;
  const block = status.mode === "block";
  return (
    <div className="space-y-4">
      <Card>
        <div className="flex flex-wrap items-start gap-4 p-5">
          <div className={cx("rounded-full p-2.5", block ? "bg-red-50 text-red-600 dark:bg-red-500/15 dark:text-red-300" : "bg-amber-50 text-amber-600 dark:bg-amber-500/15 dark:text-amber-300")}>
            {block ? <ShieldAlert className="size-5" aria-hidden /> : <ShieldCheck className="size-5" aria-hidden />}
          </div>
          <div className="min-w-0 flex-1">
            <h3 className="text-sm font-semibold text-slate-900 dark:text-white">{block ? "Block mode" : "Warn mode"}</h3>
            <p className="mt-1 text-sm text-slate-600 dark:text-slate-300">
              {block
                ? "Deploys with findings at the block severity, or images with vulnerabilities known to be exploited, are refused with the reasons; the rest go through with warnings."
                : "Every deploy goes through; the person or pipeline deploying sees DeaconGuard's warnings, and they are listed here."}{" "}
              The mode and rules are set in the Helm chart.{" "}
              <a className="font-medium text-indigo-600 hover:underline dark:text-indigo-400" href={admissionDocs} target="_blank" rel="noreferrer">
                How it works
              </a>
            </p>
            <p className="mt-1 text-xs text-slate-500 dark:text-slate-400" title={dateTime(status.reported_at)}>
              The webhook last reported {timeAgo(status.reported_at)}.
            </p>
          </div>
          <dl className="grid grid-cols-2 gap-x-6 gap-y-1 text-sm">
            <dt className="text-slate-500 dark:text-slate-400">Blocked, last day</dt>
            <dd className="text-right font-semibold tabular-nums">{status.denied_24h}</dd>
            <dt className="text-slate-500 dark:text-slate-400">Warned, last day</dt>
            <dd className="text-right font-semibold tabular-nums">{status.warned_24h}</dd>
            <dt className="text-slate-500 dark:text-slate-400">Blocked, last 7 days</dt>
            <dd className="text-right font-semibold tabular-nums">{status.denied_7d}</dd>
            <dt className="text-slate-500 dark:text-slate-400">Warned, last 7 days</dt>
            <dd className="text-right font-semibold tabular-nums">{status.warned_7d}</dd>
          </dl>
        </div>
      </Card>
      <Card>
        <CardHeader
          title="Deploys"
          description="Each deploy the webhook warned about or refused. Test runs are marked; the same decision again within an hour is counted on one line."
          action={
            <div className="flex gap-1 text-sm" role="group" aria-label="Show">
              {(["all", "denied", "warned"] as const).map((value) => (
                <button
                  key={value}
                  type="button"
                  aria-pressed={filter === value}
                  onClick={() => setFilter(value)}
                  className={cx(
                    "rounded-md px-2.5 py-1",
                    filter === value ? "bg-slate-900 text-white dark:bg-white dark:text-slate-900" : "text-slate-600 hover:bg-slate-100 dark:text-slate-300 dark:hover:bg-slate-800",
                  )}
                >
                  {value === "all" ? "All" : outcomeStyle[value].label}
                </button>
              ))}
            </div>
          }
        />
        {shown.length === 0 ? (
          <EmptyState
            icon={<ShieldCheck className="size-5" />}
            title={detail.decisions.length === 0 ? "Nothing to show yet" : "None of these"}
            description={detail.decisions.length === 0 ? "No deploy has had a warning or been refused since the webhook started reporting." : "No deploys match."}
          />
        ) : (
          <Table>
            <thead>
              <tr>
                <Th>When</Th>
                <Th>Outcome</Th>
                <Th>What</Th>
                <Th>By</Th>
                <Th>Why</Th>
              </tr>
            </thead>
            <tbody>
              {shown.map((d) => (
                <tr key={d.id} className="align-top">
                  <Td className="whitespace-nowrap">
                    <span title={dateTime(d.at)}>{timeAgo(d.at)}</span>
                  </Td>
                  <Td className="whitespace-nowrap">
                    <span className={cx("inline-flex rounded-md px-2 py-0.5 text-xs font-medium ring-1 ring-inset", outcomeStyle[d.outcome].pill)}>
                      {outcomeStyle[d.outcome].label}
                    </span>
                    {d.dry_run && <span className="ml-1.5 text-xs text-slate-500 dark:text-slate-400">test run</span>}
                    {(d.repeats ?? 0) > 0 && (
                      <span className="ml-1.5 text-xs text-slate-500 dark:text-slate-400" title="Tried again within an hour before this">
                        +{d.repeats} tries
                      </span>
                    )}
                  </Td>
                  <Td>
                    <div className="font-medium text-slate-900 dark:text-white">
                      {d.kind} {d.namespace ? `${d.namespace}/` : ""}
                      {d.name}
                    </div>
                    {d.images && d.images.length > 0 && <div className="mt-0.5 font-mono text-xs break-all text-slate-500 dark:text-slate-400">{d.images.join(", ")}</div>}
                  </Td>
                  <Td className="min-w-36 text-sm [overflow-wrap:anywhere] text-slate-600 dark:text-slate-300">{d.user || "–"}</Td>
                  <Td>
                    <ul className="space-y-0.5 text-sm text-slate-700 dark:text-slate-200">
                      {d.reasons.map((reason) => (
                        <li key={reason}>{reason}</li>
                      ))}
                    </ul>
                  </Td>
                </tr>
              ))}
            </tbody>
          </Table>
        )}
      </Card>
    </div>
  );
}
