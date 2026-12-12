import { useQuery } from "@tanstack/react-query";
import { api, type LiveAlert } from "../api";
import { CopyBlock } from "./CopyBlock";
import { Button, Dialog, ErrorMessage, Loading } from "./ui";

/** How to check, stop and follow up an alert: commands for an admin to copy. DeaconGuard runs none of them. */
export function StepsDialog({ alert, onClose }: { alert: LiveAlert; onClose: () => void }) {
  const { data, error, isPending } = useQuery({ queryKey: ["live-steps", alert.id], queryFn: () => api.liveSteps(alert.id), staleTime: Infinity });
  return (
    <Dialog open onClose={onClose} title="What to do about this alert" wide>
      <div className="space-y-4">
        <div>
          <p className="text-sm font-medium break-words">{alert.title}</p>
          <p className="mt-1 text-sm text-slate-600 dark:text-slate-300">
            DeaconGuard only reads, so it doesn't run these: copy each command and run it yourself.
          </p>
        </div>
        {isPending ? (
          <Loading />
        ) : error ? (
          <ErrorMessage error={error} />
        ) : (
          <ol className="space-y-4">
            {data.steps.map((step, index) => (
              <li key={step.title} className="space-y-1.5">
                <div className="flex flex-wrap items-center gap-x-2 gap-y-1">
                  <h3 className="text-sm font-semibold">
                    {index + 1}. {step.title}
                  </h3>
                  {step.command && (
                    <span className="text-xs text-slate-500 dark:text-slate-400">{step.where === "cluster" ? "where you use kubectl" : `on ${data.host}`}</span>
                  )}
                  {step.changes && (
                    <span className="rounded-md bg-amber-50 px-1.5 py-0.5 text-xs font-medium text-amber-800 ring-1 ring-amber-600/20 ring-inset dark:bg-amber-400/10 dark:text-amber-300">
                      Makes a change
                    </span>
                  )}
                </div>
                {step.text && <p className="text-sm text-slate-600 dark:text-slate-300">{step.text}</p>}
                {step.command && <CopyBlock text={step.command} label={`Copy: ${step.title}`} />}
              </li>
            ))}
          </ol>
        )}
        <div className="flex justify-end">
          <Button type="button" variant="secondary" onClick={onClose}>
            Close
          </Button>
        </div>
      </div>
    </Dialog>
  );
}
