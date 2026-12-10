import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { FileSearch } from "lucide-react";
import { useState, type FormEvent } from "react";
import { api, type LiveWatch, type LiveWatchInput } from "../api";
import { dateTime, normalizeSeverity, timeAgo } from "../lib/format";
import { useCan } from "../lib/role";
import { useAllowScopes, type AllowScope } from "./LiveAllowlist";
import { Button, Card, CardHeader, Dialog, EmptyState, ErrorMessage, Field, Loading, SeverityBadge, Table, Td, Th } from "./ui";

const severities = [
  ["low", "Low"],
  ["medium", "Medium"],
  ["high", "High"],
  ["critical", "Critical"],
];

/** Adds or changes a watched path. */
function WatchDialog({ watch, scopes, onClose }: { watch?: LiveWatch; scopes: AllowScope[]; onClose: () => void }) {
  const queryClient = useQueryClient();
  const [form, setForm] = useState<LiveWatchInput>(() =>
    watch
      ? { path: watch.path, severity: watch.severity.toLowerCase(), host_id: watch.host_id, note: watch.note }
      : { path: "", severity: "medium", host_id: "", note: "" },
  );
  const set = (field: keyof LiveWatchInput) => (event: { target: { value: string } }) => setForm({ ...form, [field]: event.target.value });
  const save = useMutation({
    mutationFn: () => (watch ? api.updateLiveWatch(watch.id, form) : api.addLiveWatch(form)),
    onSuccess: () => {
      void queryClient.invalidateQueries({ queryKey: ["live-watched"] });
      void queryClient.invalidateQueries({ queryKey: ["live"] });
      onClose();
    },
  });
  function submit(event: FormEvent) {
    event.preventDefault();
    save.mutate();
  }
  const selectClass =
    "mt-1 block w-full rounded-lg border-0 bg-white px-3 py-2 text-sm shadow-sm ring-1 ring-inset ring-slate-300 focus:ring-2 focus:ring-indigo-600 focus:outline-none dark:bg-slate-950 dark:ring-slate-700";
  return (
    <Dialog open onClose={onClose} title={watch ? "Change watched path" : "Watch a file or folder"} wide>
      <form onSubmit={submit} className="space-y-4">
        <p className="text-sm text-slate-600 dark:text-slate-300">
          A change to the file, or to anything in the folder and below, is an alert: as it happens, with the program that made it, and from a check every
          10 minutes for what the kernel can't see, such as a file deleted or its permissions changed. Package updates aren't alerted on.
        </p>
        <Field
          label="File or folder"
          required
          value={form.path}
          onChange={set("path")}
          placeholder="/var/www/html"
          hint="A full path, without wildcards: a folder covers everything under it."
        />
        <div className="grid gap-3 sm:grid-cols-2">
          <label className="block">
            <span className="text-sm font-medium">Alert severity</span>
            <select className={selectClass} value={form.severity} onChange={set("severity")}>
              {severities.map(([value, label]) => (
                <option key={value} value={value}>
                  {label}
                </option>
              ))}
            </select>
          </label>
          <label className="block">
            <span className="text-sm font-medium">Applies to</span>
            <select className={selectClass} value={form.host_id} onChange={set("host_id")}>
              {scopes.map((scope) => (
                <option key={scope.value} value={scope.value}>
                  {scope.label}
                </option>
              ))}
            </select>
          </label>
        </div>
        <Field label="What it is (optional)" maxLength={500} value={form.note} onChange={set("note")} placeholder="The shop's PHP files" />
        <ErrorMessage error={save.error} />
        <div className="flex justify-end gap-2">
          <Button type="button" variant="secondary" onClick={onClose}>
            Cancel
          </Button>
          <Button type="submit" loading={save.isPending}>
            {watch ? "Save" : "Watch"}
          </Button>
        </div>
      </form>
    </Dialog>
  );
}

/** Settings → Watched files: the files and folders live detection watches beyond its own list. */
export function LiveWatched() {
  const queryClient = useQueryClient();
  const canChange = useCan("admin");
  const scopes = useAllowScopes();
  const { data, error, isPending } = useQuery({ queryKey: ["live-watched"], queryFn: api.liveWatched });
  const [editing, setEditing] = useState<LiveWatch | "new" | null>(null);
  const remove = useMutation({
    mutationFn: api.removeLiveWatch,
    onSettled: () => queryClient.invalidateQueries({ queryKey: ["live-watched"] }),
  });
  return (
    <Card className="mb-6">
      <div id="live-watched" className="scroll-mt-20" />
      <CardHeader
        title="Watched files"
        description="Live detection always watches accounts, sudo rules, SSH keys, scheduled jobs and startup files. Add your own here, such as a web root, an app's settings or /usr/local/bin: up to 32 a machine. Hosts with live detection on watch them."
        action={
          canChange && (
            <Button variant="secondary" onClick={() => setEditing("new")}>
              Watch a file or folder
            </Button>
          )
        }
      />
      {isPending ? (
        <Loading />
      ) : error ? (
        <div className="px-5 pb-4">
          <ErrorMessage error={error} />
        </div>
      ) : data.length === 0 ? (
        <EmptyState
          icon={<FileSearch className="size-6" />}
          title="Only the built-in files are watched"
          description="Add a file or folder to be told when anything changes it."
        />
      ) : (
        <Table>
          <thead>
            <tr>
              <Th>File or folder</Th>
              <Th>Severity</Th>
              <Th>Applies to</Th>
              {canChange && <Th />}
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
            {data.map((watch) => (
              <tr key={watch.id} className="align-top">
                <Td className="max-w-md">
                  <p className="font-mono text-sm break-all">{watch.path}</p>
                  {watch.note && <p className="mt-1 text-xs text-slate-600 dark:text-slate-300">{watch.note}</p>}
                  <p className="mt-1 text-xs text-slate-500 dark:text-slate-400" title={dateTime(watch.updated_at)}>
                    Added by {watch.created_by || "someone"} {timeAgo(watch.created_at)}
                  </p>
                </Td>
                <Td>
                  <SeverityBadge severity={normalizeSeverity(watch.severity)} />
                </Td>
                <Td className="whitespace-nowrap">{watch.scope}</Td>
                {canChange && (
                  <Td className="text-right whitespace-nowrap">
                    <button type="button" className="text-sm text-indigo-600 hover:underline dark:text-indigo-300" onClick={() => setEditing(watch)}>
                      Edit
                    </button>
                    <button
                      type="button"
                      className="ml-3 text-sm text-red-600 hover:underline disabled:opacity-50 dark:text-red-400"
                      disabled={remove.isPending}
                      onClick={() => {
                        if (window.confirm(`Stop watching ${watch.path}? Changes to it aren't alerted on from the agents' next report.`)) remove.mutate(watch.id);
                      }}
                    >
                      Remove
                    </button>
                  </Td>
                )}
              </tr>
            ))}
          </tbody>
        </Table>
      )}
      {remove.error && (
        <div className="px-5 pb-4">
          <ErrorMessage error={remove.error} />
        </div>
      )}
      {editing && <WatchDialog watch={editing === "new" ? undefined : editing} scopes={scopes} onClose={() => setEditing(null)} />}
    </Card>
  );
}
