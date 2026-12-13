import { ChevronRight, FileDown, Info, ShieldCheck } from "lucide-react";
import type { ReactNode } from "react";
import { useSearchParams } from "react-router";
import { cbomDownloadUrl, type CheckFinding, type CheckId, type CheckResult, type CryptoInventory, type DockerContainerSettings, type DockerHost } from "../api";
import { checkStatusStyle } from "../lib/checks";
import { normalizeSeverity, severityOrder } from "../lib/format";
import { Card, CardHeader, EmptyState, ErrorMessage, SeverityBadge, Table, Td, Th, cx } from "./ui";
import { ContainersTable } from "./ContainersTable";
import { QuantumBadge, quantumWords, scoreOf } from "./QuantumBadge";

/** Shows one non-package check: its coverage, notes, and findings. */
export function CheckResultView({ check, name, result, scanId }: { check: CheckId; name: string; result: CheckResult; scanId?: string }) {
  const findings = [...(result.findings ?? [])].sort(
    (a, b) => severityOrder.indexOf(normalizeSeverity(a.severity)) - severityOrder.indexOf(normalizeSeverity(b.severity)),
  );
  const notes = result.notes ?? [];
  const status = checkStatusStyle[result.status] ?? checkStatusStyle.failed;
  // Container findings (server 1.8.0 and later) name their container and where in it they were found.
  const byContainer = findings.some((finding) => finding.container);
  // With one container open, its own tree replaces the host-wide list.
  const [searchParams] = useSearchParams();
  const containerOpen = check === "containers" && searchParams.has("container") && (result.containers ?? []).length > 0;
  return (
    <div className="space-y-4">
      <Card>
        <div className="flex flex-wrap items-center justify-between gap-3 px-5 py-4">
          <div>
            <h3 className="font-semibold">{name}</h3>
            <p className="text-sm text-slate-500 dark:text-slate-400">{result.summary}</p>
          </div>
          <div className="flex flex-wrap gap-2">
            <span className={cx("rounded-full px-2 py-0.5 text-xs font-medium ring-1 ring-inset", status.className)}>{status.label}</span>
            {result.status !== "skipped" && check !== "kubernetes" && (
              <span className="rounded-full bg-slate-100 px-2 py-0.5 text-xs font-medium text-slate-600 ring-1 ring-slate-500/20 ring-inset dark:bg-slate-800 dark:text-slate-300">
                {result.privileged ? "Ran with sudo" : "Ran without sudo"}
              </span>
            )}
          </div>
        </div>
        {(result.error || notes.length > 0) && (
          <div className="space-y-2 border-t border-slate-200 px-5 py-4 dark:border-slate-800">
            {result.error && <ErrorMessage error={result.error} />}
            {notes.map((note) => (
              <p key={note} className="flex gap-2 text-sm text-slate-600 dark:text-slate-300">
                <Info className="mt-0.5 size-4 shrink-0 text-slate-400" aria-hidden /> {note}
              </p>
            ))}
          </div>
        )}
      </Card>

      {check === "containers" && (result.containers ?? []).length > 0 && <ContainersTable containers={result.containers ?? []} />}

      {check === "paths" && <AttackPaths findings={findings} />}

      {check === "quantum" && result.crypto && <CryptoTable crypto={result.crypto} scanId={scanId} />}

      {check === "docker" && result.docker && <DockerHostCard docker={result.docker} />}

      {result.status !== "skipped" && result.status !== "failed" && !containerOpen && (
        <Card>
          <CardHeader title="Findings" description={`${findings.length} ${findings.length === 1 ? "issue" : "issues"}`} />
          {findings.length === 0 ? (
            <EmptyState
              icon={<ShieldCheck className="size-6" />}
              title="Nothing found"
              description={
                result.status === "partial"
                  ? "Nothing was found in what could be read. See the notes above for what was not covered."
                  : "No issues were found by this check."
              }
            />
          ) : (
            <Table>
              <thead>
                <tr>
                  <Th>Severity</Th>
                  <Th>Issue</Th>
                  {byContainer ? (
                    <>
                      <Th>Container</Th>
                      <Th>{findings.every((finding) => finding.container) ? "Where in the container" : "Where"}</Th>
                    </>
                  ) : (
                    <Th>Evidence</Th>
                  )}
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
                {findings.map((finding, index) => (
                  <tr key={`${check}-${finding.rule}-${index}`} className="hover:bg-slate-50 dark:hover:bg-slate-800/50">
                    <Td>
                      <SeverityBadge severity={normalizeSeverity(finding.severity)} />
                    </Td>
                    <Td className="max-w-md">
                      <p className="font-medium">{finding.container ? finding.title.replace(`${finding.container}: `, "") : finding.title}</p>
                      <p className="mt-0.5 text-xs leading-relaxed text-slate-500 dark:text-slate-400">{finding.detail}</p>
                    </Td>
                    {byContainer ? (
                      <>
                        <Td>
                          <p className="font-medium break-all">
                            {finding.container || <span className="font-normal text-slate-500 dark:text-slate-400">This machine</span>}
                          </p>
                          <p className="font-mono text-xs break-all text-slate-500 dark:text-slate-400">{finding.image}</p>
                        </Td>
                        <Td className="max-w-md font-mono text-xs break-all whitespace-pre-line text-slate-700 dark:text-slate-300">
                          {finding.source === "os" ? "OS package" : (finding.paths ?? []).length > 0 ? (finding.paths ?? []).join("\n") : finding.evidence}
                        </Td>
                      </>
                    ) : (
                      <Td className="max-w-md font-mono text-xs break-all text-slate-700 dark:text-slate-300">{finding.evidence}</Td>
                    )}
                  </tr>
                ))}
              </tbody>
            </Table>
          )}
        </Card>
      )}
    </div>
  );
}

/** The attack path check's findings as chains, from who to root or to what a secret opens. */
function AttackPaths({ findings }: { findings: CheckFinding[] }) {
  const paths = findings.filter((finding) => (finding.path ?? []).length > 1);
  if (paths.length === 0) return null;
  return (
    <Card>
      <CardHeader title="Paths" description="How an account, or whoever gets into one, could reach root or what a secret opens" />
      <ul className="divide-y divide-slate-200 dark:divide-slate-800">
        {paths.map((finding, index) => (
          <li key={`${finding.rule}-${index}`} className="flex flex-wrap items-center gap-x-1.5 gap-y-1 px-5 py-2.5 text-sm">
            <SeverityBadge severity={normalizeSeverity(finding.severity)} />
            {(finding.path ?? []).map((step, position, steps) => (
              <span key={position} className="inline-flex items-center gap-1.5">
                <span
                  className={cx(
                    "rounded-md px-1.5 py-0.5 break-all",
                    position === steps.length - 1
                      ? "bg-red-50 font-medium text-red-800 ring-1 ring-red-600/20 ring-inset dark:bg-red-500/10 dark:text-red-200 dark:ring-red-400/30"
                      : "bg-slate-100 text-slate-700 dark:bg-slate-800 dark:text-slate-200",
                  )}
                >
                  {step}
                </span>
                {position < steps.length - 1 && <ChevronRight className="size-3.5 shrink-0 text-slate-400" aria-label="then" />}
              </span>
            ))}
          </li>
        ))}
      </ul>
    </Card>
  );
}

function Ready({ ok, yes, no }: { ok: boolean; yes: string; no: string }) {
  return ok ? (
    <span className="text-emerald-700 dark:text-emerald-300">{yes}</span>
  ) : (
    <span className="text-amber-700 dark:text-amber-300">{no}</span>
  );
}

/** The quantum readiness check's inventory: what offers a post-quantum key exchange, and the keys and certificates to replace later. */
function CryptoTable({ crypto, scanId }: { crypto: CryptoInventory; scanId?: string }) {
  const score = scoreOf(crypto);
  const rows: { name: string; version: string; state: ReactNode }[] = [];
  if (crypto.ssh_server || crypto.openssh) {
    rows.push({
      name: crypto.ssh_server ? "SSH server" : "SSH client",
      version: crypto.openssh ? `OpenSSH ${crypto.openssh}` : "OpenSSH",
      state: crypto.ssh_server ? (
        <Ready ok={(crypto.ssh_post_quantum ?? []).length > 0} yes={`Post-quantum: ${(crypto.ssh_post_quantum ?? []).join(", ")}`} no="No post-quantum key exchange" />
      ) : (
        <span className="text-slate-500 dark:text-slate-400">No SSH server</span>
      ),
    });
  }
  if (crypto.openssl) {
    rows.push({
      name: "TLS library",
      version: `OpenSSL ${crypto.openssl}`,
      state: <Ready ok={crypto.openssl_ml_kem} yes="Has ML-KEM (X25519MLKEM768)" no="No ML-KEM: 3.5 adds it" />,
    });
  }
  const keys = crypto.host_keys ?? [];
  const certificates = crypto.certificates ?? [];
  return (
    <Card>
      <CardHeader
        title="Cryptography on this machine"
        description={
          <>
            What offers a post-quantum key exchange, and the keys and certificates to replace once post-quantum ones are issued.
            {score.state !== "nothing" && (
              <span className="mt-2 flex flex-wrap items-center gap-2">
                <QuantumBadge score={score} />
                <span>{quantumWords(score)}</span>
              </span>
            )}
          </>
        }
        action={
          scanId && (
            <a
              href={cbomDownloadUrl(scanId)}
              title="Cryptography bill of materials: these key exchanges, keys and certificates as CycloneDX 1.6"
              className="inline-flex items-center gap-1.5 rounded-lg bg-white px-3 py-1.5 text-sm font-semibold text-slate-700 ring-1 ring-slate-300 ring-inset hover:bg-slate-50 dark:bg-slate-900 dark:text-slate-200 dark:ring-slate-700 dark:hover:bg-slate-800"
            >
              <FileDown className="size-4" aria-hidden /> CBOM (CycloneDX)
            </a>
          )
        }
      />
      <Table>
        <thead>
          <tr>
            <Th>What</Th>
            <Th>Version or file</Th>
            <Th>Quantum readiness</Th>
          </tr>
        </thead>
        <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
          {rows.map((row) => (
            <tr key={row.name}>
              <Td className="font-medium">{row.name}</Td>
              <Td className="font-mono text-xs">{row.version}</Td>
              <Td className="text-sm">{row.state}</Td>
            </tr>
          ))}
          {keys.map((key) => (
            <tr key={key.path}>
              <Td className="font-medium">SSH host key</Td>
              <Td className="font-mono text-xs break-all">{key.path}</Td>
              <Td className="text-sm text-slate-600 dark:text-slate-300">{key.algorithm}: replace later</Td>
            </tr>
          ))}
          {certificates.map((certificate) => (
            <tr key={certificate.path}>
              <Td className="font-medium">{certificate.ca ? "CA certificate" : "Certificate"}</Td>
              <Td className="max-w-md">
                <p className="font-mono text-xs break-all">{certificate.path}</p>
                <p className="mt-0.5 text-xs text-slate-500 dark:text-slate-400">
                  {certificate.subject} · until {new Date(certificate.not_after).toLocaleDateString()}
                </p>
              </Td>
              <Td className="text-sm text-slate-600 dark:text-slate-300">{certificate.key}: replace later</Td>
            </tr>
          ))}
        </tbody>
      </Table>
    </Card>
  );
}

/** The Docker host check's record: the engine, who can control it, and its settings. */
function DockerHostCard({ docker }: { docker: DockerHost }) {
  const controllers = docker.controllers ?? [];
  const settings = docker.settings ?? [];
  const rootless = docker.rootless ?? [];
  const state = docker.running
    ? `Docker ${docker.version ?? ""}`.trim() + `, ${docker.containers} running ${docker.containers === 1 ? "container" : "containers"}`
    : rootless.length > 0
      ? `Rootless Docker, run by ${rootless.join(", ")}`
      : "Installed, not running";
  return (
    <Card>
      <CardHeader title="Docker on this machine" description={state} />
      {(docker.hosts ?? []).length > 0 && (
        <p className="border-b border-slate-200 px-5 py-3 text-sm text-slate-600 dark:border-slate-800 dark:text-slate-300">
          Listens on <span className="font-mono text-xs break-all">{(docker.hosts ?? []).join(", ")}</span>
        </p>
      )}
      {(controllers.length > 0 || settings.length > 0) && (
        <div className="grid gap-6 px-5 py-4 md:grid-cols-2">
          <section>
            <h4 className="text-sm font-semibold">Who can control it</h4>
            <p className="mt-0.5 text-xs text-slate-500 dark:text-slate-400">Controlling Docker is as good as being root on this machine.</p>
            <ul className="mt-3 space-y-2">
              {controllers.map((controller) => (
                <li key={`${controller.kind} ${controller.name} ${controller.how}`} className="text-sm">
                  <span className="font-medium break-all">{controller.kind === "container" ? `Container ${controller.name}` : controller.name}</span>
                  <span className="text-slate-500 dark:text-slate-400"> · {controller.how}</span>
                </li>
              ))}
            </ul>
          </section>
          <section>
            <h4 className="text-sm font-semibold">Settings in force</h4>
            <dl className="mt-3 space-y-2">
              {settings.map((setting) => (
                <div key={setting.name} className="flex justify-between gap-4 text-sm">
                  <dt className="text-slate-600 dark:text-slate-300">{setting.name}</dt>
                  <dd className={cx("text-right break-all", setting.good ? "text-emerald-700 dark:text-emerald-300" : "text-amber-700 dark:text-amber-300")}>{setting.value}</dd>
                </div>
              ))}
            </dl>
          </section>
        </div>
      )}
      {(docker.container_settings ?? []).length > 0 && <DockerContainersTable containers={docker.container_settings ?? []} />}
      {docker.container_settings === undefined && docker.running && docker.containers > 0 && (
        <p className="border-t border-slate-200 px-5 py-3 text-sm text-slate-500 dark:border-slate-800 dark:text-slate-400">
          Upgrade this machine's agent to 1.45.0 or later to see what each running container is allowed.
        </p>
      )}
    </Card>
  );
}

function DockerContainersTable({ containers }: { containers: DockerContainerSettings[] }) {
  const yes = (good: boolean, text: string) => <span className={good ? "text-emerald-700 dark:text-emerald-300" : "text-amber-700 dark:text-amber-300"}>{text}</span>;
  return (
    <section className="border-t border-slate-200 px-5 py-4 dark:border-slate-800">
      <h4 className="text-sm font-semibold">Running containers</h4>
      <p className="mt-0.5 text-xs text-slate-500 dark:text-slate-400">What each container started with docker run or Compose is allowed on this machine.</p>
      <div className="mt-3 overflow-x-auto">
        <table className="w-full text-left text-sm">
          <thead className="text-xs text-slate-500 dark:text-slate-400">
            <tr>
              <th className="py-2 pr-4 font-medium">Container</th>
              <th className="py-2 pr-4 font-medium">Runs as</th>
              <th className="py-2 pr-4 font-medium">Root file system</th>
              <th className="py-2 pr-4 font-medium">Capabilities</th>
              <th className="py-2 pr-4 font-medium">Memory limit</th>
              <th className="py-2 font-medium">Concerns</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-100 dark:divide-slate-800">
            {containers.map((container) => (
              <tr key={container.name} className="align-top">
                <td className="py-2 pr-4">
                  <div className="font-medium break-all">{container.name}</div>
                  <div className="text-xs text-slate-500 break-all dark:text-slate-400">{container.image}</div>
                  {container.compose && <div className="text-xs text-slate-500 break-all dark:text-slate-400">Compose {container.compose}</div>}
                </td>
                <td className="py-2 pr-4 whitespace-nowrap">{yes(!/^(root|0)(:|$)/.test(container.user), container.user)}</td>
                <td className="py-2 pr-4 whitespace-nowrap">{yes(container.read_only, container.read_only ? "Read-only" : "Writable")}</td>
                <td className="py-2 pr-4">{yes(container.drops_capabilities, container.drops_capabilities ? "Only those added" : "Docker's defaults")}</td>
                <td className="py-2 pr-4 whitespace-nowrap">{yes(!!container.memory, container.memory ?? "None")}</td>
                <td className="py-2">
                  {(container.concerns ?? []).length === 0 ? (
                    <span className="text-slate-500 dark:text-slate-400">None</span>
                  ) : (
                    <span className="text-red-700 dark:text-red-300">{(container.concerns ?? []).join(", ")}</span>
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </section>
  );
}
