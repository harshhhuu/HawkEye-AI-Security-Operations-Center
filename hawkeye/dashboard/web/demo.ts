import type { Batch } from "./main";

async function snapshot(name: string) {
  const response = await fetch(
    import.meta.env.BASE_URL + "demo/" + name + ".json",
  );
  if (!response.ok) throw Error("Could not load sample data. Please retry.");
  return response.json();
}
function ledgerKey(batch: Batch) {
  return "hawkeye.demo." + batch.batch + "." + batch.hash;
}
async function incidents(id: string): Promise<Batch> {
  const batch: Batch = await snapshot(id === "aws" ? "aws" : "sample");
  batch.history = JSON.parse(sessionStorage.getItem(ledgerKey(batch)) || "{}");
  batch.dismissed = Object.entries(batch.history)
    .filter(([, entries]) =>
      ["False positive", "Resolved", "Dismissed"].includes(
        entries.at(-1)?.status || "",
      ),
    )
    .map(([i]) => Number(i));
  return batch;
}
function address(value: string) {
  if (
    value.split(".").length !== 4 ||
    !value
      .split(".")
      .every((x) => /^(0|[1-9]\d{0,2})$/.test(x) && Number(x) <= 255)
  )
    throw Error("Enter a valid IPv4 address.");
}
function score(row: Record<string, string>) {
  address(row.src);
  address(row.dst);
  const anomaly = Number(row.anomaly_score);
  const likelihood =
    anomaly <= -0.4
      ? 5
      : anomaly <= -0.25
        ? 4
        : anomaly <= -0.1
          ? 3
          : anomaly <= 0
            ? 2
            : 1;
  const transfer = Number(row.bytes_sent) + Number(row.bytes_recv);
  const service = ["telnet", "ftp", "ssh"].includes(row.service)
    ? 1.5
    : ["http", "smtp", "dns", "private"].includes(row.service)
      ? 0.5
      : 0;
  const impact = Math.min(
    5,
    1 +
      service +
      (transfer >= 50000
        ? 2
        : transfer >= 10000
          ? 1
          : transfer >= 1000
            ? 0.5
            : 0) +
      Math.min(1.5, Number(row.num_failed_logins) * 0.3) +
      (row.root_shell ? 2.5 : 0),
  );
  const weighted = likelihood * 0.6 + impact * 0.4;
  const severity =
    weighted % 1 === 0.5
      ? 2 * Math.round((weighted - 0.5) / 2)
      : Math.round(weighted);
  return {
    ...row,
    bytes_sent: Number(row.bytes_sent),
    bytes_recv: Number(row.bytes_recv),
    severity,
    impact,
    likelihood,
    mitre_technique_name: "Sample risk assessment",
    mitre_technique_id: "—",
    mitre_tactic: "—",
  };
}
export async function demoApi(path: string, input: unknown) {
  const url = new URL(path, "https://demo.invalid/");
  const body = input as Record<string, string>;
  const parts = url.pathname.split("/");
  switch (parts[1]) {
    case "models":
      return snapshot("models");
    case "pca":
      return snapshot("pca-" + Number(url.searchParams.get("size")));
    case "predict":
      return (await snapshot("predictions"))[body.profile];
    case "score":
      return score(body);
    case "cloud": {
      if (body.action === "VPC") address(body.secondary);
      return {
        status: "Simulation only",
        action: body.action,
        target: body.target || body.batch,
        details: body.secondary || "Sample batch",
        result: "No AWS request sent",
      };
    }
    case "incidents": {
      const batch = await incidents(
        parts[2] || url.searchParams.get("batch") || "sample",
      );
      if (parts[4] !== "review") return batch;
      const id = Number(parts[3]),
        entries = (batch.history[id] ??= []);
      if (entries.length !== Number(body.version))
        throw Error("Refresh before editing this review.");
      const note = body.simulate
        ? "Simulated VPC block for " +
          batch.rows[id].src +
          " on acl-demo. No cloud changes. "
        : "";
      entries.push({
        status: body.status,
        note: note + body.note.trim(),
        created: new Date().toISOString(),
      });
      sessionStorage.setItem(ledgerKey(batch), JSON.stringify(batch.history));
      return incidents(batch.batch);
    }
    default:
      throw Error("This action requires the local Python app.");
  }
}
