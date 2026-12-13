import React, { useState } from "react";
import { demo, pageUrl, api, useAction } from "./client";
import type { Batch, Row } from "./main";
import { ScanLine } from "lucide-react";

type Metrics = {
  flagged: number;
  labelled: number;
  true_positives: number;
  false_positives: number;
  missed: number;
};
export type Ledger = {
  history: Record<number, { status: string; note: string; created: string }[]>;
  evaluation?: { policy: string; baseline: Metrics; selected: Metrics };
  batches: { id: string; name: string }[];
  source: string;
  digest?: string;
  run?: string;
  original?: number;
};
export type Signals = {
  instance_id?: string;
  aws_region?: string;
  action?: string;
  evidence?: {
    votes: number;
    rf: number;
    xgb: number;
    outlier: boolean;
    drivers: string[];
  };
};
export function statusOf(data: Batch, id: number) {
  return (
    data.history[id]?.at(-1)?.status ||
    (data.dismissed.includes(id) ? "Dismissed" : "Open")
  );
}
export function Intake({ data, admin }: { data?: Batch; admin: boolean }) {
  const [show, toggle] = useState(false),
    [source, choose] = useState("sample"),
    [file, pick] = useState<File>(),
    [run, select] = useState("baseline");
  const action = useAction<void>(),
    models = useAction<{ runs: string[] }>();
  const navigate = (id: string) =>
    location.assign(pageUrl("/incidents", id ? "?batch=" + id : ""));
  const current = data?.batches.find((b) => b.id === data.batch);
  const report = data?.evaluation;
  const decisions = Object.values(data?.history || {}).map(
    (entries) => entries.at(-1)?.status,
  );
  return (
    <section className="intake">
      <div className="batchline">
        <select
          aria-label="Saved batches"
          value={current?.id || ""}
          onChange={(e) => navigate(e.target.value)}
        >
          {!demo && <option value="">Pipeline export</option>}
          {data?.batches.map((b) => (
            <option key={b.id} value={b.id}>
              {b.name}
              {!demo && " · " + b.id.slice(0, 7)}
            </option>
          ))}
        </select>
        <span>
          {report?.policy || "Pipeline alerts"}{" "}
          {data?.run && "· " + data.run.slice(0, 8)}
        </span>
        {!demo && admin && (
          <button
            className="primary"
            aria-expanded={show}
            onClick={() => {
              toggle(!show);
              if (!models.result && !show) models.run(() => api("models"));
            }}
          >
            <ScanLine />
            {show ? "Cancel" : "Analyze logs"}
          </button>
        )}
        {demo && (
          <a
            style={{ marginLeft: "auto", color: "var(--green)" }}
            href="https://github.com/harshhhuu/HawkEye-AI-Security-Operations-Center#quick-start"
            target="_blank"
            rel="noreferrer"
          >
            Run full app ↗
          </a>
        )}
      </div>
      {show && admin && (
        <form
          className="panel intakeform"
          onSubmit={(e) => {
            e.preventDefault();
            action.run(async () => {
              let content = "";
              if (source === "csv") {
                if (!file || file.size > 4194304)
                  throw Error("Choose a UTF-8 CSV up to 4 MB.");
                content = new TextDecoder("utf-8", {
                  fatal: true,
                  ignoreBOM: true,
                }).decode(await file.arrayBuffer());
              }
              const result = await api("analyze", "POST", {
                source,
                content,
                name: file?.name.slice(0, 100),
                run,
              });
              navigate(result.batch);
            });
          }}
        >
          <h2>Analyze a batch</h2>
          <div className="actions">
            <select
              aria-label="Log source"
              value={source}
              onChange={(e) => choose(e.target.value)}
            >
              <option value="sample">UNSW-NB15 · 500 flows</option>
              <option value="aws">AWS sample · 600 flows</option>
              <option value="csv">Local CSV</option>
            </select>
            {source === "csv" && (
              <input
                aria-label="Flow CSV"
                type="file"
                required
                accept=".csv"
                onChange={(e) => pick(e.target.files?.[0])}
              />
            )}
            {source !== "aws" && (
              <select
                aria-label="Detection models"
                value={run}
                onChange={(e) => select(e.target.value)}
              >
                <option value="baseline">Bundled models</option>
                {models.result?.runs.map((r) => (
                  <option key={r} value={r}>
                    Workbench · {r.slice(0, 8)}
                  </option>
                ))}
              </select>
            )}
            <button disabled={action.busy} className="primary">
              {action.busy ? "Scoring flows…" : "Run detection"}
            </button>
          </div>
          {source === "csv" && (
            <p>
              Use 10–5,000 IPv4 flows with timestamp (ISO 8601), src, dst,
              protocol_type, service, bytes_sent and bytes_recv. Optional
              binary_label uses 0 for normal and 1 for attack. Voting requires
              all 39 numeric UNSW features.
            </p>
          )}
          <p>
            Results and notes are saved in this shared local workspace.
            Repeating a batch opens its previous review. Use non-sensitive data
            only.
          </p>
          {action.error && <p role="alert">{action.error}</p>}
        </form>
      )}
      {report && (
        <details className="comparison" open={data?.source === "sample"}>
          <summary>
            {report.selected.flagged} flagged ·{" "}
            {report.selected.labelled
              ? report.selected.labelled + " labelled flows · Compare detection"
              : "No reference labels"}
          </summary>
          {!!report.selected.labelled && (
            <div className="scoregrid">
              <strong>Policy</strong>
              <span>Flagged</span>
              <span>True positives</span>
              <span>False positives</span>
              <span>Missed</span>
              {(report.policy === "Majority vote"
                ? ([
                    ["Batch forest", report.baseline],
                    [report.policy, report.selected],
                  ] as const)
                : ([[report.policy, report.selected]] as const)
              ).map(([name, m]) => (
                <React.Fragment key={name}>
                  <strong>{name}</strong>
                  <b>{m.flagged}</b>
                  <b>{m.true_positives}</b>
                  <b>{m.false_positives}</b>
                  <b>{m.missed}</b>
                </React.Fragment>
              ))}
            </div>
          )}
          <p>
            {report.policy === "Majority vote"
              ? "Two of three models must agree. Sample records may overlap training."
              : "Isolation Forest ranks unusual flows within this batch with a 15% target. Anomalies need analyst review."}{" "}
            {data?.source === "sample" && "Addresses and times are synthetic."}{" "}
            {data?.original ?? data?.logs} received · {data?.logs} unique.
          </p>
        </details>
      )}
      {!!decisions.length && (
        <div className="feedback">
          Latest reviews ·{" "}
          {decisions.filter((v) => v === "Investigating").length} investigating
          · {decisions.filter((v) => v === "Confirmed").length} confirmed ·{" "}
          {decisions.filter((v) => v === "False positive").length} false
          positives · {decisions.filter((v) => v === "Resolved").length}{" "}
          resolved
        </div>
      )}
    </section>
  );
}

export function Investigation({
  data,
  id,
  row,
  admin,
  save,
  open,
}: {
  data: Batch;
  id: number;
  row: Row;
  admin: boolean;
  save: (next: Batch, message: string) => void;
  open: (id: number) => void;
}) {
  const events = data.history[id] || [],
    prior = statusOf(data, id);
  const draftKey = "review-note:" + data.batch + ":" + id;
  const [status, choose] = useState(prior),
    [note, edit] = useState(() =>
      admin ? sessionStorage.getItem(draftKey) || "" : "",
    ),
    [simulate, setSim] = useState(false);
  const action = useAction<void>();
  const evidence = row.evidence;
  const related = data.rows
    .map((r, i) => ({ r, i }))
    .filter(
      ({ r, i }) =>
        i !== id &&
        Math.abs(Date.parse(r.timestamp) - Date.parse(row.timestamp)) <=
          1800000 &&
        (r.src === row.src ||
          r.dst === row.dst ||
          (row.instance_id && r.instance_id === row.instance_id)),
    );
  const submit = (next: string) =>
    action.run(async () => {
      const updated = await api(
        "incidents/" + data.batch + "/" + id + "/review",
        "POST",
        {
          version: events.length,
          status: next,
          note,
          simulate,
        },
      );
      sessionStorage.removeItem(draftKey);
      save(updated, "Incident #" + id + " · " + next);
    });
  return (
    <>
      {evidence ? (
        <div className="verdict">
          <h2>
            {row.label} · {evidence.votes}/3 votes
          </h2>
          <p>
            Random Forest {(evidence.rf * 100).toFixed(1)}% · XGBoost{" "}
            {(evidence.xgb * 100).toFixed(1)}% · Isolation Forest{" "}
            {evidence.outlier ? "outlier" : "inlier"}
          </p>
          <details>
            <summary>Feature deviations weighted by forest importance</summary>
            {evidence.drivers.map((d) => (
              <p key={d}>{d}</p>
            ))}
          </details>
        </div>
      ) : (
        <p>
          Isolation Forest score {row.anomaly_score} · {row.instance_id}{" "}
          {row.aws_region} {row.action}
        </p>
      )}
      {!!related.length && (
        <details>
          <summary>
            {related.length} related within 30 minutes · shared source,
            destination or instance
          </summary>
          {related.slice(0, 8).map(({ i, r }) => (
            <button
              key={i}
              disabled={!!note || status !== prior || simulate}
              onClick={() => open(i)}
            >
              #{i} · {r.src} → {r.dst}
            </button>
          ))}
        </details>
      )}
      <h2>Review · {prior}</h2>
      {[...events].reverse().map((event, i) => (
        <div className="entry" key={i}>
          <b>{event.status}</b> · {new Date(event.created).toLocaleString()}
          <div>{event.note}</div>
        </div>
      ))}
      {admin && (
        <form
          className="reviewform"
          onSubmit={(e) => {
            e.preventDefault();
            submit(status);
          }}
        >
          <select
            disabled={action.busy}
            aria-label="Decision"
            value={status}
            onChange={(e) => choose(e.target.value)}
          >
            {[
              "Open",
              "Investigating",
              "Confirmed",
              "False positive",
              "Resolved",
              "Dismissed",
            ].map((v) => (
              <option key={v}>{v}</option>
            ))}
          </select>
          <textarea
            aria-label="Review note"
            placeholder={
              demo
                ? "Sample notes only · saved in this tab"
                : "Record evidence or next steps…"
            }
            value={note}
            maxLength={1500}
            disabled={action.busy}
            onChange={(e) => {
              edit(e.target.value);
              sessionStorage.setItem(draftKey, e.target.value);
            }}
          />
          {note && (
            <small>
              Note draft saved in this tab until submitted or cleared.
            </small>
          )}
          <label>
            <input
              disabled={action.busy}
              type="checkbox"
              checked={simulate}
              onChange={(e) => setSim(e.target.checked)}
            />{" "}
            Simulate a VPC block for {row.src} on acl-demo and log the result
          </label>
          <small>
            Resolved, dismissed and false positive cases move to Dismissed.
            Restore them there.
          </small>
          <div className="actions">
            <button
              className="primary"
              disabled={
                action.busy || (!simulate && !note.trim() && prior === status)
              }
            >
              Save review
            </button>
            <button
              type="button"
              disabled={action.busy}
              onClick={() =>
                submit(data.dismissed.includes(id) ? "Open" : "Dismissed")
              }
            >
              {data.dismissed.includes(id)
                ? "Restore incident"
                : "Dismiss incident"}
            </button>
          </div>
          {action.error && <p role="alert">{action.error}</p>}
        </form>
      )}
    </>
  );
}
