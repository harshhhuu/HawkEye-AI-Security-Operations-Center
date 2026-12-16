import {
  Intake,
  Investigation,
  statusOf,
  type Signals,
  type Ledger,
} from "./Review";
const batchSearch = location.search;
const readRoute = () =>
  demo ? location.hash.slice(1) || "/" : location.pathname;
import React, { useEffect, useState, useRef } from "react";
import { createRoot } from "react-dom/client";
import {
  ArrowDownToLine,
  BrainCircuit,
  ChevronLeft,
  ChevronRight,
  Cloud,
  Fingerprint,
  Globe2,
  LayoutDashboard,
  ListFilter,
  Menu,
  RefreshCw,
  Search,
  ShieldAlert,
  SlidersHorizontal,
  X,
  Zap,
  type LucideIcon,
} from "lucide-react";
import { geoNaturalEarth1, geoPath } from "d3-geo";
import { feature } from "topojson-client";
import world from "world-atlas/countries-110m.json";
import "@fontsource-variable/inter";
import "@fontsource/ibm-plex-mono/400.css";
import Lenis from "lenis";
import "lenis/dist/lenis.css";
import "./style.css";

new Lenis({
  autoRaf: true,
  lerp: 0.18,
  wheelMultiplier: 1.05,
  smoothWheel: true,
  respectReducedMotion: true,
});
import { demo, pageUrl, api, download, useAction } from "./client";
const Workbench = React.lazy(() => import("./Workbench"));

export type Row = Signals & {
  src: string;
  dst: string;
  timestamp: string;
  severity: number;
  protocol: string;
  service: string;
  flag: string;
  bytes_sent: number;
  bytes_recv: number;
  anomaly_score: number;
  src_country: string;
  src_city: string;
  src_lat: number;
  src_lon: number;
  dst_lon: number;
  dst_lat: number;
  dst_location: string;
  threat_reputation_score: number;
  label: string;
  cia_impact: string;
  mitre_technique_name: string;
  mitre_technique_id: string;
  mitre_tactic: string;
  explanation: string;
  playbook?: {
    steps: { phase: string; action: string }[];
    remediation_script: string;
    iptables: string;
    aws_cli: string;
    snort_rule: string;
  };
};
export type Batch = Ledger & {
  rows: Row[];
  batch: string;
  dismissed: number[];
  logs: number;
  hash: string;
  generated: string;
};
const links: [string, string, LucideIcon][] = [
  ["/", "Overview", LayoutDashboard],
  ["/incidents", "Incidents", ShieldAlert],
  ["/map", "Threat map", Globe2],
  ["/simulator", "Severity simulator", Zap],
  ["/cloud", "Cloud operations", Cloud],
  ["/workbench", "ML workbench", BrainCircuit],
  ["/integrity", "Batch integrity", Fingerprint],
];
const levels = ["", "Low", "Medium", "High", "Critical", "Critical"];
const colors = ["", "#53b598", "#eab34d", "#f17e50", "#dc505f"];
const title = (s: string) =>
  s?.replaceAll("_", " ").replace(/\b\w/g, (c) => c.toUpperCase());
const time = (s: string) => s?.slice(11, 19);
const formatDate = (s: string) =>
  s
    ? new Date(s).toLocaleDateString("en-US", {
        month: "short",
        day: "numeric",
        year: "numeric",
      })
    : "No date";
function Timeline({ rows }: { rows: Row[] }) {
  const [interval, change] = useState(5),
    [hover, point] = useState<number>();
  const times = rows
    .map((r) => Date.parse(r.timestamp))
    .filter(Number.isFinite);
  if (!times.length)
    return <section className="panel">No timestamped incidents</section>;
  const start = new Date(Math.min(...times)).setMinutes(0, 0, 0);
  const step = Math.max(
    interval * 60000,
    Math.ceil((Math.max(...times) - start) / 120),
  );
  const bins = Array.from(
    { length: Math.floor((Math.max(...times) - start) / step) + 1 },
    () => 0,
  );
  times.forEach((t) => bins[Math.floor((t - start) / step)]++);
  const top = Math.ceil(Math.max(...bins) / 4) * 4;
  const x = (i: number) => (i * 600) / Math.max(bins.length - 1, 1),
    y = (v: number) => 140 - (136 * v) / top;
  const path = bins
    .map((v, i) =>
      i
        ? "C " +
          (x(i - 1) + x(i)) / 2 +
          " " +
          y(bins[i - 1]) +
          " " +
          (x(i - 1) + x(i)) / 2 +
          " " +
          y(v) +
          " " +
          x(i) +
          " " +
          y(v)
        : "M 0 " + y(v),
    )
    .join(" ");
  const hour = (i: number) =>
    new Date(start + i * step).toTimeString().slice(0, 5);
  return (
    <section className="panel chart">
      <div className="line">
        <h2>Incident activity</h2>
        <select
          aria-label="Time interval"
          value={interval}
          onChange={(e) => change(+e.target.value)}
        >
          {[5, 10, 15, 30].map((v) => (
            <option key={v} value={v}>
              {v} min
            </option>
          ))}
        </select>
      </div>
      <div className="graph">
        <div className="scale">
          {[4, 3, 2, 1, 0].map((i) => (
            <span key={i}>{(top * i) / 4}</span>
          ))}
        </div>
        <svg
          viewBox="0 0 600 144"
          preserveAspectRatio="none"
          onMouseLeave={() => point(undefined)}
          onMouseMove={(e) => {
            const b = e.currentTarget.getBoundingClientRect();
            point(
              Math.round(((e.clientX - b.left) / b.width) * (bins.length - 1)),
            );
          }}
        >
          <defs>
            <linearGradient id="fill" x2="0" y2="1">
              <stop stopColor="#fda553" stopOpacity=".28" />
              <stop offset="100%" stopColor="#fda553" stopOpacity=".01" />
            </linearGradient>
          </defs>
          {[4, 3, 2, 1, 0].map((i) => (
            <path
              key={i}
              stroke="#2e3944"
              strokeDasharray="4 4"
              d={"M0 " + y((top * i) / 4) + "h600"}
            />
          ))}
          <path d={path + " L600 140H0Z"} fill="url(#fill)" />
          <path
            d={path}
            fill="none"
            stroke="#f9af64"
            strokeWidth="2.5"
            vectorEffect="non-scaling-stroke"
          />
          {hover !== undefined && hover < bins.length && (
            <circle cx={x(hover)} cy={y(bins[hover])} r={5} fill="#ffc686" />
          )}
        </svg>
        {hover !== undefined && hover < bins.length && (
          <b className="tip">
            {hour(hover)} · {bins[hover]} incidents
          </b>
        )}
        <div className="axis">
          {[0, 0.25, 0.5, 0.75, 1].map((f) => (
            <span key={f}>{hour(Math.round(f * (bins.length - 1)))}</span>
          ))}
        </div>
      </div>
    </section>
  );
}
function Overview({
  data,
  active,
  filter,
}: {
  data: Batch;
  active: Row[];
  filter: (v: string) => void;
}) {
  const counts = [4, 3, 2, 1].map(
    (n) => active.filter((r) => Math.min(4, r.severity) === n).length,
  );
  return (
    <div className="overview">
      <div className="tally panel">
        <div className="totals">
          {[
            ["Active incidents", active.length],
            ["Logs processed", data.logs],
            ["Dismissed", data.dismissed.length],
          ].map(([key, n]) => (
            <div key={key}>
              {key}
              <strong>{n?.toLocaleString() ?? "—"}</strong>
            </div>
          ))}
        </div>
        <div className="distribution" aria-hidden>
          {counts.map((n, i) =>
            n > 0 ? (
              <span key={i} style={{ flex: n, background: colors[4 - i] }} />
            ) : null,
          )}
        </div>
        <div className="severity">
          {counts.map((n, i) => (
            <button key={i} onClick={() => filter(levels[4 - i])}>
              <i style={{ background: colors[4 - i] }} />
              {levels[4 - i]} <b>{n}</b>
            </button>
          ))}
        </div>
      </div>
      <Timeline rows={active} />
    </div>
  );
}
function Evidence({ row, admin }: { row: Row; admin: boolean }) {
  const book = row.playbook;
  return (
    <>
      <div className="facts">
        {Object.entries({
          "Source IP": row.src,
          "Destination IP": row.dst,
          "Protocol / service":
            row.protocol?.toUpperCase() + " / " + row.service,
          Impact: row.cia_impact,
          "Anomaly score": row.anomaly_score,
          "Transfer sent":
            row.bytes_sent == null
              ? "—"
              : row.bytes_sent.toLocaleString() + " B",
          "MITRE technique": row.mitre_technique_id,
          Tactic: row.mitre_tactic,
          "Demo reputation":
            row.threat_reputation_score == null
              ? "—"
              : row.threat_reputation_score + "%",
          "Connection flag": row.flag,
        }).map(([k, v]) => (
          <div key={k}>
            {k}
            <b>{v}</b>
          </div>
        ))}
      </div>
      {book && (
        <details>
          <summary>Response playbook</summary>
          {book.steps.map((s) => (
            <p key={s.phase}>
              <b>{s.phase}</b> {s.action}
            </p>
          ))}
          {[book.iptables, book.aws_cli, book.snort_rule].map((code) => (
            <pre key={code}>{code}</pre>
          ))}
          {admin && (
            <button
              onClick={() =>
                download("remediation.sh", book.remediation_script)
              }
            >
              Download script
            </button>
          )}
        </details>
      )}
    </>
  );
}
function Detail({
  row,
  id,
  data,
  admin,
  close,
  save,
  open,
}: {
  row: Row;
  id: number;
  data: Batch;
  admin: boolean;
  close: () => void;
  open: (i: number) => void;
  save: (ids: Batch, message: string) => void;
}) {
  const ref = useRef<HTMLDialogElement>(null),
    ai = useAction<string>();
  useEffect(() => {
    ref.current?.showModal();
  }, []);

  const text = ai.result || row.explanation;
  return (
    <dialog ref={ref} onCancel={close}>
      <div className="line">
        <span>Incident #{id}</span>
        <button aria-label="Close" onClick={close}>
          <X />
        </button>
      </div>
      <h1>{row.mitre_technique_name}</h1>
      <p>
        {levels[row.severity]} severity ·{" "}
        {row.src_city &&
          row.src_city + ", " + row.src_country + " (simulated) · "}
        {time(row.timestamp)}
      </p>
      <Evidence row={row} admin={admin} />
      <Investigation {...{ row, id, data, admin, save, open }} />
      {!demo && (
        <>
          <h2>Analyst explanation</h2>
          {text && !text.includes("[LLM unavailable]") ? (
            <p>{text}</p>
          ) : (
            <>
              <p>
                {ai.result ||
                  "Generate an explanation by sending protocol, service, flag, byte counts, anomaly score and severity to Gemini."}
              </p>
              <button
                disabled={ai.busy}
                onClick={() =>
                  ai.run(() =>
                    api(
                      "incidents/" + data.batch + "/" + id + "/explain",
                      "POST",
                    ),
                  )
                }
              >
                {ai.busy ? "Analyzing…" : "Generate explanation"}
              </button>
            </>
          )}
          <p role="alert">{ai.error}</p>
        </>
      )}
    </dialog>
  );
}
function Simulator({ admin }: { admin: boolean }) {
  const a = useAction<Row & { likelihood: number; impact: number }>();
  return (
    <div className="split">
      <form
        className="panel"
        onSubmit={(e) => {
          e.preventDefault();
          const values = Object.fromEntries(new FormData(e.currentTarget));
          a.run(() =>
            api("score", "POST", {
              ...values,
              ai: !!values.ai,
              root_shell: !!values.root_shell,
            }),
          );
        }}
      >
        <h2>Network flow</h2>
        <div className="fields">
          <label>
            Source IP
            <input required name="src" defaultValue="192.0.2.1" />
          </label>
          <label>
            Destination IP
            <input required name="dst" defaultValue="10.0.0.15" />
          </label>
          {Object.entries({
            protocol: ["tcp", "udp", "icmp", "ospf"],
            service: [
              "ssh",
              "http",
              "smtp",
              "ftp",
              "telnet",
              "dns",
              "private",
              "other",
            ],
            flag: ["S0", "SF", "REJ", "RSTO", "RSTR"],
            label: [
              "probe",
              "dos",
              "exploits",
              "normal",
              "backdoor",
              "fuzzers",
            ],
          }).map(([key, options]) => (
            <label key={key}>
              {title(key)}
              <select name={key}>
                {options.map((v) => (
                  <option key={v}>{v}</option>
                ))}
              </select>
            </label>
          ))}
          {Object.entries({
            bytes_sent: 65000,
            bytes_recv: 120,
            num_failed_logins: 3,
            anomaly_score: -0.38,
          }).map(([key, v]) => (
            <label key={key}>
              {title(key)}
              <input
                required
                type="number"
                name={key}
                min={v < 0 ? -0.5 : 0}
                max={v < 0 ? 0.2 : key === "num_failed_logins" ? 50 : 10000000}
                step={v < 0 ? 0.01 : 1}
                defaultValue={v}
              />
            </label>
          ))}
        </div>
        <label>
          <input type="checkbox" name="root_shell" /> Root escalation attempted
        </label>
        {!demo && (
          <label>
            <input type="checkbox" name="ai" /> Include Gemini explanation
          </label>
        )}
        <button className="primary" disabled={a.busy}>
          {a.busy ? "Assessing…" : "Compute severity"}
        </button>
        <p role="alert">{a.error}</p>
      </form>
      <section className="panel">
        <h2>Assessment</h2>
        {a.result ? (
          <>
            <h1>
              {levels[a.result.severity]} · {a.result.severity}/5
            </h1>
            <p>
              Likelihood {a.result.likelihood} × 60% + impact{" "}
              {a.result.impact.toFixed(1)} × 40%
            </p>
            <p>{a.result.mitre_technique_name}</p>
            <p>{a.result.explanation}</p>
            <Evidence row={a.result} admin={admin} />
          </>
        ) : (
          <p>Submit a flow to review the score and response playbook.</p>
        )}
      </section>
    </div>
  );
}
function CloudPanel({ data, admin }: { data: Batch; admin: boolean }) {
  const targets: Record<string, string[][]> = {
    EC2: [
      ["Instance ID", "i-0a87612f0b9e812d4"],
      ["VPC ID", "vpc-07e15fa8c9b421a10"],
    ],
    IAM: [
      ["IAM user", "developer-temp"],
      ["Access key ID", "AKIAIOSFODNN7EXAMPLE"],
    ],
    S3: [["Bucket", "hawkeye-finance-records-2026"]],
    VPC: [
      ["ACL ID", "acl-09823412"],
      ["IPv4 address", "192.0.2.12"],
    ],
    Archive: [],
  };
  const [mode, set] = useState("EC2"),
    a = useAction<object>();
  return (
    <div className="split">
      <form
        className="panel"
        onSubmit={(e) => {
          e.preventDefault();
          const values = Object.fromEntries(new FormData(e.currentTarget));
          a.run(() =>
            api("cloud", "POST", {
              action: mode,
              batch: data.batch,
              ...values,
            }),
          );
        }}
      >
        <h2>AWS simulation</h2>
        <p>
          {demo
            ? "Use sample values only. All actions stay in this tab."
            : "Preview containment or archive the batch in a dry run."}
        </p>
        <label>
          Action
          <select
            value={mode}
            onChange={(e) => {
              set(e.target.value);
              a.clear();
            }}
          >
            {Object.keys(targets).map((k, i) => (
              <option key={k} value={k}>
                {
                  [
                    "Isolate EC2 instance",
                    "Deactivate IAM key",
                    "Restrict S3 public access",
                    "Block VPC ingress",
                    "Archive incident batch",
                  ][i]
                }
              </option>
            ))}
          </select>
        </label>
        {targets[mode].map(([label, v], i) => (
          <label key={label}>
            {label}
            <input
              name={i ? "secondary" : "target"}
              required
              defaultValue={v}
            />
          </label>
        ))}
        {admin ? (
          <button disabled={a.busy} className="primary">
            Run simulation
          </button>
        ) : (
          <p>Admin demo role required.</p>
        )}
        <p role="alert">{a.error}</p>
      </form>
      <section className="panel">
        <h2>Simulation receipt</h2>
        {a.result ? (
          <dl className="receipt">
            {Object.entries(a.result).map(([k, v]) => (
              <React.Fragment key={k}>
                <dt>{title(k)}</dt>
                <dd>{typeof v === "object" ? JSON.stringify(v) : String(v)}</dd>
              </React.Fragment>
            ))}
          </dl>
        ) : (
          <p>Run a simulation to inspect the proposed change.</p>
        )}
      </section>
    </div>
  );
}
function Integrity({ data }: { data: Batch }) {
  const [changed, set] = useState(false),
    [status, show] = useState("");
  return (
    <section className="panel">
      {data.source === "csv" && (
        <>
          <h2>Verify original CSV</h2>
          <pre>{data.digest}</pre>
          <input
            aria-label="Verify CSV"
            type="file"
            onChange={async (e) => {
              const file = e.target.files?.[0];
              if (!file) return;
              const digest = await crypto.subtle.digest(
                "SHA-256",
                await file.arrayBuffer(),
              );
              show(
                Array.from(new Uint8Array(digest), (v) =>
                  v.toString(16).padStart(2, "0"),
                ).join("") === data.digest
                  ? "Original CSV matches"
                  : "CSV mismatch",
              );
            }}
          />
        </>
      )}
      <h2>Normalized log hash</h2>
      <pre>{data.hash || "Unavailable"}</pre>
      <h2>SHA-256 demonstration</h2>
      <p>
        Compare the original alert snapshot with a temporary copy in this
        browser.
      </p>
      <div className="actions">
        <button
          onClick={() => {
            set(!changed);
            show("");
          }}
        >
          {changed ? "Reset copy" : "Simulate tampering"}
        </button>
        <button
          className="primary"
          onClick={async () => {
            const digest = async (s: string) =>
              Array.from(
                new Uint8Array(
                  await crypto.subtle.digest(
                    "SHA-256",
                    new TextEncoder().encode(s),
                  ),
                ),
              ).join("-");
            const original = JSON.stringify(data.rows);
            show(
              (await digest(original)) ===
                (await digest(changed ? original + " " : original))
                ? "Snapshot matches"
                : "Hash mismatch detected",
            );
          }}
        >
          Compare hashes
        </button>
      </div>
      <p role="status">{status}</p>
    </section>
  );
}
const projection = geoNaturalEarth1().scale(172).translate([480, 250]);
const landPath =
  geoPath(projection)(feature(world as any, world.objects.countries as any)) ||
  "";
function ThreatMap({ rows, open }: { rows: Row[]; open: (i: number) => void }) {
  const [city, choose] = useState("");
  const locations = new Map<string, { row: Row; ids: number[] }>();
  rows.forEach((r, i) => {
    if (!Number.isFinite(r.src_lat) || !Number.isFinite(r.src_lon)) return;
    const key = r.src_city || r.src;
    if (!locations.has(key)) locations.set(key, { row: r, ids: [] });
    locations.get(key)!.ids.push(i);
  });
  const places = Array.from(locations.entries()).sort(
    (a, b) => b[1].ids.length - a[1].ids.length,
  );
  const current = locations.get(city);
  return (
    <section className="panel geography">
      <div className="line">
        <h2>Threat geography</h2>
        <span>{places.length} origins</span>
      </div>
      <svg
        className="map"
        viewBox="0 8 960 419"
        aria-label="Approximate flow origins and destinations"
      >
        <defs>
          <pattern id="dots" width="5" height="5" patternUnits="userSpaceOnUse">
            <circle cx="2.5" cy="2.5" r="1.7" fill="#597084" />
          </pattern>
          <radialGradient id="ping">
            <stop stopColor="#ff9d47" stopOpacity=".6" />
            <stop offset="1" stopColor="#ff9d47" stopOpacity="0" />
          </radialGradient>
        </defs>
        <path fill="#172630" stroke="#324553" strokeWidth="0.8" d={landPath} />
        <path fill="url(#dots)" d={landPath} />
        {places.map(([name, { row: r, ids }]) => {
          const [x, y] = projection([r.src_lon, r.src_lat])!;
          const dest = projection([r.dst_lon, r.dst_lat]);
          const focus = name === city;
          return (
            <g key={name} opacity={city && !focus ? 0.38 : 1}>
              {dest && Number.isFinite(dest[0]) && (
                <>
                  <path
                    d={[
                      "M",
                      x,
                      y,
                      "Q",
                      (dest[0] + x) / 2,
                      Math.min(dest[1], y) - Math.abs(dest[0] - x) * 0.23 - 24,
                      ...dest,
                    ].join(" ")}
                    fill="none"
                    stroke={focus ? "#fff2c2" : "#f2a05e"}
                    strokeWidth={focus ? 2.8 : 1.5}
                    opacity=".85"
                  />
                  <rect
                    x={dest[0] - 5}
                    y={dest[1] - 5}
                    width="10"
                    height="10"
                    fill="#6de6d1"
                  >
                    <title>{r.dst_location}</title>
                  </rect>
                </>
              )}
              <g
                role="button"
                tabIndex={0}
                aria-label={name + " " + ids.length + " incidents"}
                onKeyDown={(e) => {
                  if (e.key === "Enter") choose(name);
                }}
                onClick={() => choose(name)}
              >
                <circle cx={x} cy={y} r={focus ? 32 : 22} fill="url(#ping)" />
                <circle
                  cx={x}
                  cy={y}
                  r={focus ? 8 : 5}
                  stroke="#ffb05c"
                  strokeWidth="2"
                  fill={focus ? "white" : "#fc943d"}
                />
                <title>
                  {name} · {ids.length} incidents
                </title>
              </g>
            </g>
          );
        })}
      </svg>
      <div className="mapfoot">
        <select
          aria-label="Source location"
          value={city}
          onChange={(e) => choose(e.target.value)}
        >
          <option value="">All origins</option>
          {places.map(([name, p]) => (
            <option key={name} value={name}>
              {name} · {p.ids.length}
            </option>
          ))}
        </select>
        {current ? (
          <select
            aria-label="Inspect location incident"
            value=""
            onChange={(e) => open(+e.target.value)}
          >
            <option disabled value="">
              Inspect flow
            </option>
            {current.ids.map((i) => (
              <option key={i} value={i}>
                {rows[i].src} · {time(rows[i].timestamp)}
              </option>
            ))}
          </select>
        ) : (
          <span>
            <i /> Origin <i /> Destination
          </span>
        )}
      </div>
    </section>
  );
}
function App() {
  const [route, setRoute] = useState(readRoute),
    [role, setRole] = useState(sessionStorage.role || "admin"),
    [menu, toggle] = useState(false);
  const [data, setData] = useState<Batch>(),
    [notice, notify] = useState(""),
    [query, search] = useState(""),
    [level, filter] = useState(""),
    [cia, impact] = useState(""),
    [queue, switchQueue] = useState(false),
    [sort, order] = useState("Severity"),
    [page, setPage] = useState(0),
    [filters, expand] = useState(false);
  const load = useAction<void>();
  const refresh = () =>
    load.run(async () => {
      setData(await api("incidents" + batchSearch));
    });
  useEffect(() => {
    refresh();
    window.onpopstate = () => setRoute(readRoute());
  }, []);
  useEffect(() => {
    setPage(0);
  }, [query, level, queue, sort, cia]);
  useEffect(() => {
    if (notice) {
      const id = setTimeout(() => notify(""), 3200);
      return () => clearTimeout(id);
    }
  }, [notice]);
  const admin = role === "admin",
    id = Number(route.split("/")[2]);
  const current =
    links.find(([url]) => url === route) ||
    (route.startsWith("/incidents/") ? links[1] : links[0]);
  function go(url: string) {
    history.pushState({}, "", pageUrl(url, batchSearch));
    setRoute(url);
    toggle(false);
    if (!url.startsWith("/incidents/")) window.scrollTo(0, 0);
  }
  function open(i: number) {
    history.pushState(
      { from: route },
      "",
      pageUrl("/incidents/" + i, batchSearch),
    );
    setRoute(readRoute());
  }
  function close() {
    if (history.state?.from) history.back();
    else go("/incidents");
  }
  const rows = data?.rows || [],
    active = rows.filter((_, i) => !data?.dismissed.includes(i));
  const matches = rows
    .map((r, i) => ({ r, i }))
    .filter(
      ({ r, i }) =>
        data?.dismissed.includes(i) === queue &&
        (!level || levels[r.severity] === level) &&
        (!cia || r.cia_impact === cia) &&
        [
          r.src,
          r.dst,
          r.service,
          r.protocol,
          r.label,
          statusOf(data!, i),
          r.instance_id,
          r.src_city,
          r.src_country,
          r.mitre_technique_name,
          r.mitre_technique_id,
          "#" + i,
        ]
          .join(" ")
          .toLowerCase()
          .includes(query.trim().toLowerCase()),
    )
    .sort((a, b) =>
      sort === "Newest"
        ? (b.r.timestamp || "").localeCompare(a.r.timestamp || "")
        : sort === "Anomaly"
          ? a.r.anomaly_score - b.r.anomaly_score
          : b.r.severity - a.r.severity,
    );
  const pages = Math.ceil(matches.length / 8),
    index = Math.max(0, Math.min(page, pages - 1));
  function exportRows() {
    const keys = Object.keys(rows[0]) as (keyof Row)[];
    const quote = (v: unknown) =>
      '"' +
      String(typeof v === "object" ? JSON.stringify(v) : (v ?? ""))
        .replace(/^[=+@\-\t\r]/, "'$&")
        .replaceAll('"', '""') +
      '"';
    download(
      "hawkeye-incidents.csv",
      [
        [...keys, "status", "review_history"].join(","),
        ...matches.map(({ r, i }) =>
          [...keys.map((k) => r[k]), statusOf(data!, i), data!.history[i] || []]
            .map(quote)
            .join(","),
        ),
      ].join("\r\n"),
    );
  }
  const overview =
    route === "/" || (history.state?.from === "/" && Number.isInteger(id));
  return (
    <>
      {menu && (
        <button
          className="shade"
          aria-label="Close navigation"
          onClick={() => toggle(false)}
        />
      )}
      <aside className={menu ? "visible" : ""}>
        <div className="brand">
          <img
            src={import.meta.env.BASE_URL + "hawkeye.svg"}
            width="40"
            height="35"
            alt=""
          />
          HawkEye <em>AI</em>
        </div>
        <nav>
          {links.map(([url, label, Icon], i) => (
            <React.Fragment key={url}>
              {[0, 3, 6].includes(i) && (
                <small>
                  {i === 0 ? "Monitor" : i === 3 ? "Tools" : "System"}
                </small>
              )}
              <a
                href={pageUrl(url, batchSearch)}
                className={
                  (overview ? url === "/" : current[0] === url)
                    ? "selected"
                    : ""
                }
                onClick={(e) => {
                  if (e.ctrlKey || e.metaKey) return;
                  e.preventDefault();
                  go(url);
                }}
              >
                <Icon />
                {label}
                {i === 1 && <span>{active.length}</span>}
              </a>
            </React.Fragment>
          ))}
        </nav>
        <div className="profile">
          <b>{admin ? "AD" : "VI"}</b>
          <label>
            Demo role
            <select
              aria-label="Demo role"
              value={role}
              onChange={(e) => {
                sessionStorage.role = e.target.value;
                setRole(e.target.value);
              }}
            >
              <option value="admin">Admin</option>
              <option value="viewer">Viewer</option>
            </select>
          </label>
        </div>
      </aside>
      <main>
        <header>
          <button
            className="mobile"
            aria-label="Menu"
            onClick={() => toggle(true)}
          >
            <Menu />
          </button>
          <span className="mobilebrand">
            <img
              src={import.meta.env.BASE_URL + "hawkeye.svg"}
              width="29"
              height="26"
              alt=""
            />{" "}
            HawkEye AI
          </span>

          <div className="status">
            <i />
            {load.busy ? "Syncing" : load.error ? "Offline" : "Batch loaded"}
          </div>
          <button
            title="Refresh batch"
            aria-label="Refresh batch"
            onClick={refresh}
            disabled={load.busy}
          >
            <RefreshCw size={17} />
          </button>
        </header>
        <article>
          <div className="line heading">
            <div>
              <h1>{overview ? "Operations overview" : current[1]}</h1>
              {data && route !== "/workbench" && (
                <div className="sub">
                  {demo
                    ? "Interactive demo · Reviews stay in this tab"
                    : "Incident batch · " + formatDate(data.generated)}
                </div>
              )}
            </div>
            {data && admin && (overview || current[0] === "/incidents") && (
              <button
                disabled={!matches.length}
                className="export"
                onClick={exportRows}
              >
                <ArrowDownToLine />
                Export CSV
              </button>
            )}
          </div>
          {load.error && (
            <p role="alert">
              {load.error}{" "}
              {batchSearch && (
                <a href={pageUrl("/", "")}>Return to pipeline export</a>
              )}{" "}
              <button onClick={refresh}>Retry</button>
            </p>
          )}
          {(overview || current[0] === "/incidents") && (
            <Intake data={data} admin={admin} />
          )}
          {!data && load.busy && <p>Loading incident batch…</p>}
          {route === "/workbench" && (
            <React.Suspense fallback={<p>Loading model diagnostics…</p>}>
              <Workbench admin={admin} />
            </React.Suspense>
          )}
          {data && (
            <>
              {overview && (
                <Overview
                  data={data}
                  active={active}
                  filter={(v) => {
                    search("");
                    impact("");
                    filter(v);
                    switchQueue(false);
                    expand(true);
                  }}
                />
              )}
              {(overview || current[0] === "/incidents") && (
                <section className="panel queue">
                  <div className="line controls">
                    <h2>
                      Incident queue <span>{matches.length}</span>
                    </h2>
                    <div className="actions">
                      <div className="search">
                        <Search />
                        <input
                          placeholder="Search incidents"
                          aria-label="Search incidents"
                          value={query}
                          onChange={(e) => search(e.target.value)}
                        />
                      </div>
                      <button
                        onClick={() => expand(!filters)}
                        aria-expanded={filters}
                      >
                        <SlidersHorizontal />
                        Filters{cia || level ? " •" : ""}
                      </button>
                    </div>
                  </div>
                  <div className="tabs">
                    {["Active", "Dismissed"].map((v, i) => (
                      <button
                        className={queue === !!i ? "on" : ""}
                        key={v}
                        onClick={() => switchQueue(!!i)}
                      >
                        {v}
                      </button>
                    ))}
                    <label>
                      <ListFilter />
                      <select
                        aria-label="Sort by"
                        value={sort}
                        onChange={(e) => order(e.target.value)}
                      >
                        {["Severity", "Newest", "Anomaly"].map((v) => (
                          <option key={v}>{v}</option>
                        ))}
                      </select>
                    </label>
                  </div>
                  {filters && (
                    <div className="actions filter">
                      <select
                        aria-label="Severity"
                        value={level}
                        onChange={(e) => filter(e.target.value)}
                      >
                        <option value="">All severities</option>
                        {levels.slice(1, 5).map((v) => (
                          <option key={v}>{v}</option>
                        ))}
                      </select>
                      <select
                        aria-label="Impact"
                        value={cia}
                        onChange={(e) => impact(e.target.value)}
                      >
                        <option value="">All impacts</option>
                        {["Confidentiality", "Integrity", "Availability"].map(
                          (v) => (
                            <option key={v}>{v}</option>
                          ),
                        )}
                      </select>
                    </div>
                  )}
                  {matches.length ? (
                    <>
                      <div className="scroll">
                        <table>
                          <thead>
                            <tr>
                              {[
                                "Severity",
                                "Detection",
                                "Source IP",
                                "Service",
                                "Time",
                                "",
                              ].map((v) => (
                                <th key={v}>{v}</th>
                              ))}
                            </tr>
                          </thead>
                          <tbody>
                            {matches
                              .slice(index * 8, index * 8 + 8)
                              .map(({ r, i }) => (
                                <tr key={i} onClick={() => open(i)}>
                                  <td>
                                    <span className={"badge s" + r.severity}>
                                      <i />
                                      {levels[r.severity]}
                                    </span>
                                  </td>
                                  <td>
                                    <button className="link">
                                      {r.mitre_technique_name ||
                                        r.label ||
                                        "Incident #" + i}
                                    </button>
                                    <small>
                                      {statusOf(data, i)} ·{" "}
                                      {r.evidence
                                        ? r.label
                                        : r.mitre_technique_id}{" "}
                                      · {r.cia_impact}
                                    </small>
                                  </td>
                                  <td className="mono">{r.src}</td>
                                  <td>{r.service?.toUpperCase() || "—"}</td>
                                  <td>{time(r.timestamp)}</td>
                                  <td>
                                    <ChevronRight />
                                  </td>
                                </tr>
                              ))}
                          </tbody>
                        </table>
                      </div>
                      <div className="pager">
                        {index * 8 + 1}–
                        {Math.min(index * 8 + 8, matches.length)} of{" "}
                        {matches.length}
                        <button
                          aria-label="Previous"
                          disabled={!index}
                          onClick={() => setPage(index - 1)}
                        >
                          <ChevronLeft />
                        </button>
                        <button
                          aria-label="Next"
                          disabled={index + 1 >= pages}
                          onClick={() => setPage(index + 1)}
                        >
                          <ChevronRight />
                        </button>
                      </div>
                    </>
                  ) : (
                    <div className="empty">
                      No {queue ? "dismissed" : "active"} incidents match.{" "}
                      <button
                        onClick={() => {
                          filter("");
                          impact("");
                          search("");
                        }}
                      >
                        Clear filters
                      </button>
                    </div>
                  )}
                </section>
              )}
              {route === "/map" &&
                (demo || data.source === "export" ? (
                  <>
                    <p>Locations and reputation are simulated.</p>
                    <ThreatMap rows={rows} open={open} />
                  </>
                ) : (
                  <p>This batch has no verified location data.</p>
                ))}
              {route === "/simulator" && <Simulator admin={admin} />}

              {route === "/cloud" && <CloudPanel data={data} admin={admin} />}
              {route === "/integrity" && <Integrity data={data} />}
              {Number.isInteger(id) &&
                (rows[id] ? (
                  <Detail
                    key={data.batch + id}
                    row={rows[id]}
                    id={id}
                    data={data}
                    admin={admin}
                    close={close}
                    open={open}
                    save={(ids, message) => {
                      setData(ids);
                      notify(message);
                      close();
                    }}
                  />
                ) : (
                  <p>Incident unavailable.</p>
                ))}
            </>
          )}
        </article>
      </main>
      {notice && (
        <div role="status" className="toast">
          {notice}
        </div>
      )}
    </>
  );
}
createRoot(document.getElementById("root")!).render(<App />);
