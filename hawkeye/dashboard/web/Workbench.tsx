import { useEffect, useRef, useState } from "react";
import * as charts from "echarts/core";
import {
  LineChart,
  RadarChart,
  ScatterChart,
  HeatmapChart,
  BarChart,
} from "echarts/charts";
import {
  LegendComponent,
  TooltipComponent,
  GridComponent,
  VisualMapComponent,
  RadarComponent,
  DataZoomComponent,
  ToolboxComponent,
  AriaComponent,
} from "echarts/components";
import { CanvasRenderer } from "echarts/renderers";
import { demo, api, useAction } from "./client";
import { ArrowDownToLine } from "lucide-react";

charts.use([
  LineChart,
  RadarChart,
  ScatterChart,
  HeatmapChart,
  BarChart,
  LegendComponent,
  TooltipComponent,
  GridComponent,
  VisualMapComponent,
  RadarComponent,
  DataZoomComponent,
  ToolboxComponent,
  CanvasRenderer,
  AriaComponent,
]);
const palette = [
  "#ad9dff",
  "#ffaf63",
  "#61dcc4",
  "#66afff",
  "#ff769b",
  "#b9d86b",
  "#ff8868",
  "#bcdbff",
  "#e8b3f9",
  "#6cc4db",
];
const percent = (n: number) =>
  Number.isFinite(n) ? (n * 100).toFixed(1) + "%" : "—";
type Metric = {
  model_name: string;
  accuracy: number;
  precision: number;
  recall: number;
  f1_score: number;
  specificity: number;
  roc_auc: number;
  inference_latency_ms: number;
  confusion_matrix: number[][];
  roc_curve?: { fpr: number[]; tpr: number[] };
  pr_curve?: { precision: number[]; recall: number[] };
  top_features?: [string, number][];
};
type Classes = {
  class_names: string[];
  confusion_matrix: number[][];
  accuracy: number;
  macro_f1: number;
  weighted_f1: number;
  per_class_metrics: {
    class: string;
    precision: number;
    recall: number;
    f1_score: number;
    support: number;
  }[];
};
type Results = {
  profiles: Record<string, Record<string, number>>;
  benchmarks: Record<string, Metric>;
  runs: string[];
  multiclass_benchmark: Classes;
  sample_size: number;
  test_size: number;
  timestamp: string;
  settings?: { trees: number; contamination: number };
};
type Projection = {
  pc1_variance: number;
  pc2_variance: number;
  total_variance_explained: number;
  points: { pc1: number; pc2: number; category: string }[];
};
const grid = { left: 50, right: 22, bottom: 54, top: 24 };
const axis = {
  type: "value",
  min: 0,
  max: 1,
  nameLocation: "middle",
  nameGap: 32,
  splitLine: { lineStyle: { color: "#29323b", type: "dashed" } },
  axisLabel: { color: "#a6b0bc" },
};
const legend = {
  bottom: 0,
  textStyle: { color: "#ccd6df", fontSize: 11 },
  itemWidth: 13,
  itemHeight: 7,
  itemGap: 14,
  inactiveColor: "#63717e",
};
function Chart({
  name,
  option,
  height = 325,
}: {
  name: string;
  option: charts.EChartsCoreOption;
  height?: number;
}) {
  const el = useRef<HTMLDivElement>(null);
  const instance = useRef<charts.ECharts | null>(null);
  useEffect(() => {
    const chart = charts.init(el.current!);
    instance.current = chart;
    const observer = new ResizeObserver(() => chart.resize());
    observer.observe(el.current!);
    return () => {
      observer.disconnect();
      chart.dispose();
    };
  }, []);
  useEffect(() => {
    instance.current?.setOption(
      {
        color: palette,
        animation: false,
        aria: { enabled: true },
        textStyle: { color: "#a9b7c6", fontFamily: "Inter Variable" },
        tooltip: {
          confine: true,
          renderMode: "richText",
          backgroundColor: "#17222e",
          borderColor: "#445462",
          textStyle: { color: "#fff" },
        },
        ...option,
      },
      true,
    );
  }, [option]);
  return (
    <section className="panel plot">
      <div className="line">
        <h2>{name}</h2>
        <button
          title={"Download " + name}
          aria-label={"Download " + name}
          onClick={() => {
            const link = document.createElement("a");
            link.href = instance.current!.getDataURL({
              pixelRatio: 2,
              backgroundColor: "#111820",
            });
            link.download = name + ".png";
            link.click();
          }}
        >
          <ArrowDownToLine />
        </button>
      </div>
      <div ref={el} style={{ height }} />
    </section>
  );
}
function bars(names: string[], numbers: number[], unit = false) {
  return {
    grid: { ...grid, left: 12, containLabel: true, bottom: 15, right: 60 },
    xAxis: { type: "value", show: false },
    yAxis: {
      type: "category",
      inverse: true,
      data: names,
      axisLabel: { color: "#cdd6db", fontFamily: "IBM Plex Mono" },
      axisLine: { show: false },
      axisTick: { show: false },
    },
    series: [
      {
        type: "bar",
        barMaxWidth: 17,
        data: numbers,
        itemStyle: { color: "#efad66" },
        label: {
          show: true,
          position: "right",
          color: "#cfdae3",
          formatter: ({ value }: { value: number }) =>
            unit ? percent(value) : value.toFixed(3),
        },
      },
    ],
  };
}
function Benchmarks({ metrics }: { metrics: Metric[] }) {
  const [focus, set] = useState(
    metrics.findIndex((m) => m.model_name === "Random Forest") >= 0
      ? metrics.findIndex((m) => m.model_name === "Random Forest")
      : 0,
  );
  const [view, change] = useState("ROC");
  const m = metrics[focus],
    pr = view === "Precision–recall";
  const series = metrics.map((v, i) => {
    const xs = pr ? v.pr_curve?.recall : v.roc_curve?.fpr,
      ys = pr ? v.pr_curve?.precision : v.roc_curve?.tpr;
    return {
      name: v.model_name,
      type: "line",
      showSymbol: false,
      lineStyle: {
        width: i === focus ? 3 : 1.7,
        opacity: i === focus ? 1 : 0.8,
      },
      z: i === focus ? 6 : 2,
      color: palette[i],
      data: xs?.map((x, n) => [x, ys?.[n]]) || [],
    };
  });
  const curve = {
    grid: { ...grid, bottom: 60 },
    xAxis: { ...axis, name: pr ? "Recall" : "False positive rate" },
    yAxis: { ...axis, name: pr ? "Precision" : "True positive rate" },
    series: [
      ...series,
      ...(pr
        ? []
        : [
            {
              type: "line",
              name: "Chance",
              data: [
                [0, 0],
                [1, 1],
              ],
              showSymbol: false,
              lineStyle: { type: "dashed", color: "#677585" },
            },
          ]),
    ],
    tooltip: { trigger: "axis", confine: true, renderMode: "richText" },
  };
  const radar = {
    radar: {
      indicator: [
        "Accuracy",
        "Precision",
        "Recall",
        "F1",
        "Specificity",
        "ROC AUC",
      ].map((name) => ({ name, max: 1 })),
      radius: "62%",
      axisName: { color: "#c7d4e4" },
      splitArea: { show: false },
      splitLine: { lineStyle: { color: "#33414c" } },
      axisLine: { lineStyle: { color: "#33414c" } },
    },
    series: [
      {
        type: "radar",
        symbolSize: 4,
        data: metrics.map((v, i) => ({
          name: v.model_name,
          value: [
            v.accuracy,
            v.precision,
            v.recall,
            v.f1_score,
            v.specificity,
            v.roc_auc,
          ],
          areaStyle: { opacity: i === focus ? 0.12 : 0 },
        })),
      },
    ],
  };
  return (
    <>
      <div className="mlgrid">
        <div className="curve">
          <div className="switches">
            {["ROC", "Precision–recall", "Radar"].map((k) => (
              <button
                key={k}
                aria-pressed={view === k}
                onClick={() => change(k)}
              >
                {k}
              </button>
            ))}
          </div>
          <Chart
            name={
              view === "ROC"
                ? "ROC curves"
                : view === "Radar"
                  ? "Performance radar"
                  : "Precision–recall curves"
            }
            option={view === "Radar" ? radar : curve}
            height={300}
          />
          <div className="modelkey">
            {metrics.map((v, i) => (
              <button
                key={v.model_name}
                aria-pressed={focus === i}
                onClick={() => set(i)}
              >
                <i style={{ background: palette[i] }} />
                {v.model_name}
              </button>
            ))}
          </div>
        </div>
        <section className="panel diagnostics">
          <div className="line">
            <h2>Confusion matrix</h2>
            <select
              aria-label="Focused model"
              value={focus}
              onChange={(e) => set(+e.target.value)}
            >
              {metrics.map((v, i) => (
                <option key={v.model_name} value={i}>
                  {v.model_name}
                </option>
              ))}
            </select>
          </div>
          <div className="matrix">
            {m.confusion_matrix.flat().map((v, i) => (
              <div key={i}>
                <small>
                  {
                    [
                      "True negatives",
                      "False positives",
                      "False negatives",
                      "True positives",
                    ][i]
                  }
                </small>
                <strong>{v.toLocaleString()}</strong>
              </div>
            ))}
          </div>
          <div className="stats">
            {[
              ["Precision", percent(m.precision)],
              ["Recall", percent(m.recall)],
              ["F1 score", percent(m.f1_score)],
            ].map(([k, v]) => (
              <div key={k}>
                {k}
                <strong>{v}</strong>
              </div>
            ))}
          </div>
        </section>
      </div>
      <section className="panel scroll">
        <h2>Model comparison</h2>
        <table>
          <thead>
            <tr>
              {[
                "Model",
                "ROC AUC",
                "Accuracy",
                "Precision",
                "Recall",
                "F1 score",
                "Latency / flow",
              ].map((k) => (
                <th key={k}>{k}</th>
              ))}
            </tr>
          </thead>
          <tbody>
            {metrics.map((r, i) => (
              <tr
                key={r.model_name}
                className={focus === i ? "focused" : ""}
                onClick={() => set(i)}
              >
                <td>
                  <button className="link">
                    <i style={{ background: palette[i] }} />
                    {r.model_name}
                  </button>
                </td>
                <td>{r.roc_auc?.toFixed(4) ?? "—"}</td>
                {[r.accuracy, r.precision, r.recall, r.f1_score].map((v, j) => (
                  <td key={j}>{percent(v)}</td>
                ))}
                <td>{r.inference_latency_ms} ms</td>
              </tr>
            ))}
          </tbody>
        </table>
      </section>
    </>
  );
}
function Taxonomy({ mc }: { mc: Classes }) {
  if (!mc?.class_names) return <p>Class metrics unavailable for this run.</p>;
  const names = mc.class_names,
    values = mc.confusion_matrix.flatMap((row, y) =>
      row.map((v, x) => [x, y, v]),
    );
  return (
    <>
      <div className="stats">
        <div>
          Accuracy<strong>{percent(mc.accuracy)}</strong>
        </div>
        <div>
          Macro F1<strong>{percent(mc.macro_f1)}</strong>
        </div>
        <div>
          Weighted F1<strong>{percent(mc.weighted_f1)}</strong>
        </div>
      </div>
      <div className="mlgrid equal">
        <Chart
          name="Detection by attack family"
          height={450}
          option={{
            legend,
            grid: { left: 106, bottom: 54, right: 24, top: 16 },
            xAxis: axis,
            yAxis: {
              type: "category",
              data: names,
              inverse: true,
              axisLabel: { color: "#bfcedb" },
            },
            series: (["precision", "recall", "f1_score"] as const).map(
              (k, i) => ({
                type: "bar",
                name: ["Precision", "Recall", "F1 score"][i],
                data: mc.per_class_metrics.map((r) => r[k]),
              }),
            ),
          }}
        />
        <Chart
          name="Actual vs predicted classes"
          height={450}
          option={{
            grid: { left: 105, right: 15, bottom: 108, top: 18 },
            xAxis: {
              type: "category",
              data: names,
              axisLabel: {
                color: "#bfcedb",
                rotate: 52,
                interval: 0,
                fontSize: 10,
              },
            },
            yAxis: {
              type: "category",
              data: names,
              inverse: true,
              axisLabel: { color: "#bfcedb" },
            },
            visualMap: {
              show: false,
              min: 0,
              max: Math.max(...values.map((v) => v[2])),
              inRange: { color: ["#17222d", "#20695e", "#21a288"] },
            },
            series: [
              {
                type: "heatmap",
                data: values,
                label: { show: true, color: "white", fontSize: 10 },
                itemStyle: { borderWidth: 1, borderColor: "#10151c" },
              },
            ],
          }}
        />
      </div>
    </>
  );
}
function ProjectionView({ rf }: { rf: Metric }) {
  const [size, set] = useState(800),
    a = useAction<Projection>();
  useEffect(() => {
    a.run(() => api("pca?size=" + size));
  }, [size]);
  const p = a.result,
    features = rf?.top_features || [];
  return (
    <>
      <div className="line sample">
        <label>
          UNSW-NB15 sample{" "}
          <select
            disabled={a.busy}
            value={size}
            onChange={(e) => set(+e.target.value)}
          >
            {[400, 800, 1500].map((n) => (
              <option key={n}>{n}</option>
            ))}
          </select>
        </label>
        {p && (
          <span>
            {p.points.length} flows · {percent(p.total_variance_explained)}{" "}
            variance explained
          </span>
        )}
      </div>
      <div className="mlgrid">
        {p ? (
          <Chart
            name="Principal component projection"
            height={415}
            option={{
              legend,
              grid: { ...grid, bottom: 100 },
              xAxis: {
                ...axis,
                min: null,
                max: null,
                name: "PC1 (" + percent(p.pc1_variance) + ")",
              },
              yAxis: {
                ...axis,
                min: null,
                max: null,
                name: "PC2 (" + percent(p.pc2_variance) + ")",
              },
              dataZoom: [{ type: "inside" }],
              series: [...new Set(p.points.map((r) => r.category))].map(
                (c) => ({
                  name: c,
                  type: "scatter",
                  symbolSize: 7,
                  data: p.points
                    .filter((r) => r.category === c)
                    .map((r) => [r.pc1, r.pc2]),
                }),
              ),
            }}
          />
        ) : (
          <p>{a.error || "Computing projection…"}</p>
        )}
        <Chart
          name="Random Forest feature importance"
          height={415}
          option={bars(
            features.map((v) => v[0]),
            features.map((v) => v[1]),
            true,
          )}
        />
      </div>
    </>
  );
}
type Prediction = {
  random_forest: { confidence_pct: number };
  xgboost?: { confidence_pct: number };
  isolation_forest: { verdict: string };
  multiclass_taxonomy?: { predicted_attack_family: string };
  local_xai_explanations: {
    feature: string;
    contribution_score: number;
    reason: string;
  }[];
};
function Sandbox({
  profiles,
  run,
}: {
  profiles: Results["profiles"];
  run: string;
}) {
  const [profile, set] = useState(Object.keys(profiles)[0]),
    a = useAction<Prediction>();
  const p = a.result,
    features = p?.local_xai_explanations || [];
  return (
    <div className="mlgrid equal">
      <form
        className="panel"
        onSubmit={(e) => {
          e.preventDefault();
          const flow = Object.fromEntries(new FormData(e.currentTarget));
          a.run(() =>
            api("predict?run=" + run, "POST", demo ? { profile } : flow),
          );
        }}
        onChange={() => a.clear()}
      >
        <div className="line">
          <h2>Flow sandbox</h2>
          <button disabled={a.busy} className="primary">
            {a.busy ? "Running…" : demo ? "View prediction" : "Run inference"}
          </button>
        </div>
        <label>
          Flow profile
          <select value={profile} onChange={(e) => set(e.target.value)}>
            {Object.keys(profiles).map((v) => (
              <option key={v}>{v}</option>
            ))}
          </select>
        </label>
        {demo && (
          <p>
            Precomputed predictions for the selected sample. Use the local app
            to edit features and retrain models.
          </p>
        )}
        <div key={profile} className="fields">
          {Object.entries(profiles[profile]).map(([k, v]) => (
            <label key={k}>
              {k}
              <input
                type="number"
                name={k}
                readOnly={demo}
                defaultValue={v}
                required
                min="0"
                step="any"
              />
            </label>
          ))}
        </div>
      </form>
      <div>
        <section className="panel">
          <h2>Model verdicts</h2>
          {p ? (
            <>
              <p>
                Isolation Forest · {p.isolation_forest.verdict}
                <br />
                Predicted family ·{" "}
                {p.multiclass_taxonomy?.predicted_attack_family}
              </p>
              <div className="stats">
                <div>
                  Random Forest attack probability
                  <strong>{p.random_forest.confidence_pct}%</strong>
                </div>
                {p.xgboost && (
                  <div>
                    XGBoost attack probability
                    <strong>{p.xgboost.confidence_pct}%</strong>
                  </div>
                )}
              </div>
            </>
          ) : (
            <p>
              {a.error || "Run inference to compare predictions for this flow."}
            </p>
          )}
        </section>
        {p && (
          <>
            <Chart
              name="Feature contributions"
              option={bars(
                features.map((f) => f.feature),
                features.map((f) => f.contribution_score),
              )}
              height={240}
            />
            <section className="panel">
              {features.map((f) => (
                <p key={f.feature}>{f.reason}</p>
              ))}
            </section>
          </>
        )}
      </div>
    </div>
  );
}
function Training({ select }: { select: (run: string) => void }) {
  const a = useAction<void>();
  return (
    <form
      className="panel"
      onSubmit={(e) => {
        e.preventDefault();
        const options = Object.fromEntries(new FormData(e.currentTarget));
        a.run(async () => select((await api("train", "POST", options)).run));
      }}
    >
      <h2>Train on UNSW-NB15</h2>
      <p>
        Each run saves a separate model set. Switch between runs to compare
        results.
      </p>
      <div className="fields">
        {[
          ["samples", "Sample size", 1000, 10000, 1000, 4000],
          ["holdout", "Holdout fraction", 0.15, 0.35, 0.05, 0.25],
          ["trees", "Random Forest trees", 30, 120, 10, 60],
          [
            "contamination",
            "Isolation Forest contamination",
            0.05,
            0.25,
            0.01,
            0.15,
          ],
        ].map(([k, label, min, max, step, v]) => (
          <label key={k}>
            {label}
            <input
              type="number"
              name={String(k)}
              min={min}
              max={max}
              step={step}
              defaultValue={v}
              required
            />
          </label>
        ))}
      </div>
      <button className="primary" disabled={a.busy}>
        {a.busy ? "Training models…" : "Train and save run"}
      </button>
      <p role="alert">{a.error}</p>
    </form>
  );
}
export default function Workbench({ admin }: { admin: boolean }) {
  const [tab, set] = useState(0),
    [run, select] = useState("baseline"),
    m = useAction<Results>();
  useEffect(() => {
    m.run(() => api("models?run=" + run));
  }, [run]);
  const data = m.result;
  if (!data)
    return (
      <section className="panel">
        {m.error ? (
          <>
            {m.error}
            <button onClick={() => select("baseline")}>Load baseline</button>
          </>
        ) : (
          "Loading model diagnostics…"
        )}
      </section>
    );
  return (
    <div className="lab">
      <div className="line run">
        <span>
          UNSW-NB15 · {data.sample_size.toLocaleString()} flows ·{" "}
          {data.test_size.toLocaleString()} held out{" "}
          {data.settings && " · " + data.settings.trees + " trees"}
        </span>
        <select
          aria-label="Training run"
          value={run}
          onChange={(e) => select(e.target.value)}
        >
          <option value="baseline">Baseline models</option>
          {data.runs.map((v) => (
            <option key={v} value={v}>
              Run {v.slice(0, 8)}
            </option>
          ))}
        </select>
      </div>
      <div className="labtabs">
        {[
          "Benchmarks",
          "Attack families",
          "PCA & features",
          "Flow sandbox",
          ...(demo ? [] : ["Retraining"]),
        ].map((name, i) => (
          <button key={name} aria-pressed={i === tab} onClick={() => set(i)}>
            {name}
          </button>
        ))}
      </div>
      {tab === 0 && <Benchmarks metrics={Object.values(data.benchmarks)} />}
      {tab === 1 && <Taxonomy mc={data.multiclass_benchmark} />}
      {tab === 2 && <ProjectionView rf={data.benchmarks.random_forest} />}
      {tab === 3 && <Sandbox profiles={data.profiles} run={run} />}
      {tab === 4 &&
        (admin ? (
          <Training
            select={(id) => {
              select(id);
              set(0);
            }}
          />
        ) : (
          <p>Admin demo role required to train models.</p>
        ))}
    </div>
  );
}
