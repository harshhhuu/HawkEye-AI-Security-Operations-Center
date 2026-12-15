# HawkEye-AI developer guide

[Project overview and screenshots](../README.md) · [Docker quick start](../README.md#quick-start) · [Investigation walkthrough](../README.md#investigation-walkthrough)

Run the commands below from the `hawkeye/` directory. The web console uses React, TypeScript and Vite. FastAPI serves the compiled frontend and the API on the same port.

## Run without Docker

Use Python 3.12 and Node.js 24 to match the [Dockerfile](Dockerfile). Create and activate a virtual environment.

**Windows PowerShell**

```powershell
python -m venv ../.venv
..\.venv\Scripts\Activate.ps1
```

**macOS or Linux**

```sh
python3.12 -m venv ../.venv
source ../.venv/bin/activate
```

Install both sets of Python requirements, build the frontend and start the server.

```sh
python -m pip install -r requirements.txt -r dashboard/requirements.txt
npm --prefix dashboard/web ci
npm --prefix dashboard/web run build
python -m uvicorn dashboard.api:app --host 127.0.0.1 --port 8501
```

Open [the console](http://127.0.0.1:8501) or check the [health endpoint](http://127.0.0.1:8501/_stcore/health). If Docker already occupies port 8501, stop that container before starting Uvicorn.

For frontend development, keep FastAPI running and use a second terminal.

```sh
npm --prefix dashboard/web run dev
```

Open the URL printed by Vite. Its [development proxy](dashboard/web/vite.config.ts) forwards `/api` to port 8501. Rebuild after editing the frontend to update the version served by FastAPI.

## Import a flow CSV

Select **Analyze logs → Local CSV** in the Admin demo role. Use a UTF-8 CSV up to 4 MB with one header row and 10–5,000 flows. At least 10 distinct records must remain after deduplication. The [AWS sample](data/aws_cloud_sample.csv) is a ready-to-use example.

| Column | Format |
| --- | --- |
| `timestamp` | ISO 8601 timestamp. Missing time zones default to UTC. |
| `src`, `dst` | Source and destination IPv4 addresses |
| `protocol_type`, `service` | Protocol and service names such as `tcp` and `https` |
| `bytes_sent`, `bytes_recv` | Non-negative byte counts |
| `binary_label` | Optional reference value of 0 for normal or 1 for attack |
| `flag`, `aws_region`, `instance_id`, `vpc_id`, `action` | Optional connection and cloud context |

The [importer](dashboard/analysis.py) accepts `protocol`, `src_bytes` and `dst_bytes` as aliases. The browser expects normalized flows. For the raw UNSW dataset, use the built-in sample or the CLI below.

- **Detection** uses the [numeric feature list](pipeline/detect.py). With all 39 UNSW features and the three models available, the two classifiers vote at a 0.5 threshold and Isolation Forest votes when its decision score is negative. Two votes flag a flow. Smaller schemas use a batch-fitted Isolation Forest.
- **Integrity** shows the normalized batch hash. For CSV uploads, select the original file again under **Batch integrity** to compare its SHA-256 digest with the upload digest. A match establishes that the files have the same contents. It cannot authenticate the source.
- **Review** stores analysis snapshots and timestamped case events in `.review/triage.sqlite3`. Reopening the same analysis preserves prior decisions. Unsaved note drafts stay in the browser tab. Saved training runs live in `.review/runs/`.

## Run the pipeline from the command line

Create the output directory first if the dashboard has not already done so. These examples use the bundled data, skip new Gemini requests and write separate JSON files instead of replacing the default pipeline export.

```sh
python -c "from pathlib import Path; Path('.review').mkdir(exist_ok=True)"
python main.py --data-path data/UNSW_NB15_testing-set.csv --data-fmt unsw-nb15 --sample-size 500 --max-explain 0 --output .review/unsw-example.json
python main.py --data-fmt aws-cloud --max-explain 0 --output .review/aws-example.json
```

To deliberately replace the batch shown under **Pipeline export**, set `--output alerts.json` and use **Refresh batch**. The standalone Docker image contains the export from build time unless you bind-mount a replacement file.

## Optional Gemini explanations

The detection and review workflow runs locally without a key. To enable explanations, set `GEMINI_API_KEY` in the server environment before starting the app. For Docker, pass `-e GEMINI_API_KEY` before the image name on the initial run.

The [explanation module](pipeline/explain.py) sends protocol, service, connection flag, byte counts, anomaly score and severity to Gemini when a new explanation is requested. It caches responses in `alerts_cache.json` and displays a fallback if the service is unavailable. Keep credentials, logs and cached results private.

## GitHub Pages demo

[Open the sample console](https://harshhhuu.github.io/HawkEye-AI-Security-Operations-Center/). GitHub Pages serves the root of the `gh-pages` branch. The static build uses hash routes and per-tab session storage. No Python service or credentials are needed at runtime.

To reproduce the public files in a clean development environment, run these commands after installing dependencies. Build the frontend first because Vite clears its output directory.

```sh
npm --prefix dashboard/web run build -- --mode pages --base /HawkEye-AI-Security-Operations-Center/ --outDir dist-pages
python -m dashboard.export_demo dashboard/web/dist-pages/demo
python -c "from pathlib import Path; Path('dashboard/web/dist-pages/.nojekyll').touch()"
```

Publish only `hawkeye.svg`, `index.html`, `.nojekyll`, `assets/` and `demo/` from `dashboard/web/dist-pages/` to the deployment branch. Review the generated JSON before publishing. The [exporter](dashboard/export_demo.py) uses the bundled samples, baseline models and an empty temporary ledger. Changes on `main` require a new build and a separate push to `gh-pages`.

## Verification

```sh
python -m pytest -q
npm --prefix dashboard/web run build
docker compose config --quiet
```

The frontend build runs TypeScript checks before bundling. To run the Python tests inside the image built in the [quick start](../README.md#quick-start), use the following command.

```sh
docker run --rm hawkeye:local python -m pytest -q -p no:cacheprovider
```

## Repository map

| Path | Purpose |
| --- | --- |
| [dashboard/web](dashboard/web/) | Analyst console, review forms and ML charts |
| [dashboard/api.py](dashboard/api.py) | HTTP routes, inference, training and simulated cloud actions |
| [pipeline/triage.py](pipeline/triage.py) | Voting, evidence and retrospective evaluation |
| [models](models/) | Bundled model artifacts and benchmark summary |
| [tests](tests/) | Pipeline, model, cloud and review regression tests |
| [Docker Compose](docker-compose.yml), [Kubernetes](k8s/), [Terraform](terraform/) | Infrastructure examples for separate review |

Keep the console on loopback with non-sensitive data. The demo role selector does not authenticate users. The browser's cloud actions are simulations. Infrastructure examples require separate configuration and review before use.
