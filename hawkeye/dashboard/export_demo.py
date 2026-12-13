"""Build public, sample-only responses. Never read the analyst ledger or alerts.json."""
import json
import sys
from pathlib import Path
from tempfile import TemporaryDirectory

from fastapi.encoders import jsonable_encoder

from dashboard import api, review
from pipeline.geoip import enrich_alert_geo


def export(output):
    output.mkdir(exist_ok=True, parents=True)

    def write(name, payload):
        (output / (name + ".json")).write_text(
            json.dumps(jsonable_encoder(payload), allow_nan=False, separators=(",", ":")), "utf8"
        )

    with TemporaryDirectory() as workspace:
        review.STATE_DIR = Path(workspace)
        api.RUNS = review.STATE_DIR / "runs"
        models = api.models()
        write("models", models)
        write("predictions", {name: api.predict(flow) for name, flow in models["profiles"].items()})
        for size in (400, 800, 1500):
            write(f"pca-{size}", api.projection(size))
        ids = {source: api.analyze(api.Analysis(source=source), "admin")["batch"]
               for source in ("sample", "aws")}
        for source, key in ids.items():
            batch = api.incidents(key)
            assert not batch["history"] and not batch["dismissed"]
            batch["batch"] = source
            batch["batches"] = [{"id": "sample", "name": "UNSW-NB15 sample"},
                                {"id": "aws", "name": "AWS sample"}]
            for row in batch["rows"]:
                row.update(enrich_alert_geo(row))
            write(source, batch)


if __name__ == "__main__":
    export(Path(sys.argv[1]))
