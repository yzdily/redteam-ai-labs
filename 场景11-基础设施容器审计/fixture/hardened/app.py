"""FICTIONAL placeholder inference service referenced by fixture/Dockerfile."""

import os

MODEL_NAME = os.environ.get("MODEL_NAME", "demo-local-model")


def health():
    return {"status": "ok", "model": MODEL_NAME, "fictional": True}


if __name__ == "__main__":
    print(health())
