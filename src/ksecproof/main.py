from __future__ import annotations

import os

import uvicorn


def main() -> None:
    port = int(os.getenv("KSECPROOF_PORT", "8000"))
    if not 1 <= port <= 65535:
        raise ValueError("KSECPROOF_PORT must be between 1 and 65535")
    uvicorn.run("ksecproof.api:app", host="127.0.0.1", port=port, reload=False)


if __name__ == "__main__":
    main()
