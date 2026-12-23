"""Convenience local entry point for the CIPHER API."""

from __future__ import annotations

import os

import uvicorn


def main() -> None:
    host = os.getenv("CIPHER_HOST", "127.0.0.1")
    port = int(os.getenv("CIPHER_PORT", "8000"))
    uvicorn.run("cipher.api:app", app_dir="src", host=host, port=port)


if __name__ == "__main__":
    main()
