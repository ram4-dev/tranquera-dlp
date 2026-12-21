import os

import uvicorn


def main() -> None:
    uvicorn.run(
        "tranquera_dlp.server:from_env",
        factory=True,
        host=os.environ.get("DLP_HOST", "127.0.0.1"),
        port=int(os.environ.get("DLP_PORT", "8787")),
    )


if __name__ == "__main__":
    main()
