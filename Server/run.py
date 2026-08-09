import os
import uvicorn

if __name__ == "__main__":
    uvicorn.run(
        "app:app",
        host=os.getenv("DRS_BIND", "0.0.0.0"),
        port=int(os.getenv("DRS_PORT", "8088")),
        workers=int(os.getenv("DRS_WORKERS", "1")),
        proxy_headers=True,
    )
