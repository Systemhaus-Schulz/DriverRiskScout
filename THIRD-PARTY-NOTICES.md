# Third-party notices and external data

DriverRiskScout can consume or correlate public/security-vendor data at runtime, including LOLDrivers, Microsoft vulnerable-driver block rules and optional NVD data. Those data sources retain their own terms and ownership.

The Collector uses Python packages installed from `Server/requirements.lock.txt`, including FastAPI, Uvicorn and Pydantic; their respective package licenses apply.

The curated BYOVD detection profiles contain detection metadata (for example hashes, file/device indicators and public source links) derived from public defensive/research references. DriverRiskScout does not bundle or execute the offensive binaries/projects referenced by those profiles.
