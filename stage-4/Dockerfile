FROM python:3.13-slim AS build
RUN apt-get update && apt-get install -y --no-install-recommends gcc libc6-dev && rm -rf /var/lib/apt/lists/*
RUN pip install --disable-pip-version-check --no-cache-dir Cython==3.2.2 setuptools==80.9.0
WORKDIR /src
COPY planner.py dependencies.py contract.py history4.py fleet.py service.py ./
RUN cythonize -i -j 2 -3 -X annotation_typing=False planner.py dependencies.py contract.py history4.py fleet.py service.py

FROM python:3.13-slim
RUN pip install --no-cache-dir --disable-pip-version-check msgspec==0.20.0 cryptography==46.0.3
WORKDIR /app
COPY contract.py history4.py fleet.py planner.py dependencies.py versions.py service.py server.py signing.py dashboard.html ./
COPY --from=build /src/*.so /app/
RUN python -c "import os,secrets; f=os.open('/opt/exposure-journal.key',os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o400); os.write(f,secrets.token_bytes(32)); os.close(f)"
ENV PORT=8080 DATA_DIR=/data PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
EXPOSE 8080
CMD ["python", "server.py"]
