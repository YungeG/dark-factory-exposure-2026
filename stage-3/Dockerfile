FROM python:3.13-slim
RUN pip install --no-cache-dir --disable-pip-version-check msgspec==0.20.0
WORKDIR /app
COPY contract.py fleet.py planner.py dependencies.py versions.py service.py dashboard.html ./
ENV PORT=8080 DATA_DIR=/data PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
EXPOSE 8080
CMD ["python", "service.py"]
