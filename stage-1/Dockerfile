FROM python:3.13-slim
WORKDIR /app
COPY contract.py fleet.py planner.py service.py ./
ENV PORT=8080 DATA_DIR=/data PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
EXPOSE 8080
CMD ["python", "service.py"]
